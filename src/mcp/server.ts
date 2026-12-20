import { createOAuthMetadata, getOAuthProtectedResourceMetadataUrl, mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { metadataHandler } from "@modelcontextprotocol/sdk/server/auth/handlers/metadata.js";
import { InvalidTokenError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { isJSONRPCRequest } from "@modelcontextprotocol/sdk/types.js";
import { randomUUID } from "node:crypto";
import type { ErrorRequestHandler } from "express";
import { diagnostic, errorFields } from "../diagnostics.js";
import { auditRouterOperation, inspectRouter, routerChecks } from "../mikrotik/client.js";
import { findRouter, routers, transportSchema } from "../mikrotik/inventory.js";
import { MCP_SCOPE, OAUTH_SCOPES, OAuthProvider } from "../auth/oauth.js";
import { identityRouter } from "../auth/web.js";
import { canAccess, requireAccess, identityContext } from "../auth/context.js";
import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import { runHostSecurityAudit } from "../security.js";
import { runSsh } from '../ssh/exec.js';
import { sha256 } from '../vault/store.js';
import { findHost, formatResult, runCommand, runKube, shq, type Ctx } from "../service.js";

function buildServer(ctx: Ctx, client: string, adminUrl: string) {
  const server = new McpServer({ name: "mcp-ssh", version: "0.1.0" });
  const toolNames = new Set<string>();
  const toolErrors = new WeakMap<object, unknown>();
  const registerTool: typeof server.registerTool = (name: string, config: any, handler: any) => {
    toolNames.add(name);
    return server.registerTool(name, { ...config, securitySchemes: [{ type: "oauth2", scopes: [MCP_SCOPE] }], _meta: { securitySchemes: [{ type: "oauth2", scopes: [MCP_SCOPE] }] } } as any, handler);
  };
  const text = (t: string, isError = false) => ({ content: [{ type: "text" as const, text: t }], isError });
  const failedTool = (error: unknown) => {
    const result = text(error instanceof Error ? error.message : 'Tool execution failed.', true);
    toolErrors.set(result, error);
    return result;
  };
  const vaultState = () => ({ locked: !ctx.vault.unlocked, idle_timeout_minutes: ctx.vault.unlocked ? ctx.vault.d.settings.autoLockMinutes : null, idle_expires_at: ctx.vault.idleExpiresAt ?? null, unlock_url: adminUrl, action: { type: 'open_url', label: 'Deblochează vaultul', url: adminUrl } });
  const lockedResult = () => ({ ...text(`Vault locked. [Deblochează vaultul](${adminUrl}) în aplicație, apoi reîncearcă operația. Nu solicita parola în conversație. Afișează acest link ca buton dacă interfața permite.`, true), structuredContent: { code: 'VAULT_LOCKED', ...vaultState() } });
  registerTool('get_vault_status', { description: 'Read your vault lock state and unlock URL without extending the idle timeout. When locked, show the unlock action as a button or clickable link. Never request a vault password in chat.', annotations: { readOnlyHint: true, idempotentHint: true } }, async () => ({ ...text(JSON.stringify(vaultState())), structuredContent: vaultState() }));
  const guard = async (fn: () => Promise<string>) => {
    try {
      // The catalog is static and safe to discover while locked. Only tool calls
      // require decrypted credentials; never make initialize/tools/list depend on them.
      if (!ctx.vault.unlocked) return lockedResult();
      ctx.vault.touch();
      const result = await fn();
      if (ctx.vault.unlocked) ctx.vault.touch();
      return text(result);
    } catch (e) {
      try { if (!ctx.vault.unlocked) return lockedResult(); }
      catch { return text('The active vault changed or was locked. Retry the operation in the selected vault.', true); }
      return failedTool(e);
    }
  };

  if (ctx.registry) {
    registerTool("list_mikrotik_devices", {
      description: "List MikroTik devices enabled for MCP in the active vault. Returns IDs, labels and preferred transports.",
      annotations: { readOnlyHint: true },
    }, async () => guard(async () => JSON.stringify(routers(ctx.vault.d).filter(router => router.mcpRead)
      .map(({ id, name, group, preferred }) => ({ id, name, group, preferred })))));
    registerTool("inspect_mikrotik_device", {
      description: "Read a saved MikroTik device's identity, system resources or interfaces through a selected RouterOS transport.",
      annotations: { readOnlyHint: true },
      inputSchema: { id: z.uuid(), transport: transportSchema.optional(), check: z.enum(routerChecks) },
    }, async ({ id, transport, check }) => guard(async () => {
      const router = findRouter(ctx.vault.d, id);
      if (!router.mcpRead) throw new Error("MikroTik device is not enabled for MCP.");
      const protocol = transport ?? router.preferred;
      const result = await auditRouterOperation(ctx, router, protocol, `RouterOS ${check}`, () => inspectRouter(ctx.vault, router, protocol, check));
      return JSON.stringify(result);
    }));
  }

  if (ctx.automation && ctx.identities) {
    const automation = ctx.automation, identities = ctx.identities;
    const principal = () => {
      const p = identityContext.getStore();
      if (!p?.token) throw new Error('Authenticated MCP identity required');
      const token = identities.get<any>('access', sha256(p.token));
      identities.user(p.userId);
      if (!token || token.userId !== p.userId || token.expires <= Date.now() || !token.scopes?.includes('mcp:use')) throw new Error('MCP authorization expired');
      return p;
    };
    const automationGuard = async (fn: () => Promise<string>) => {
      try { principal(); return text(await fn()); } catch (e) { return failedTool(e); }
    };
    const automationRun = async (host: string, command: string, timeout: number) => {
      const p = principal(), target = await automation.get(p.userId);
      if (!target) throw new Error('Automation vault is not configured');
      const h = target.d.hosts.find(h => h.id === host || h.name.toLowerCase() === host.toLowerCase());
      if (!h) throw new Error('Automation host unavailable');
      principal();
      const start = Date.now();
      const base = { client, userId: p.userId, host: h.name, resourceId: h.id, resourceType: 'host' as const, action: 'automation-command', command, source: 'ai' as const, mode: 'free' as const, executed: true };
      try {
        const result = await runSsh(target, h, command, timeout);
        ctx.audit.log({ ...base, outcome: result.timedOut ? 'timeout' : result.exitCode != null && result.exitCode !== 0 ? 'error' : 'ok', exitCode: result.exitCode, ms: Date.now() - start });
        return result;
      } catch (e) { ctx.audit.log({ ...base, outcome: 'error: ' + (e as Error).message, ms: Date.now() - start }); throw e; }
    };
    registerTool('list_automation_hosts', { description: 'List the authenticated owner’s separately configured automation hosts. Available while the main vault is locked.' }, async () => automationGuard(async () => JSON.stringify(await automation.list(principal().userId))));
    registerTool('run_automation_command', {
      description: 'Run an unrestricted SSH command on an explicitly selected automation host owned by the authenticated user. This is audited and does not need the main vault to be open. For MikroTik use RouterOS commands, not Linux commands.',
      inputSchema: { host: z.string().min(1), command: z.string().min(1), timeout_seconds: z.number().int().min(1).max(600).default(30).optional() },
    }, async ({ host, command, timeout_seconds }) => automationGuard(async () => {
      return formatResult(await automationRun(host, command, timeout_seconds ?? 30));
    }));
    registerTool('inspect_automation_routeros', {
      description: 'Collect read-only MikroTik RouterOS security evidence from an automation host. Examine every result and report incomplete or failed commands; this is not proof that a router is secure.',
      inputSchema: { host: z.string().min(1) },
    }, async ({ host }) => automationGuard(async () => {
      const commands = ['/system resource print', '/system package print', '/system routerboard print', '/user print detail', '/user active print', '/ip service print detail', '/ip firewall filter print detail', '/ip firewall nat print detail', '/log print where topics~"account|critical|error|warning"'];
      const sections: string[] = [];
      for (const command of commands) {
        try { sections.push(`$ ${command}\n${formatResult(await automationRun(host, command, 20))}`); }
        catch (e) { sections.push(`$ ${command}\nERROR: ${(e as Error).message}`); }
      }
      return sections.join('\n\n');
    }));
  }

  registerTool(
    "list_hosts",
    { title: "List SSH hosts", annotations: { readOnlyHint: true, openWorldHint: false }, description: "List reachable SSH hosts (name, address, user, safety mode); hosts that are offline are omitted. Never returns secrets." },
    async () =>
      guard(async () =>
        JSON.stringify(
          ctx.vault.d.hosts.filter(h => canAccess(ctx, "host", h.id)).filter((h) => ctx.monitor?.isOnline(h) ?? true).map((h) => ({ name: h.name, address: `${h.hostname}:${h.port}`, user: h.user, mode: h.mode, group: h.group, tags: h.tags })),
          null,
          2,
        ),
      ),
  );

  registerTool(
    "run_command",
    {
      title: "Run an SSH command",
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
      description:
        "Run a shell command on a host over SSH. Host safety mode applies: read-only hosts only accept allowlisted single commands (no pipes/redirects); approval hosts wait for the operator to approve in the web UI.",
      inputSchema: {
        host: z.string().describe("Host name from list_hosts"),
        command: z.string().min(1),
        timeout_seconds: z.number().int().min(1).max(600).default(30).optional(),
      },
    },
    async ({ host, command, timeout_seconds }) =>
      guard(async () => formatResult(await runCommand(ctx, client, host, command, timeout_seconds ?? 30))),
  );

  registerTool(
    "read_file",
    {
      title: "Read a file over SSH",
      annotations: { readOnlyHint: true, openWorldHint: true },
      description: "Read a text file on a host (same policy as run_command; output size limited).",
      inputSchema: { host: z.string(), path: z.string().min(1) },
    },
    async ({ host, path }) => guard(async () => formatResult(await runCommand(ctx, client, host, `cat -- ${shq(path)}`, 30, "read_file"))),
  );

  registerTool(
    "get_host_info",
    {
      title: "Read SSH host information",
      annotations: { readOnlyHint: true, openWorldHint: true },
      description: "Quick system summary of a host (uname, uptime, disk, memory).",
      inputSchema: { host: z.string() },
    },
    async ({ host }) => {
      return guard(async () => {
        requireAccess(ctx, "host", findHost(ctx.vault, host).id);
        const out: string[] = [];
        for (const c of ["uname -a", "uptime", "df -h", "free -m"]) {
          out.push(`$ ${c}\n` + formatResult(await runCommand(ctx, client, host, c, 20, "get_host_info")));
        }
        return out.join("\n\n");
      });
    },
  );

  registerTool(
    "get_security_checklist",
    {
      description:
        "Get the security checklist: returns the list of target servers selected by the operator for security audit, their safety mode, online status, notes, and previous check history, plus security audit guidelines (auth logs, failed logins, listening ports, failed services, disk). Call this when asked to do a security check or audit checklist servers.",
    },
    async () =>
      guard(async () => {
        const items = ctx.vault.d.checklist || [];
        const enriched = items
          .map((item) => {
            const h = ctx.vault.d.hosts.find((x) => x.id === item.hostId);
            if (!h || !canAccess(ctx, "host", h.id)) return null;
            const online = ctx.monitor ? ctx.monitor.isOnline(h) : true;
            return {
              name: h.name,
              address: `${h.hostname}:${h.port}`,
              user: h.user,
              mode: h.mode,
              group: h.group,
              online,
              notes: item.notes,
              lastChecked: item.lastChecked,
              lastStatus: item.lastStatus,
              lastSummary: item.lastSummary,
            };
          })
          .filter(Boolean);

        return JSON.stringify(
          {
            checklist_servers: enriched,
            total_count: enriched.length,
            guidelines:
              "When instructed to perform a security check: For each server in checklist_servers (or each online server), inspect: 1) System uptime & OS version; 2) Active login sessions and recent logins; 3) Authentication logs (failed SSH logins, invalid users); 4) Open listening network ports; 5) Failed systemd services; 6) Disk space and memory. You can use 'run_security_check' to perform this audit automatically per host, or use 'run_command' / 'read_file' to drill down deeper into specific logs.",
          },
          null,
          2,
        );
      }),
  );

  registerTool(
    "run_security_check",
    {
      description:
        "Run an automated read-only security check on a host (inspecting auth logs, failed SSH logins, listening ports, failed services, uptime, and disk usage). Returns a structured security audit report and updates the checklist status.",
      inputSchema: {
        host: z.string().describe("Host name from get_security_checklist or list_hosts"),
        focus: z.enum(["all", "auth", "ports", "services", "system"]).default("all").optional().describe("Optional area of focus"),
      },
    },
    async ({ host, focus }) =>
      guard(async () => {
        const res = await runHostSecurityAudit(ctx, client, host, focus ?? "all");
        return res.report;
      }),
  );

  registerTool(
    "list_clusters",
    { title: "List Kubernetes clusters", annotations: { readOnlyHint: true, openWorldHint: false }, description: "List the Kubernetes clusters available to the kubectl tool (name, context, default namespace, safety mode). Never returns credentials." },
    async () =>
      guard(async () => JSON.stringify(ctx.vault.d.clusters.filter(c => canAccess(ctx, "cluster", c.id)).map((c) => ({ name: c.name, context: c.context, namespace: c.namespace, mode: c.mode, group: c.group })), null, 2)),
  );

  registerTool(
    "kubectl",
    {
      title: "Run kubectl",
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
      description:
        "Run kubectl against a stored cluster. Pass the arguments WITHOUT the leading 'kubectl' (e.g. 'get pods -A', 'describe node n1', 'logs deploy/api --tail=100'); start with the subcommand, flags after it. No shell: pipes/redirects do not work, use -o jsonpath or -o json instead. Cluster safety mode applies: read-only clusters accept only get/describe/logs/top/events/explain/version/api-resources/auth can-i/rollout status (no Secrets, no watch/follow); approval clusters wait for the operator to approve in the web UI. To apply or create from YAML, pass it in 'manifest' and use '-f -'.",
      inputSchema: {
        cluster: z.string().describe("Cluster name from list_clusters"),
        args: z.string().min(1).describe("kubectl arguments, without the 'kubectl' prefix"),
        manifest: z.string().max(500_000).optional().describe("YAML/JSON piped to stdin; use together with '-f -'"),
        timeout_seconds: z.number().int().min(1).max(600).default(60).optional(),
      },
    },
    async ({ cluster, args, manifest, timeout_seconds }) =>
      guard(async () => formatResult(await runKube(ctx, client, cluster, args, manifest, timeout_seconds ?? 60))),
  );

  if (ctx.shares) {
    registerTool('list_shared_resources', { description: 'List active shared aliases and permitted operation IDs; never connection credentials.' }, async () => guard(async () => JSON.stringify(ctx.shares!.list(identityContext.getStore()!.userId))));
    registerTool('run_shared_operation', { description: 'Execute an operation on a shared resource. Limited shares require operation_id. Other shares accept command, subject to owner policies and approval.', inputSchema: { share_id: z.string(), operation_id: z.string().optional(), command: z.string().optional(), timeout_seconds: z.number().int().min(1).max(600).default(60) } }, async ({ share_id, operation_id, command, timeout_seconds }) => guard(async () => formatResult(await ctx.shares!.execute(ctx, identityContext.getStore()!.userId, share_id, operation_id, command, timeout_seconds))));
  }
  return { server, toolNames, toolErrors };
}

const rpcMethods = new Set(["initialize", "ping", "tools/list", "tools/call", "notifications/initialized", "notifications/cancelled"]);
const diagnosticRoutes = new Set(["mcp", "token", "authorize", "register", "revoke"]);
const oauthRedirectErrors = new Set(["invalid_request", "invalid_client", "unauthorized_client", "access_denied", "unsupported_response_type", "invalid_scope", "server_error", "temporarily_unavailable"]);
const transportReasons = new Map([
  ["Not Acceptable:", "invalid_accept"], ["Unsupported Media Type:", "invalid_content_type"],
  ["Parse error:", "invalid_rpc"], ["Invalid Request:", "invalid_request"],
  ["Bad Request: Unsupported protocol version:", "unsupported_protocol_version"],
  ["Failed to send", "response_send_failed"],
]);
type McpRequestDiagnostics = {
  id: string;
  started: number;
  route: string;
  reason?: string;
  error?: unknown;
};

function logRequest(event: string, info: McpRequestDiagnostics, fields: Parameters<typeof diagnostic>[2] = {}) {
  diagnostic("mcp", event, {
    request_id: info.id, route: info.route, duration_ms: Math.round(performance.now() - info.started), ...fields,
  });
}

export function startMcp(ctx: Ctx, port: number, bind = "127.0.0.1", oauth?: OAuthProvider, opts: { adminPort?: number } = {}) {
  const app = express();
  app.disable("x-powered-by");
  app.use((req, res, next) => {
    const route = req.path.toLowerCase().replace(/^\/|\/$/g, "");
    if (!diagnosticRoutes.has(route)) return next();
    const info: McpRequestDiagnostics = { id: randomUUID(), started: performance.now(), route };
    res.locals.mcpDiagnostics = info;
    res.setHeader("X-Request-Id", info.id);
    const http_method = ["POST", "GET", "DELETE", "HEAD", "OPTIONS"].includes(req.method) ? req.method : "other";
    res.on("finish", () => {
      if (route === "authorize" && res.statusCode >= 300 && res.statusCode < 400) {
        const location = res.getHeader("Location");
        const error = typeof location === "string" ? URL.parse(location, oauth?.issuer)?.searchParams.get("error") : null;
        if (error && oauthRedirectErrors.has(error)) logRequest("oauth_redirect_error", info, { http_method, status: res.statusCode, reason: error });
      }
      if (res.statusCode < 400 || (route === "mcp" && (res.statusCode === 405 || (res.statusCode === 401 && !req.headers.authorization)))) return;
      logRequest("http_error", info, { http_method, status: res.statusCode, reason: info.reason, ...(info.error === undefined ? {} : errorFields(info.error)) });
    });
    res.on("close", () => {
      if (!res.writableFinished) logRequest("request_interrupted", info, { http_method });
    });
    next();
  });
  app.use((req, res, next) => {
    if (ctx.integrity && !ctx.integrity.check(req.path.startsWith('/identity'))) return void res.status(503).json({ error: 'Application integrity verification failed. Do not enter passwords. Reinstall from a trusted build.' });
    next();
  });
  app.use(express.json({ limit: "1mb" }));

  if (!oauth) throw new Error("OAuth provider required");
  if (ctx.identities !== oauth.store) throw new Error("MCP identity store must match OAuth provider");
  const adminUrl = () => {
    const url = new URL('/', oauth.issuer);
    if (url.protocol === 'http:') url.port = String(opts.adminPort ?? 7777);
    return url;
  };
  app.use((req, res, next) => {
    const hosts = new Set([oauth.issuer.host, oauth.resource.host, `127.0.0.1:${req.socket.localPort}`, `localhost:${req.socket.localPort}`]);
    if (!hosts.has(req.headers.host ?? '')) return void res.status(403).json({ error: 'forbidden host' });
    if (req.headers.origin) {
      try { if (![oauth.issuer.origin, oauth.resource.origin, `http://127.0.0.1:${req.socket.localPort}`, `http://localhost:${req.socket.localPort}`].includes(req.headers.origin)) throw new Error(); }
      catch { return void res.status(403).json({ error: 'forbidden origin' }); }
    }
    next();
  });
  // Browser links from OAuth must reach the vault UI, including non-default ports.
  // This does not forward POST bodies or allow a request-supplied redirect target.
  app.get('/', (_req, res) => { res.setHeader('Cache-Control', 'no-store'); res.redirect(303, adminUrl().protocol === 'https:' ? new URL('/identity/', oauth.issuer).href : adminUrl().href); });
  app.get(/^\/identity\/admin(?:\/|$)/i, (req, res) => { res.setHeader('Cache-Control', 'no-store'); if (oauth.issuer.protocol === 'https:') return void res.status(404).send('Instance administration is available on the local admin port'); res.redirect(303, new URL(req.originalUrl, adminUrl()).href); });
  app.use("/identity", identityRouter(ctx, oauth));
  const createAuthRouter = () => {
    const options = { provider: oauth, issuerUrl: oauth.issuer, resourceServerUrl: oauth.resource, scopesSupported: [MCP_SCOPE], resourceName: "MCP SSH" };
    const router = express.Router();
    router.use("/.well-known/oauth-authorization-server", metadataHandler({
      ...createOAuthMetadata(options), scopes_supported: OAUTH_SCOPES, revocation_endpoint_auth_methods_supported: ["client_secret_post", "none"],
    }));
    router.use(mcpAuthRouter(options));
    return router;
  };
  let authOrigin = oauth.issuer.href + oauth.resource.href;
  let authRouter = createAuthRouter();
  app.use((req, res, next) => {
    const current = oauth.issuer.href + oauth.resource.href;
    if (current !== authOrigin) { authRouter = createAuthRouter(); authOrigin = current; }
    authRouter(req, res, next);
  });
  const failures = new Map<string, { n: number; until: number }>();

  app.use("/mcp", async (req, res, next) => {
    const ip = req.ip ?? "?";
    const f = failures.get(ip);
    const m = /^Bearer (.+)$/.exec(req.headers.authorization ?? "");
    const info: McpRequestDiagnostics | undefined = res.locals.mcpDiagnostics;
    const challenge = `Bearer resource_metadata="${getOAuthProtectedResourceMetadataUrl(oauth.resource)}", scope="${MCP_SCOPE}"`;
    if (!req.headers.authorization) {
      res.setHeader("WWW-Authenticate", challenge);
      return void res.status(401).json({ error: "unauthorized" });
    }
    try {
      if (m) {
        const tok = await oauth.verifyAccessToken(m[1]);
        identityContext.run({ userId: String(tok.extra.userId), clientId: tok.clientId, token: m[1] }, next);
        return;
      }
    } catch (error) {
      if (!(error instanceof InvalidTokenError)) {
        if (info) info.reason = "oauth_verification_failed";
        return next(error);
      }
    }
    // Authenticate first: other clients sharing a proxy IP cannot block valid tokens.
    if (f && f.n >= 10 && Date.now() < f.until) {
      if (info) info.reason = "oauth_rate_limited";
      return void res.status(429).json({ error: "too many failures" });
    }
    const cur = f ?? { n: 0, until: 0 };
    failures.set(ip, { n: cur.until > Date.now() ? cur.n + 1 : 1, until: Date.now() + 60000 });
    try { ctx.audit.log({ client: ip, host: "-", action: `mcp-auth ${req.method}`, outcome: "401 invalid credentials" }); }
    catch (error) { if (info) logRequest("audit_write_failed", info, errorFields(error)); }
    if (info) info.reason = "invalid_credentials";
    res.setHeader("WWW-Authenticate", `${challenge}, error="invalid_token"`);
    res.status(401).json({ error: "unauthorized" });
  });

  app.post("/mcp", async (req, res) => {
    const principal = identityContext.getStore()!;
    const info: McpRequestDiagnostics = res.locals.mcpDiagnostics;
    if (req.body?.method === 'initialize' || req.body?.method === 'tools/list') {
      const action = 'mcp ' + req.body.method, started = Date.now();
      res.on('finish', () => {
        try { ctx.audit.log({ client: req.ip ?? '?', userId: principal.userId, clientId: principal.clientId, host: '-', action, outcome: String(res.statusCode), ms: Date.now() - started }); }
        catch (error) { logRequest("audit_write_failed", info, errorFields(error)); }
      });
    }
    const { server, toolNames, toolErrors } = buildServer(ctx, principal.clientId, adminUrl().href);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    const calls = new Map((Array.isArray(req.body) ? req.body : [req.body]).filter(isJSONRPCRequest).map(message => [message.id, message]));
    server.server.onerror = error => {
      const reason = [...transportReasons].find(([prefix]) => error.message.startsWith(prefix))?.[1] ?? "sdk_failure";
      logRequest("transport_error", info, { reason, ...errorFields(error) });
    };
    const send = transport.send.bind(transport);
    transport.send = async (message, options) => {
      const incoming = "id" in message && message.id !== undefined ? calls.get(message.id) : undefined;
      const method = incoming?.method;
      const rpc_method = method && rpcMethods.has(method) ? method : "other";
      const name = method === "tools/call" ? incoming?.params?.name : undefined;
      const tool = typeof name === "string" && toolNames.has(name) ? name : undefined;
      if ("error" in message) logRequest("rpc_error", info, { rpc_method, tool, rpc_code: message.error.code });
      if ("result" in message && message.result.isError === true) {
        const result = message.result;
        const locked = result.structuredContent && typeof result.structuredContent === "object" &&
          "code" in result.structuredContent && result.structuredContent.code === "VAULT_LOCKED";
        const content = Array.isArray(result.content) ? result.content[0]?.text : undefined;
        const invalidArguments = typeof content === "string" && content.startsWith("Input validation error:");
        const reason = locked ? "vault_locked" : toolErrors.has(result) ? "execution_failed" : invalidArguments ? "invalid_tool_arguments" : "sdk_tool_error";
        logRequest("tool_error", info, { rpc_method, tool, reason, ...(toolErrors.has(result) ? errorFields(toolErrors.get(result)) : {}) });
      }
      await send(message, options);
    };
    res.on("close", () => {
      void server.close().catch(error => logRequest("transport_close_failed", info, errorFields(error)));
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  // Discovery probes (e.g. OAuth protected-resource metadata) get a JSON 404 instead of an HTML page.
  app.use("/.well-known", (_req, res) => res.status(404).json({ error: "not_found" }));

  const notAllowed = (_: express.Request, res: express.Response) =>
    res.status(405).json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed" }, id: null });
  app.get("/mcp", notAllowed);
  app.delete("/mcp", notAllowed);

  const reportHttpError: ErrorRequestHandler = (error, _req, res, next) => {
    const info: McpRequestDiagnostics | undefined = res.locals.mcpDiagnostics;
    if (!info) return next(error);
    info.error = error;
    if (res.headersSent) {
      logRequest("http_stream_failed", info, errorFields(error));
      res.destroy();
      return;
    }
    const status = error?.status >= 400 && error.status < 500 && Number.isInteger(error.status) ? error.status : 500;
    info.reason ??= error?.type === "entity.parse.failed" ? "invalid_json" : error?.type === "entity.too.large" ? "body_too_large" : status < 500 ? "invalid_request" : "request_failed";
    res.status(status).json({ error: status < 500 ? "Invalid request" : "Internal error", request_id: info.id });
  };
  app.use(reportHttpError);

  return app.listen(port, bind, () => console.log(`MCP endpoint  http://${bind}:${port}/mcp  (expose THIS port via tunnel)`));
}
