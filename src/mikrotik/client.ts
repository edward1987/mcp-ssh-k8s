import { once } from "node:events";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect, isIP, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { z } from "zod";
import { runSsh } from "../ssh/exec.js";
import { diagnostic, errorFields } from "../diagnostics.js";
import { identityContext } from "../auth/context.js";
import type { Ctx } from "../service.js";
import type { Vault } from "../vault/store.js";
import { routerPort, type Router, type RouterTransport } from "./inventory.js";

const commandPath = /^\/[a-z\d][a-z\d-]*(?:\/[a-z\d][a-z\d-]*)*$/;
const restPath = z.string().max(512).refine(path => {
  const [first, ...segments] = path.split("/");
  return first === "" && segments.length > 0 && segments.every(segment =>
    segment !== "" && segment !== "." && segment !== ".." && !/[%\\?#\x00-\x1f\x7f]/.test(segment));
});
const words = z.array(z.string().min(1).max(8192).regex(/^[=?][^\x00]*$/)).max(128).default([]);
const propertyName = z.string().min(1).max(255);
const stringValue = z.string().max(8192);
const queryProperties = z.record(propertyName, stringValue);
const bodyProperties = z.record(propertyName, z.union([
  stringValue, z.number(), z.boolean(), z.array(stringValue).max(128),
]));
export const routerOperation = z.discriminatedUnion("transport", [
  z.object({ transport: z.literal("ssh"), command: z.string().trim().min(1).max(8192) }),
  z.object({ transport: z.enum(["api", "api-ssl"]), command: z.string().max(512).regex(commandPath), words }),
  z.object({
    transport: z.literal("rest"), method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
    path: restPath, query: queryProperties.optional(), body: bodyProperties.optional(),
  }).refine(op => op.body === undefined || !["GET", "DELETE"].includes(op.method), "This REST method does not accept a body."),
]);
type RouterOperation = z.output<typeof routerOperation>;

const DEFAULT_TIMEOUT_MS = 15_000;

function frame(word: string) {
  const data = Buffer.from(word);
  const n = data.length;
  // The validated request word sizes use either one or two length bytes.
  if (n > 0x3fff) throw new Error("RouterOS API word is too long.");
  const prefix = n < 128 ? Buffer.from([n]) : Buffer.from([0x80 | (n >> 8), n & 255]);
  return Buffer.concat([prefix, data]);
}

class ApiReader {
  private readonly stream;
  private buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0);
  private offset = 0;
  private remaining: number;
  constructor(socket: Socket, limit: number) {
    this.stream = socket[Symbol.asyncIterator]();
    this.remaining = limit;
  }

  private async take(length: number) {
    if (length > this.remaining) throw new Error("RouterOS API response exceeds the output limit.");
    this.remaining -= length;
    if (this.buffer.length - this.offset >= length) {
      const start = this.offset;
      this.offset += length;
      return this.buffer.subarray(start, this.offset);
    }
    const output = Buffer.alloc(length);
    let written = 0;
    while (written < length) {
      const count = this.buffer.copy(output, written, this.offset, this.offset + length - written);
      this.offset += count;
      written += count;
      if (written === length) break;
      const chunk = await this.stream.next();
      if (chunk.done) throw new Error("RouterOS API closed the connection before replying.");
      this.buffer = chunk.value;
      this.offset = 0;
    }
    return output;
  }

  async sentence() {
    const result: string[] = [];
    for (;;) {
      const first = (await this.take(1))[0];
      let length: number;
      if (first < 0x80) length = first;
      else if (first < 0xc0) length = ((first & 0x3f) << 8) | (await this.take(1))[0];
      else if (first < 0xe0) length = ((first & 0x1f) << 16) | (await this.take(2)).readUInt16BE();
      else if (first < 0xf0) length = ((first & 0x0f) << 24) | (await this.take(3)).readUIntBE(0, 3);
      else if (first === 0xf0) length = (await this.take(4)).readUInt32BE();
      else throw new Error("RouterOS API returned an unsupported control byte.");
      if (!length) return result;
      result.push((await this.take(length)).toString("utf8"));
    }
  }
}

async function apiCall(router: Router, secure: boolean, command: string, attributes: string[], limit: number, signal: AbortSignal) {
  const host = router.hostname;
  const options = { host, port: routerPort(router, secure ? "api-ssl" : "api"), signal };
  const socket = secure ? tlsConnect({ ...options, servername: isIP(host) ? undefined : host, ca: router.ca || undefined }) : connect(options);
  try {
    await once(socket, secure ? "secureConnect" : "connect", { signal });
    const reader = new ApiReader(socket, limit + 4096);
    const exchange = async (requestWords: string[], login = false) => {
      socket.write(Buffer.concat([...requestWords.map(frame), Buffer.from([0])]));
      const rows: Record<string, string>[] = [];
      for (;;) {
        const [type, ...reply] = await reader.sentence();
        const fields = Object.fromEntries(reply.flatMap(word => {
          const end = word.indexOf("=", 1);
          return word.startsWith("=") && end > 1 ? [[word.slice(1, end), word.slice(end + 1)]] : [];
        }));
        if (type === "!trap" || type === "!fatal") {
          throw new Error(login ? "RouterOS API authentication rejected." : "RouterOS API rejected the command.");
        }
        if (type === "!done") {
          if (login && fields.ret) throw new Error("This router requires legacy RouterOS API authentication.");
          if (!login && reply.length) rows.push(fields);
          return rows;
        }
        if (type === "!re") rows.push(fields);
        else if (type !== "!empty") throw new Error("Unexpected RouterOS API reply.");
      }
    };
    await exchange(["/login", `=name=${router.user}`, `=password=${router.password}`], true);
    return await exchange([command, ...attributes]);
  } finally { socket.destroy(); }
}

async function restCall(router: Router, op: Extract<RouterOperation, { transport: "rest" }>, limit: number, signal: AbortSignal) {
  const query = op.query === undefined ? "" : `?${new URLSearchParams(op.query)}`;
  const body = op.body === undefined ? undefined : JSON.stringify(op.body);
  const path = op.path.split("/").map(encodeURIComponent).join("/");
  if (Buffer.byteLength(query) > 16_384 || (body && Buffer.byteLength(body) > 128_000)) throw new Error("RouterOS REST request is too large.");
  const request = router.restHttp ? httpRequest : httpsRequest;
  const response = await new Promise<import("node:http").IncomingMessage>((resolve, reject) => {
    const req = request({
      hostname: router.hostname, port: routerPort(router, "rest"), path: "/rest" + path + query,
      method: op.method, signal, ca: router.ca || undefined,
      headers: {
        Authorization: "Basic " + Buffer.from(`${router.user}:${router.password}`).toString("base64"),
        Accept: "application/json",
        ...(body === undefined ? {} : { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) }),
      },
    }, resolve);
    req.once("error", reject);
    req.end(body);
  });
  const status = response.statusCode ?? 502;
  if (status < 200 || status >= 300) {
    response.destroy();
    throw new Error(`RouterOS REST returned HTTP ${status}.`);
  }
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of response) {
    bytes += chunk.length;
    if (bytes > limit) { response.destroy(); throw new Error("RouterOS REST response exceeds the output limit."); }
    chunks.push(chunk);
  }
  if (bytes === 0) return null;
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown; }
  catch { throw new Error("RouterOS REST returned a response that was not JSON."); }
}

export async function executeRouter(vault: Vault, router: Router, op: RouterOperation): Promise<unknown> {
  const limit = vault.d.settings.maxOutputBytes;
  if (op.transport === "ssh") {
    if (!router.sshKeyId && router.password === undefined) throw new Error("Configure a password or an SSH key for this router.");
    const result = await runSsh(vault, {
      id: router.id, name: router.name, hostname: router.hostname, port: routerPort(router, "ssh"),
      user: router.user, password: router.password, keyId: router.sshKeyId, auth: router.sshKeyId ? "key" : "password",
      mode: "approval", allowlist: [],
    }, op.command, DEFAULT_TIMEOUT_MS / 1000);
    if (result.timedOut) throw new Error("RouterOS SSH request timed out.");
    if ((result.exitCode !== null && result.exitCode !== 0) || result.stderr) throw new Error("RouterOS SSH command failed.");
    return { output: result.stdout, truncated: result.truncated };
  }
  if (router.password === undefined) throw new Error("Configure a password for API and REST authentication.");
  const signal = AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
  if (op.transport === "rest") return restCall(router, op, limit, signal);
  const length = op.words.reduce((total, word) => total + Buffer.byteLength(word), 0);
  if (length > 128_000) throw new Error("RouterOS API request is too large.");
  return apiCall(router, op.transport === "api-ssl", op.command, op.words, limit, signal);
}

export const routerChecks = ["identity", "resource", "interfaces"] as const;
export function inspectRouter(vault: Vault, router: Router, transport: RouterTransport, check: typeof routerChecks[number]) {
  const path = { identity: "/system/identity", resource: "/system/resource", interfaces: "/interface" }[check];
  if (transport === "ssh") return executeRouter(vault, router, { transport, command: "/" + path.slice(1).replaceAll("/", " ") + " print" });
  if (transport === "rest") return executeRouter(vault, router, { transport, method: "GET", path });
  return executeRouter(vault, router, { transport, command: path + "/print", words: [] });
}

export async function auditRouterOperation<T>(ctx: Ctx, router: Router, transport: RouterTransport, command: string, run: () => Promise<T>) {
  const principal = identityContext.getStore();
  const started = Date.now();
  const data = ctx.vault.d;
  const record = (outcome: "ok" | "error") => {
    try {
      ctx.audit.log({
        host: router.name, resourceId: router.id, group: router.group, vaultId: principal?.vaultId,
        client: principal?.clientId ?? "-", source: principal?.operator ? "operator" : "ai",
        action: `mikrotik-${transport}`, command, executed: true, outcome, ms: Date.now() - started,
      });
    } catch (error) { diagnostic("mikrotik", "audit_write_failed", { transport, ...errorFields(error) }); }
  };
  try {
    const result = await run();
    if (ctx.vault.d !== data) throw new Error("Vault changed during the MikroTik request.");
    record("ok");
    return result;
  } catch (error) {
    record("error");
    diagnostic("mikrotik", "request_failed", { transport, ...errorFields(error) });
    throw error;
  }
}
