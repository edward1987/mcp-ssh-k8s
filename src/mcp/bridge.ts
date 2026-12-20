import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { BridgeOAuth } from "./oauthClient.js";
import { StreamableHTTPClientTransport, StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { isJSONRPCRequest } from "@modelcontextprotocol/sdk/types.js";
import { randomUUID } from "node:crypto";
import { diagnostic, errorFields } from "../diagnostics.js";

function httpStatus(error: unknown) {
  const status = error instanceof StreamableHTTPError ? error.code : undefined;
  return typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599 ? status : undefined;
}

/** Relay the protocol to the running gateway; all token, vault and policy checks stay there. */
export async function startStdioBridge(endpoint: string, token = "") {
  const url = new URL(endpoint);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error("Invalid MCP_SSH_URL");
  if (token) throw new Error("Static tokens are no longer supported. Remove MCP_SSH_TOKEN and sign in with OAuth.");
  if (url.protocol !== "https:" && !["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)) throw new Error("Remote MCP requires HTTPS");
  const oauth = new BridgeOAuth(endpoint);
  await oauth.prepare();
  const http = new StreamableHTTPClientTransport(url, {
    authProvider: oauth,
  });
  const stdio = new StdioServerTransport();
  let closing = false;
  const close = async () => {
    if (closing) return;
    closing = true;
    process.stdin.off("end", onEnd);
    process.off("SIGINT", onEnd);
    process.off("SIGTERM", onEnd);
    oauth.close();
    await Promise.allSettled([http.close(), stdio.close()]);
  };
  const onEnd = () => { void close(); };
  const relay = async (message: Parameters<typeof http.send>[0]) => {
    const started = performance.now();
    let phase = "send";
    try {
      try { await http.send(message); }
      catch (error) {
        if (!(error instanceof UnauthorizedError) || closing) throw error;
        phase = "oauth_reauthentication";
        const code = await oauth.authorizationCode();
        await http.finishAuth(code);
        phase = "retry";
        await http.send(message);
      }
    } catch (error) {
      if (closing) return;
      const requestId = randomUUID();
      const status = httpStatus(error);
      diagnostic("mcp_stdio", "relay_failed", {
        request_id: requestId, phase, status, duration_ms: Math.round(performance.now() - started), ...errorFields(error),
      });
      if (!isJSONRPCRequest(message)) return;
      const explanation = phase === "oauth_reauthentication" || status === 401 ? "MCP OAuth sign-in failed or expired."
        : status === 429 ? "MCP gateway rate limit reached."
        : status && status >= 500 ? `MCP gateway returned HTTP ${status}.`
        : "MCP gateway connection failed.";
      await stdio.send({ jsonrpc: "2.0", id: message.id, error: { code: -32000, message: `${explanation} Diagnostic ID ${requestId}` } });
    }
  };
  const onStdioFailure = (error: unknown) => {
    if (!closing) diagnostic("mcp_stdio", "stdout_write_failed", errorFields(error));
    void close();
  };
  stdio.onmessage = message => { void relay(message).catch(onStdioFailure); };
  http.onmessage = (message) => {
    if ("result" in message && message.result && typeof message.result === "object" && "protocolVersion" in message.result && typeof message.result.protocolVersion === "string") {
      http.setProtocolVersion(message.result.protocolVersion);
    }
    void stdio.send(message).catch(onStdioFailure);
  };
  stdio.onerror = error => diagnostic("mcp_stdio", "stdin_error", errorFields(error));
  // The SDK also reports rejected send() calls here. Log background SSE errors;
  // relay() already reports foreground failures with a client-visible ID.
  http.onerror = error => {
    if (!closing && /^(?:SSE stream disconnected|Failed to reconnect|Maximum reconnection attempts)/.test(error.message)) {
      diagnostic("mcp_stdio", "sse_error", errorFields(error));
    }
  };
  http.onclose = onEnd;
  stdio.onclose = onEnd;
  process.stdin.once("end", onEnd);
  process.once("SIGINT", onEnd);
  process.once("SIGTERM", onEnd);
  try {
    await http.start();
    await stdio.start();
  } catch (error) {
    await close();
    throw error;
  }
  return close;
}
