import { getSystemErrorMap } from "node:util";
import { fileURLToPath } from "node:url";

type Field = string | number | boolean | undefined;
const sourceRoot = fileURLToPath(new URL(".", import.meta.url)).replaceAll("\\", "/");
const sourceUrl = new URL(".", import.meta.url).href;
const errorCodes = new Set([
  ...Array.from(getSystemErrorMap().values(), ([code]) => code),
  "ERR_SQLITE_ERROR", "ERR_INVALID_URL", "CERT_HAS_EXPIRED",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "DEPTH_ZERO_SELF_SIGNED_CERT",
  "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "UND_ERR_SOCKET",
]);

/** Callers provide fixed labels, numeric metadata or locally generated identifiers. */
export function diagnostic(component: string, event: string, fields: Record<string, Field> = {}) {
  console.error(JSON.stringify({ ts: new Date().toISOString(), level: "error", component, event, ...fields }));
}

export function errorFields(error: unknown) {
  if (!(error instanceof Error)) return { error_type: "non_error" };
  const cause = error.cause instanceof Error ? error.cause : error;
  const code = (cause as NodeJS.ErrnoException).code;
  // Avoid messages and full stack traces. They can contain credentials and payloads.
  const location = typeof error.stack === "string" ? error.stack.split("\n").slice(1).map(frame => {
    const path = /^\s*at (?:.* \()?(.+):\d+:\d+\)?$/.test(frame) ? frame.replaceAll("\\", "/") : "";
    const root = path.includes(sourceUrl) ? sourceUrl : sourceRoot;
    if (!path.includes(root)) return;
    return /^(?:[\w-]+\/)*[\w-]+\.[jt]s:\d+:\d+/.exec(path.slice(path.indexOf(root) + root.length))?.[0];
  }).find(Boolean) : undefined;
  return {
    error_type: error instanceof SyntaxError ? "syntax_error" : error instanceof TypeError ? "type_error" : "error",
    error_code: code && errorCodes.has(code) ? code : undefined,
    location,
  };
}
