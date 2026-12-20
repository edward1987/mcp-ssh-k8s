import { randomUUID, X509Certificate } from "node:crypto";
import { isIP } from "node:net";
import { z } from "zod";
import type { Vault, VaultData } from "../vault/store.js";

export const transports = ["ssh", "api", "api-ssl", "rest"] as const;
export const transportSchema = z.enum(transports);
export type RouterTransport = typeof transports[number];
const port = z.number().int().min(1).max(65535).optional();
const routerInput = z.object({
  name: z.string().trim().min(1).max(255),
  hostname: z.string().transform((value, ctx) => {
    const host = normalizeRouterHost(value);
    if (!host) { ctx.addIssue({ code: "custom", message: "Use a DNS name, IPv4 or IPv6 address without a port." }); return z.NEVER; }
    return host;
  }),
  user: z.string().trim().min(1).max(255).regex(/^[^:\x00-\x1f\x7f]+$/),
  group: z.string().trim().max(255).optional(),
  note: z.string().trim().max(4096).optional(),
  password: z.string().max(4096).optional(),
  clearPassword: z.boolean().optional(),
  sshKeyId: z.string().max(100).optional(),
  ca: z.string().trim().max(65536).optional(),
  preferred: transportSchema,
  ports: z.object({ ssh: port, api: port, "api-ssl": port, rest: port }),
  restHttp: z.boolean().optional(),
  mcpRead: z.boolean().optional(),
});

export interface Router extends Omit<z.output<typeof routerInput>, "clearPassword"> {
  id: string;
  winboxPort?: number;
}
export const storedRouterSchema = routerInput.omit({ clearPassword: true }).extend({
  id: z.uuid(), winboxPort: port,
});

export function normalizeRouterHost(address: string) {
  const host = address.trim().replace(/^\[([^\]]+)\]$/, "$1").toLowerCase();
  if (host.includes("%")) return;
  if (isIP(host) === 6) return new URL(`http://[${host}]`).hostname.slice(1, -1);
  if (isIP(host) === 4) return host;
  const dns = host.replace(/\.$/, "");
  if (dns.length <= 253 && !/^[\d.]+$/.test(dns) &&
      dns.split(".").every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(label))) return dns;
}

export function routerPort(router: Router, transport: RouterTransport) {
  return router.ports[transport] ?? { ssh: 22, api: 8728, "api-ssl": 8729, rest: router.restHttp ? 80 : 443 }[transport];
}

export function publicRouter({ password, ca, ...router }: Router) {
  return { ...router, hasPassword: password !== undefined, hasCa: !!ca };
}

export function routers(data: VaultData): Router[] { return data.mikrotik ?? []; }
const key = (router: Pick<Router, "hostname" | "user">) => JSON.stringify([router.hostname, router.user]);

export function findRouter(data: VaultData, id: string) {
  const router = routers(data).find(item => item.id === id);
  if (!router) throw new Error("MikroTik device not found.");
  return router;
}

function save(vault: Vault, next: Router[], resetPin?: string) {
  const data = vault.d;
  const prior = data.mikrotik;
  const pins = data.knownHosts;
  data.mikrotik = next;
  if (resetPin) { data.knownHosts = { ...pins }; delete data.knownHosts[resetPin]; }
  try { vault.save(); }
  catch (error) { data.mikrotik = prior; data.knownHosts = pins; throw error; }
}

export function saveRouter(vault: Vault, input: unknown, id?: string) {
  const parsed = routerInput.safeParse(input);
  if (!parsed.success) throw new Error("Invalid MikroTik settings. Check the name, address, username and ports.");
  const { clearPassword, ...fields } = parsed.data;
  const items = routers(vault.d);
  const old = id ? findRouter(vault.d, id) : undefined;
  if (items.some(item => item.id !== id && key(item) === key(fields))) throw new Error("This address and username are already in the vault.");
  if (fields.sshKeyId && !vault.d.keys.some(item => item.id === fields.sshKeyId)) throw new Error("Select an SSH key from this vault.");
  if (fields.ca) {
    try { new X509Certificate(fields.ca); } catch { throw new Error("Enter a PEM certificate for TLS validation."); }
  }
  const router = {
    ...fields,
    id: old?.id ?? randomUUID(),
    winboxPort: old?.winboxPort,
    password: clearPassword ? undefined : fields.password ?? old?.password,
    ca: fields.ca ?? old?.ca,
  };
  const resetPin = old && (old.hostname !== router.hostname || routerPort(old, "ssh") !== routerPort(router, "ssh"));
  save(vault, old ? items.map(item => item.id === id ? router : item) : [...items, router], resetPin ? old.id : undefined);
  return publicRouter(router);
}

export function deleteRouter(vault: Vault, id: string) {
  findRouter(vault.d, id);
  save(vault, routers(vault.d).filter(item => item.id !== id), id);
}

export type ImportedRouter = Pick<Router, "hostname" | "user" | "name" | "group" | "note" | "winboxPort" | "password">;

export function mergeWinbox(vault: Vault, imported: ImportedRouter[]) {
  const items = new Map(routers(vault.d).map(item => [key(item), item]));
  let added = 0, updated = 0, passwordsAdded = 0;
  for (const [identity, entry] of new Map(imported.map(item => [key(item), item]))) {
    const old = items.get(identity);
    if (old) {
      updated++;
      if (entry.password !== undefined && old.password === undefined) passwordsAdded++;
      items.set(identity, {
        ...old, ...entry, password: old.password ?? entry.password,
        name: entry.name !== entry.hostname ? entry.name : old.name, group: entry.group ?? old.group, note: entry.note ?? old.note,
      });
    } else {
      added++;
      if (entry.password !== undefined) passwordsAdded++;
      items.set(identity, { ...entry, id: randomUUID(), preferred: "ssh", ports: {} });
    }
  }
  if (added || updated) save(vault, [...items.values()]);
  return { added, updated, passwordsAdded };
}
