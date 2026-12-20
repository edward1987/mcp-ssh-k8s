import { identityContext } from "./auth/context.js";
import { appendFileSync, existsSync, mkdirSync, openSync, readSync, fstatSync, closeSync, chmodSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname } from "node:path";

export interface AuditEntry {
  ts: string;
  id?: string;
  vaultId?: string;
  resourceId?: string;
  resourceType?: 'host' | 'cluster';
  group?: string;
  source?: 'ai' | 'operator';
  executed?: boolean;
  userId?: string;
  clientId?: string;
  client: string;
  host: string;
  action: string;
  command?: string;
  mode?: string;
  outcome: string;
  exitCode?: number | null;
  ms?: number;
}

/** Best-effort redaction of common inline credentials; avoid putting secrets in commands. */
export function redactAudit(value: string): string {
  return value.replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, "[REDACTED KEY]")
    .replace(/(\b(?:Bearer|Basic)\s+)\S+/gi, "$1[REDACTED]")
    .replace(/((?:--?|\b)(?:password|passwd|token|api[-_]?key|client[-_]?secret|secret|authorization)(?:\s*=\s*|\s+))('[^']*'|"[^"]*"|[^\s;&|]+)/gi, "$1[REDACTED]")
    .replace(/(https?:\/\/)[^\s/@]+:[^\s/@]+@/gi, "$1[REDACTED]@")
    .slice(0, 20_000);
}

export interface AuditQuery {
  page?: number; limit?: number; commandsOnly?: boolean;
  host?: string; vaultId?: string; client?: string; resourceType?: string;
  outcome?: string; source?: string; mode?: string; group?: string; search?: string; from?: string; to?: string;
}
export function auditOutcome(e: AuditEntry) {
  if (e.outcome.startsWith('blocked')) return 'blocked';
  if (e.outcome === 'denied') return 'denied';
  if (e.outcome === 'timeout') return 'timeout';
  if (e.outcome === 'ok' && (e.exitCode == null || e.exitCode === 0)) return 'ok';
  return 'error';
}
export class Audit {
  constructor(private path: string, private isolated = false) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32' && existsSync(path)) chmodSync(path, 0o600);
  }
  log(e: Omit<AuditEntry, "ts">) {
    const safe = Object.fromEntries(Object.entries(e).map(([key, value]) => [key, typeof value === 'string' ? redactAudit(value) : value]));
    appendFileSync(this.path, JSON.stringify({ ts: new Date().toISOString(), id: randomUUID(), ...safe, userId: e.userId ?? identityContext.getStore()?.userId, clientId: e.clientId ?? identityContext.getStore()?.clientId }) + "\n", { mode: 0o600 });
  }
  /** Read newest first with bounded memory, including history beyond the old 4 MiB tail. */
  private *entries(): Generator<AuditEntry> {
    if (!existsSync(this.path)) return;
    const fd = openSync(this.path, 'r');
    try {
      let position = fstatSync(fd).size, carry = Buffer.alloc(0), oversized = false;
      while (position > 0) {
        const length = Math.min(position, 64 * 1024); position -= length;
        const chunk = Buffer.alloc(length); readSync(fd, chunk, 0, length, position);
        const data = Buffer.concat([chunk, carry]);
        let end = data.length;
        for (let i = data.length - 1; i >= 0; i--) if (data[i] === 10) {
          const line = data.subarray(i + 1, end); end = i;
          if (oversized) { oversized = false; continue; }
          if (!line.length || line.length > 256 * 1024) continue;
          try { const e = JSON.parse(line.toString('utf8')); if (typeof e.ts === 'string' && typeof e.action === 'string' && typeof e.outcome === 'string') yield e; } catch { /* An interrupted last append must not hide earlier records. */ }
        }
        carry = Buffer.from(data.subarray(0, end));
        if (carry.length > 256 * 1024) { carry = Buffer.alloc(0); oversized = true; }
      }
      if (!oversized && carry.length) try { const e = JSON.parse(carry.toString('utf8')); if (typeof e.ts === 'string' && typeof e.action === 'string' && typeof e.outcome === 'string') yield e; } catch {}
    } finally { closeSync(fd); }
  }
  private visible(e: AuditEntry) {
    const user = identityContext.getStore()?.userId;
    return !this.isolated || (!!user && e.userId === user);
  }
  tail(n = 200): AuditEntry[] {
    const rows: AuditEntry[] = [], limit = Math.min(1000, Math.max(1, n));
    for (const e of this.entries()) if (this.visible(e)) { rows.push(e); if (rows.length >= limit) break; }
    return rows;
  }
  query(q: AuditQuery = {}) {
    const page = Number.isInteger(q.page) && q.page! > 0 ? Math.min(q.page!, 100000) : 1;
    const limit = Number.isInteger(q.limit) && q.limit! > 0 ? Math.min(q.limit!, 200) : 50;
    const rows: AuditEntry[] = [];
    const facets = { hosts: new Set<string>(), clients: new Set<string>(), vaults: new Set<string>(), groups: new Set<string>() };
    const search = q.search?.toLowerCase();
    let total = 0;
    for (const raw of this.entries()) {
      if (!this.visible(raw) || (q.commandsOnly !== false && !raw.command)) continue;
      const e = { ...raw, resourceType: raw.resourceType ?? (raw.host?.startsWith('k8s:') ? 'cluster' : 'host'), source: raw.source ?? (raw.clientId === 'admin-ui' || raw.clientId === 'identity-ui' ? 'operator' : 'ai') };
      if (e.host) facets.hosts.add(e.host);
      if (e.clientId || e.client) facets.clients.add(e.clientId || e.client);
      if (e.vaultId) facets.vaults.add(e.vaultId);
      if (e.group) facets.groups.add(e.group);
      if ((q.host && q.host !== e.host && q.host !== e.resourceId) || (q.vaultId && q.vaultId !== e.vaultId) || (q.client && q.client !== (e.clientId || e.client)) || (q.resourceType && q.resourceType !== e.resourceType) || (q.source && q.source !== e.source) || (q.mode && q.mode !== e.mode) || (q.group && q.group !== e.group) || (q.outcome && q.outcome !== auditOutcome(e))) continue;
      if ((q.from && e.ts < q.from) || (q.to && e.ts > q.to)) continue;
      if (search && ![e.command, e.host, e.action, e.clientId, e.client, e.group].some(v => v?.toLowerCase().includes(search))) continue;
      if (total >= (page - 1) * limit && rows.length < limit) rows.push(e);
      total++;
    }
    return { rows, total, page, limit, pages: Math.ceil(total / limit), facets: Object.fromEntries(Object.entries(facets).map(([key, values]) => [key, [...values].sort()])) };
  }
}
