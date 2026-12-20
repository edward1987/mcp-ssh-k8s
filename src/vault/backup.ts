import { z } from 'zod';
import { decrypt, deriveKey, type VaultFile } from './crypto.js';
import type { VaultData } from './store.js';
import { storedRouterSchema } from '../mikrotik/inventory.js';

const base64 = z.string().regex(/^[A-Za-z0-9+/]*={0,2}$/);
const encrypted = z.object({
  v: z.literal(1),
  kdf: z.object({ name: z.literal('scrypt'), N: z.literal(131072), r: z.literal(8), p: z.literal(1), salt: base64.refine(s => Buffer.from(s, 'base64').length === 16) }).strict(),
  nonce: base64.refine(s => Buffer.from(s, 'base64').length === 12),
  tag: base64.refine(s => Buffer.from(s, 'base64').length === 16),
  ct: base64.max(16 * 1024 * 1024),
}).strict();
export type Envelope = { version: 1; password: VaultFile; recovery: VaultFile };
const backup = z.object({
  format: z.literal('mcp-ssh-vault'), version: z.literal(1),
  name: z.string().trim().min(1).max(100), exportedAt: z.string().datetime(),
  vault: encrypted,
  envelope: z.object({ version: z.literal(1), password: encrypted, recovery: encrypted }).strict(),
}).strict();
export interface VaultBackup { format: 'mcp-ssh-vault'; version: 1; name: string; exportedAt: string; vault: VaultFile; envelope: Envelope }
const mode = z.enum(['read-only', 'approval', 'free']);
const resource = { id: z.string().min(1).max(200), name: z.string().min(1).max(200), group: z.string().optional() };
const dataSchema = z.object({
  mikrotik: z.array(storedRouterSchema).optional(),
  hosts: z.array(z.object({ ...resource, hostname: z.string().min(1), port: z.number().int().min(1).max(65535), user: z.string().min(1), auth: z.enum(['key', 'password']), keyId: z.string().optional(), password: z.string().optional(), mode, allowlist: z.array(z.string()), tags: z.array(z.string()).optional() }).passthrough()),
  keys: z.array(z.object({ id: resource.id, name: resource.name, privateKey: z.string(), passphrase: z.string().optional(), publicKey: z.string().optional() }).passthrough()),
  clusters: z.array(z.object({ ...resource, kubeconfig: z.string().min(1), context: z.string().optional(), namespace: z.string().optional(), mode }).passthrough()),
  knownHosts: z.record(z.string(), z.string()),
  settings: z.object({ autoLockMinutes: z.number().int().min(0).max(1440), maxOutputBytes: z.number().int().min(1024).max(10_000_000), approvalTimeoutSec: z.number().int().min(10).max(600) }).passthrough(),
  checklist: z.array(z.object({ hostId: z.string(), addedAt: z.string(), notes: z.string().optional(), lastChecked: z.string().optional(), lastStatus: z.enum(['ok', 'warning', 'error']).optional(), lastSummary: z.string().optional() }).passthrough()),
  tokens: z.array(z.object({ id: z.string(), name: z.string(), hash: z.string(), created: z.string() })),
  sharedRefs: z.array(z.string()).optional(),
}).passthrough();

/** Authenticate both encrypted layers before creating any destination files. */
export async function validateBackup(input: unknown, password: string): Promise<{ archive: VaultBackup; secret: string; data: VaultData }> {
  const parsed = backup.safeParse(input);
  if (!parsed.success) throw new Error('Invalid or unsupported vault backup');
  const archive = parsed.data;
  const wrapped = archive.envelope.password;
  const key = await deriveKey(password.slice(0, 1024), Buffer.from(wrapped.kdf.salt, 'base64'), wrapped.kdf);
  let secret: string;
  try { secret = decrypt(key, wrapped); } catch { throw new Error('Wrong vault password or damaged backup'); } finally { key.fill(0); }
  const file = archive.vault;
  const vaultKey = await deriveKey(secret, Buffer.from(file.kdf.salt, 'base64'), file.kdf);
  try {
    const data = dataSchema.parse(JSON.parse(decrypt(vaultKey, file))) as VaultData;
    for (const rows of [data.hosts, data.keys, data.clusters, data.mikrotik ?? []]) if (new Set(rows.map(r => r.id)).size !== rows.length) throw new Error();
    if (data.hosts.some(h => h.auth === 'key' && !data.keys.some(k => k.id === h.keyId))) throw new Error();
    if (data.mikrotik?.some(router => router.sshKeyId && !data.keys.some(key => key.id === router.sshKeyId))) throw new Error();
    return { archive, secret, data };
  } catch { throw new Error('Damaged or invalid vault data'); } finally { vaultKey.fill(0); }
}
