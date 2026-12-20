import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { mkdirSync, rmSync } from 'node:fs';
import { IdentityStore } from '../auth/store.js';
import { Vault, type Host } from './store.js';

type Record = { id: string; owner: string; secret: string };

/** A separate server-unlocked vault, containing only explicitly selected host copies. */
export class AutomationVaults {
  private opened = new Map<string, Vault>();
  private busy = new Set<string>();
  constructor(private dir: string, private identities: IdentityStore) {
    mkdirSync(join(dir, 'automation'), { recursive: true, mode: 0o700 });
  }
  private record(owner: string) { this.identities.user(owner); return this.identities.get<Record>('automation-vault', owner); }
  async get(owner: string): Promise<Vault | undefined> {
    const record = this.record(owner);
    if (!record) return;
    let vault = this.opened.get(owner);
    if (vault?.unlocked) return vault;
    if (this.busy.has(owner)) throw new Error('Automation vault is being opened; retry');
    this.busy.add(owner);
    try {
      vault = new Vault(join(this.dir, 'automation', record.id + '.json'));
      await vault.unlock(this.identities.open(record.secret));
      if (this.record(owner)?.id !== record.id) { vault.lock(); throw new Error('Automation vault revoked'); }
      this.opened.set(owner, vault);
      return vault;
    } finally { this.busy.delete(owner); }
  }
  async configure(owner: string, source: Vault, hostIds: string[]) {
    this.identities.user(owner);
    if (!source.unlocked || !hostIds.length || new Set(hostIds).size !== hostIds.length) throw new Error('Select at least one distinct host from the open vault');
    const hosts = hostIds.map(id => { const h = source.d.hosts.find(h => h.id === id); if (!h) throw new Error('Host unavailable'); return structuredClone(h); });
    const keyIds = new Set(hosts.filter(h => h.auth === 'key').map(h => h.keyId));
    const keys = source.d.keys.filter(k => keyIds.has(k.id)).map(k => structuredClone(k));
    if (hosts.some(h => h.auth === 'key' && !keys.some(k => k.id === h.keyId))) throw new Error('Host key unavailable');
    const knownHosts = Object.fromEntries(hosts.filter(h => source.d.knownHosts[h.id]).map(h => [h.id, source.d.knownHosts[h.id]]));
    const snapshot = JSON.stringify({ hosts: source.d.hosts, keys: source.d.keys, knownHosts: source.d.knownHosts });
    if (this.busy.has(owner)) throw new Error('Automation vault operation in progress');
    this.busy.add(owner);
    const id = randomUUID(), secret = randomBytes(32).toString('base64url'), path = join(this.dir, 'automation', id + '.json');
    const vault = new Vault(path);
    try {
      await vault.create(secret);
      this.identities.user(owner);
      if (!source.unlocked || JSON.stringify({ hosts: source.d.hosts, keys: source.d.keys, knownHosts: source.d.knownHosts }) !== snapshot) throw new Error('Source vault changed or locked; retry');
      vault.d.hosts = hosts.map(h => ({ ...h, mode: 'free' as const }));
      vault.d.keys = keys; vault.d.knownHosts = knownHosts; vault.d.settings.autoLockMinutes = 0;
      vault.save(); vault.touch();
      const previous = this.record(owner);
      this.identities.put('automation-vault', owner, { id, owner, secret: this.identities.seal(secret) });
      this.opened.get(owner)?.lock(); this.opened.set(owner, vault);
      if (previous) { try { rmSync(join(this.dir, 'automation', previous.id + '.json'), { force: true }); } catch { /* orphan is encrypted */ } }
    } catch (error) { vault.lock(); rmSync(path, { force: true }); throw error; }
    finally { this.busy.delete(owner); }
  }
  revoke(owner: string) {
    this.identities.user(owner);
    if (this.busy.has(owner)) throw new Error('Automation vault operation in progress');
    const record = this.record(owner);
    this.identities.del('automation-vault', owner); this.opened.get(owner)?.lock(); this.opened.delete(owner);
    if (record) rmSync(join(this.dir, 'automation', record.id + '.json'), { force: true });
  }
  async list(owner: string): Promise<Pick<Host, 'id' | 'name' | 'hostname' | 'port' | 'user'>[]> {
    const vault = await this.get(owner);
    return vault?.d.hosts.map(({ id, name, hostname, port, user }) => ({ id, name, hostname, port, user })) ?? [];
  }
  lockAll() { for (const vault of this.opened.values()) vault.lock(); this.opened.clear(); }
}
