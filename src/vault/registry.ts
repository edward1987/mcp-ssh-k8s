import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { Vault, type VaultData } from './store.js';
import { deriveKey, encrypt, decrypt, newKdf, type VaultFile } from './crypto.js';
import { identityContext } from '../auth/context.js';
import type { IdentityStore } from '../auth/store.js';
import { protectCredentials } from '../auth/files.js';
import { validateBackup, type Envelope, type VaultBackup } from './backup.js';

export interface VaultRecord { id: string; owner: string; name: string; created: string }
async function wrap(secret: string, password: string) {
  if (password.length < 12 || password.length > 1024) throw new Error('Vault password must contain 12–1024 characters');
  const kdf = newKdf(), key = await deriveKey(password, Buffer.from(kdf.salt, 'base64'), kdf);
  try { return encrypt(key, kdf, secret); } finally { key.fill(0); }
}
async function unwrap(file: VaultFile, password: string) {
  const key = await deriveKey(password.slice(0, 1024), Buffer.from(file.kdf.salt, 'base64'), file.kdf);
  try { return decrypt(key, file); } catch { throw new Error('Wrong vault password or recovery key'); } finally { key.fill(0); }
}
export class PersonalVault extends Vault {
  private initializing = false;
  constructor(private filePath: string, private envelopePath: string, private opening: <T>(fn: () => Promise<T>) => Promise<T> = fn => fn()) { super(filePath); }
  override get exists() { return existsSync(this.envelopePath); }
  private envelope(): Envelope { return JSON.parse(readFileSync(this.envelopePath, 'utf8')); }
  private storeEnvelope(e: Envelope) { writeFileSync(this.envelopePath + '.tmp', JSON.stringify(e), { mode: 0o600 }); renameSync(this.envelopePath + '.tmp', this.envelopePath); }
  initialize(password: string) { return this.opening(() => this.initializeInner(password)); }
  private async initializeInner(password: string) {
    if (this.exists || this.initializing) throw new Error('Vault already exists or initialization in progress');
    this.initializing = true;
    try {
    const secret = randomBytes(32).toString('base64url'), recovery = randomBytes(32).toString('base64url');
    const envelope: Envelope = { version: 1, password: await wrap(secret, password), recovery: await wrap(secret, recovery) };
    await super.create(secret); this.storeEnvelope(envelope); return recovery;
    } finally { this.initializing = false; }
  }
  override async create(password: string) { await this.initialize(password); }
  override unlock(password: string) { return this.opening(async () => { await super.unlock(await unwrap(this.envelope().password, password)); }); }
  override async verifyPassword(password: string) { await unwrap(this.envelope().password, password); }
  override async changePassword(oldPassword: string, password: string) { const e = this.envelope(); const secret = await unwrap(e.password, oldPassword); e.password = await wrap(secret, password); this.storeEnvelope(e); }
  recover(recovery: string, password: string) { return this.opening(() => this.recoverInner(recovery, password)); }
  private async recoverInner(recovery: string, password: string) {
    const e = this.envelope(), secret = await unwrap(e.recovery, recovery);
    await super.verifyPassword(secret);
    const replacement = randomBytes(32).toString('base64url');
    e.password = await wrap(secret, password); e.recovery = await wrap(secret, replacement);
    this.storeEnvelope(e); await super.unlock(secret); return replacement;
  }
  async exportBackup(name: string, password: string): Promise<VaultBackup> {
    if (!this.unlocked) throw new Error('Vault locked');
    await this.verifyPassword(password);
    if (!this.unlocked) throw new Error('Vault locked');
    this.save();
    return { format: 'mcp-ssh-vault', version: 1, name, exportedAt: new Date().toISOString(), vault: JSON.parse(readFileSync(this.filePath, 'utf8')), envelope: this.envelope() };
  }
  restore(archive: VaultBackup, secret: string) {
    return this.opening(async () => {
      if (this.exists || existsSync(this.filePath)) throw new Error('Vault already exists');
      writeFileSync(this.filePath, JSON.stringify(archive.vault), { mode: 0o600, flag: 'wx' });
      this.storeEnvelope(archive.envelope);
      await super.unlock(secret);
      // Account permissions and temporary shares belong to the destination server.
      this.d.sharedRefs = []; this.save();
    });
  }
}
export class VaultRegistry {
  private vaults = new Map<string, PersonalVault>();
  private busy = new Set<string>();
  private generations = new Map<string, number>();
  private migrating = false;
  onSave?: (owner: string, data: VaultData, vaultId: string) => void;
  onLock?: (owner: string) => void;
  readonly legacy: Vault;
  constructor(private dir: string, readonly identities: IdentityStore) {
    this.legacy = new Vault(join(dir, 'vault.json'));
    identities.onRevokeUser = owner => this.lockOwner(owner);
    mkdirSync(join(dir, 'vaults'), { recursive: true }); protectCredentials(join(dir, 'vaults'), true);
  }
  private catalog(owner: string): VaultRecord[] {
    this.identities.user(owner);
    let selection = this.identities.get<{ id: string }>('personal-vault', owner);
    if (!selection) { selection = { id: Vault.newId() }; this.identities.put('personal-vault', owner, selection); }
    if (!this.identities.get('personal-vault-origin', owner)) this.identities.put('personal-vault-origin', owner, { id: selection.id });
    // Upgrade the original one-vault record without moving or rewriting its files.
    if (!this.identities.get<VaultRecord>('vault-record', selection.id)) this.identities.put('vault-record', selection.id, { id: selection.id, owner, name: 'Vault personal', created: new Date().toISOString() });
    return this.identities.all<VaultRecord>('vault-record').filter(v => v.owner === owner);
  }
  id(owner: string): string { this.catalog(owner); return this.identities.get<{ id: string }>('personal-vault', owner)!.id; }
  defaultId(owner: string) { this.catalog(owner); return this.identities.get<{ id: string }>('personal-vault-origin', owner)!.id; }
  record(owner: string, id = this.id(owner)) {
    const record = this.catalog(owner).find(v => v.id === id);
    if (!record) throw new Error('Vault unavailable');
    return record;
  }
  list(owner: string) {
    const selected = this.id(owner);
    return this.catalog(owner).map(record => ({ ...record, selected: record.id === selected, exists: this.get(owner, record.id).exists, unlocked: this.get(owner, record.id).unlocked }));
  }
  private async opening<T>(owner: string, id: string, fn: () => Promise<T>): Promise<T> {
    this.record(owner, id);
    if (this.busy.has(owner)) throw new Error('A vault operation is in progress; try again');
    this.busy.add(owner);
    const wasOpen = this.id(owner) === id && !!this.vaults.get(id)?.unlocked;
    let generation: number | undefined;
    try {
      if (!wasOpen) this.lockOwner(owner);
      this.identities.put('personal-vault', owner, { id });
      generation = this.generations.get(owner);
      const result = await fn();
      this.identities.user(owner);
      if (this.generations.get(owner) !== generation) throw new Error('Vault operation cancelled; try again');
      return result;
    } catch (error) { if (!wasOpen || this.generations.get(owner) !== generation) this.vaults.get(id)?.lock(); throw error; }
    finally { this.busy.delete(owner); }
  }
  get(owner: string, id = this.id(owner)): PersonalVault {
    this.record(owner, id);
    let vault = this.vaults.get(id);
    if (!vault) {
      const path = join(this.dir, 'vaults', id);
      vault = new PersonalVault(path + '.json', path + '.envelope.json', fn => this.opening(owner, id, fn));
      vault.onLock = () => { this.generations.set(owner, (this.generations.get(owner) ?? 0) + 1); this.onLock?.(owner); };
      vault.onSave = () => this.onSave?.(owner, vault!.d, id);
      this.vaults.set(id, vault);
    }
    return vault;
  }
  current() {
    const principal = identityContext.getStore();
    if (!principal) throw new Error('Authenticated vault owner required');
    const id = this.id(principal.userId), generation = this.generations.get(principal.userId) ?? 0;
    if (principal.vaultId !== undefined && (principal.vaultId !== id || principal.vaultGeneration !== generation)) throw new Error('Vault changed or locked; retry the request');
    principal.vaultId = id; principal.vaultGeneration = generation;
    return this.get(principal.userId, id);
  }
  private addRecord(owner: string, name: string) {
    this.catalog(owner);
    name = name.trim();
    const records = this.catalog(owner);
    if (!name || name.length > 100 || records.some(v => v.name.toLowerCase() === name.toLowerCase())) throw new Error('Choose a unique vault name (1–100 characters)');
    if (records.length >= 100) throw new Error('Maximum 100 vaults per account');
    const record = { id: Vault.newId(), owner, name, created: new Date().toISOString() };
    this.identities.put('vault-record', record.id, record); return record;
  }
  private removeFailed(owner: string, id: string, previous: string) {
    this.vaults.get(id)?.lock(); this.vaults.delete(id);
    for (const suffix of ['.json', '.envelope.json', '.json.tmp', '.envelope.json.tmp']) rmSync(join(this.dir, 'vaults', id + suffix), { force: true });
    if (this.identities.get<{ id: string }>('personal-vault', owner)?.id === id) this.identities.put('personal-vault', owner, { id: previous });
    this.identities.del('vault-record', id);
  }
  async create(owner: string, name: string, password: string) {
    if (this.busy.has(owner)) throw new Error('A vault operation is in progress; try again');
    const previous = this.id(owner), record = this.addRecord(owner, name);
    try { const recoveryKey = await this.get(owner, record.id).initialize(password); return { vault: record, recoveryKey }; }
    catch (error) { this.removeFailed(owner, record.id, previous); throw error; }
  }
  async importBackup(owner: string, input: unknown, password: string, name?: string) {
    this.identities.user(owner);
    const { archive, secret } = await validateBackup(input, password);
    if (this.busy.has(owner)) throw new Error('A vault operation is in progress; try again');
    const previous = this.id(owner), record = this.addRecord(owner, name ?? archive.name);
    try { await this.get(owner, record.id).restore(archive, secret); return { vault: record }; }
    catch (error) { this.removeFailed(owner, record.id, previous); throw error; }
  }
  lockOwner(owner: string) {
    this.generations.set(owner, (this.generations.get(owner) ?? 0) + 1);
    for (const record of this.identities.all<VaultRecord>('vault-record').filter(r => r.owner === owner)) this.vaults.get(record.id)?.lock();
    this.onLock?.(owner);
  }
  facade(): Vault {
    return new Proxy({} as Vault, { get: (_target, property) => { const vault = this.current(); const value = Reflect.get(vault, property, vault); return typeof value === 'function' ? value.bind(vault) : value; }, set: () => { throw new Error('Registry vault hooks are managed per owner'); } });
  }
  async migrate(owner: string, oldPassword: string, password: string) {
    this.identities.user(owner);
    if (this.migrating) throw new Error('Un import al vaultului vechi este deja în curs.');
    if (this.identities.get('migration', 'legacy')) throw new Error('Vaultul vechi a fost deja atribuit unui cont.');
    const source = new Vault(join(this.dir, 'vault.json')), vault = this.get(owner);
    const wasUnlocked = vault.unlocked;
    this.migrating = true;
    try {
      await source.unlock(oldPassword);
      const existing = vault.exists;
      if (existing) {
        // An account created before migration may already have an empty personal vault.
        // Verify its password even when it is unlocked; keep its envelope/recovery key.
        if (vault.unlocked) await vault.verifyPassword(password); else await vault.unlock(password);
        if (!vault.unlocked) await vault.unlock(password);
        const current = vault.d;
        if (current.hosts.length || current.keys.length || current.clusters.length || current.mikrotik?.length || current.checklist.length || current.tokens.length || current.sharedRefs?.length || Object.keys(current.knownHosts).length || current.tunnel) {
          throw new Error('Vaultul personal conține deja date. Importul a fost oprit fără a le suprascrie.');
        }
      }
      source.backup();
      if (existing) vault.backup();
      const data = structuredClone(source.d);
      const tunnel = data.tunnel;
      delete data.tunnel; data.tokens = []; data.sharedRefs = [];
      const recovery = existing ? undefined : await vault.initialize(password);
      Object.assign(vault.d, data); vault.save(); vault.touch();
      if (tunnel?.apiKey && !this.identities.get('runtime', 'tunnel')) this.identities.put('runtime', 'tunnel', { ...tunnel, apiKey: this.identities.seal(tunnel.apiKey), token: '', tokenId: '', autoStart: false });
      this.identities.put('migration', 'legacy', { owner, at: new Date().toISOString() });
      // Old cross-user grants must never carry over to the personal-vault model.
      for (const grant of this.identities.all<{ id: string }>('grant')) this.identities.del('grant', grant.id);
      return recovery;
    } catch (error) {
      if (!wasUnlocked) vault.lock();
      throw error;
    } finally { source.lock(); this.migrating = false; }
  }
  lockAll() { for (const owner of new Set(this.identities.all<VaultRecord>('vault-record').map(v => v.owner))) this.lockOwner(owner); }
}
