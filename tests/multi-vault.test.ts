import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { VaultRegistry } from '../src/vault/registry.js';
import { IdentityStore } from '../src/auth/store.js';
import { identityContext, canAccess } from '../src/auth/context.js';
import { Audit } from '../src/audit.js';
import { Approvals } from '../src/policy/policy.js';
import { runCommand } from '../src/service.js';
import { runSsh } from '../src/ssh/exec.js';
import { ShareBroker } from '../src/vault/shares.js';
vi.mock('../src/ssh/exec.js', () => ({ runSsh: vi.fn(async () => ({ stdout: '', stderr: '', exitCode: 0, timedOut: false, truncated: false })) }));
vi.setConfig({ testTimeout: 20000 });
const fixtures: ReturnType<typeof fixture>[] = [];
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'multi-vault-')), store = new IdentityStore(dir), registry = new VaultRegistry(dir, store);
  for (const id of ['alice', 'bob', 'admin']) store.put('user', id, { id, name: id, role: id === 'admin' ? 'administrator' : 'member', password: 'test', secret: 'test', disabled: false, recovery: [], counter: -1 });
  const approvals = new Approvals(); registry.onLock = id => approvals.denyUser(id);
  const ctx = { registry, identities: store, vault: registry.facade(), audit: new Audit(join(dir, 'audit.jsonl'), true), approvals };
  const f = { dir, store, registry, ctx }; fixtures.push(f); return f;
}
const as = <T>(userId: string, fn: () => T) => identityContext.run({ userId, clientId: 'ai-test' }, fn);
afterEach(() => { for (const f of fixtures.splice(0)) { f.registry.lockAll(); f.store.db.close(); rmSync(f.dir, { recursive: true, force: true }); } vi.clearAllMocks(); });

it('switches only the owner’s vault, cancels approvals, and rejects stale requests even after switching back', async () => {
  const { registry, ctx } = fixture();
  await registry.get('alice').initialize('alice vault password');
  const first = registry.id('alice');
  registry.get('alice').d.hosts.push({ id: 'host', name: 'production', hostname: '127.0.0.1', port: 22, user: 'root', auth: 'password', mode: 'approval', allowlist: [] }); registry.get('alice').save();
  await registry.get('bob').initialize('bob vault password');
  const pending = as('alice', () => runCommand(ctx, 'ai-test', 'production', 'reboot'));
  const rejected = expect(pending).rejects.toThrow('denied');
  let resume!: () => void;
  const ready = new Promise<void>(r => { resume = r; });
  const stale = as('alice', async () => { ctx.vault.d; await ready; return ctx.vault.d; });
  const staleRejected = expect(stale).rejects.toThrow('changed');
  const second = await registry.create('alice', 'Development', 'second vault password');
  expect(registry.defaultId('alice')).toBe(first);
  await rejected;
  expect(registry.get('alice', first).unlocked).toBe(false);
  expect(registry.get('bob').unlocked).toBe(true);
  expect(registry.list('alice').filter(v => v.unlocked).map(v => v.id)).toEqual([second.vault.id]);
  await registry.get('alice', first).unlock('alice vault password'); resume(); await staleRejected;
  expect(registry.get('alice', second.vault.id).unlocked).toBe(false);
  expect(runSsh).not.toHaveBeenCalled();
  expect(as('admin', () => canAccess(ctx, 'host', 'host'))).toBe(false);
  expect(() => registry.get('bob', first)).toThrow('unavailable');
});

it('round-trips complete encrypted vault contents to an independent server and keeps the recovery key usable', async () => {
  const source = fixture(), destination = fixture();
  const recovery = await source.registry.get('alice').initialize('original master password');
  const vault = source.registry.get('alice');
  vault.d.keys.push({ id: 'key', name: 'production key', privateKey: 'PRIVATE-KEY-SECRET', passphrase: 'KEY-PASSPHRASE', publicKey: 'PUBLIC-KEY' });
  vault.d.hosts.push({ id: 'host', name: 'db', hostname: 'private.example.test', port: 2222, user: 'root', auth: 'key', keyId: 'key', password: 'SSH-PASSWORD', mode: 'approval', group: 'Production', tags: ['database'], allowlist: ['pg_isready'] });
  vault.d.clusters.push({ id: 'cluster', name: 'prod k8s', kubeconfig: 'KUBECONFIG-SECRET', mode: 'read-only', namespace: 'apps', context: 'prod' });
  vault.d.knownHosts.host = 'SHA256:pinned'; vault.d.settings.autoLockMinutes = 42;
  vault.d.checklist.push({ hostId: 'host', addedAt: new Date().toISOString(), notes: 'check database', lastStatus: 'warning', lastSummary: 'needs review' }); vault.save();
  const expected = structuredClone(vault.d);
  const archive = await vault.exportBackup('Production', 'original master password');
  for (const secret of ['PRIVATE-KEY-SECRET', 'KEY-PASSPHRASE', 'SSH-PASSWORD', 'KUBECONFIG-SECRET', 'private.example.test']) expect(JSON.stringify(archive)).not.toContain(secret);
  await expect(destination.registry.importBackup('bob', archive, 'incorrect password', 'Restored')).rejects.toThrow('password');
  const imported = await destination.registry.importBackup('bob', archive, 'original master password', 'Restored');
  const restored = destination.registry.get('bob'); expect(restored.d).toEqual({ ...expected, sharedRefs: [] });
  expect(imported.vault.id).not.toBe(source.registry.id('alice'));
  expect(destination.registry.list('alice').some(v => v.id === imported.vault.id)).toBe(false);
  restored.lock(); await restored.recover(recovery, 'replacement master password');
  expect(restored.d.keys[0].privateKey).toBe('PRIVATE-KEY-SECRET');
  const disk = readFileSync(join(destination.dir, 'vaults', imported.vault.id + '.json'), 'utf8'); expect(disk).not.toContain('PRIVATE-KEY-SECRET');
  const corrupted = structuredClone(archive); corrupted.vault.tag = Buffer.alloc(16).toString('base64');
  const before = destination.registry.list('bob').length;
  await expect(destination.registry.importBackup('bob', corrupted, 'original master password', 'Corrupted')).rejects.toThrow('invalid vault data');
  expect(destination.registry.list('bob')).toHaveLength(before); expect(restored.unlocked).toBe(true);
});

it('serializes simultaneous opens and cannot resurrect a vault after account revocation', async () => {
  const { registry, store } = fixture();
  await registry.get('alice').initialize('alice vault password'); const first = registry.id('alice');
  const second = await registry.create('alice', 'Second', 'second vault password'); registry.lockOwner('alice');
  const opening = registry.get('alice', first).unlock('alice vault password');
  await expect(registry.get('alice', second.vault.id).unlock('second vault password')).rejects.toThrow('in progress');
  store.revokeUser('alice'); await expect(opening).rejects.toThrow('cancelled');
  expect(registry.list('alice').filter(v => v.unlocked)).toEqual([]);
  await registry.get('alice', second.vault.id).unlock('second vault password');
  expect(registry.list('alice').filter(v => v.unlocked)).toHaveLength(1);
});

it('keeps shares attached to their original vault when another vault has a resource with the same ID', async () => {
  const { registry, store } = fixture(), broker = new ShareBroker(store, registry);
  await registry.get('alice').initialize('alice vault password');
  registry.get('alice').d.hosts.push({ id: 'host', name: 'original', hostname: 'original.example', port: 22, user: 'root', auth: 'password', mode: 'free', allowlist: [] }); registry.get('alice').save();
  const share = broker.create('alice', { recipient: 'bob', type: 'host', resource: 'host', alias: 'Status', policy: 'limited', operations: [{ id: 'status', name: 'Status', command: 'id' }], approvers: [], expires: Date.now() + 60000 });
  await registry.create('alice', 'Other vault', 'other vault password');
  registry.get('alice').d.hosts.push({ id: 'host', name: 'other', hostname: 'other.example', port: 22, user: 'root', auth: 'password', mode: 'free', allowlist: [] }); registry.get('alice').save();
  expect(store.get<any>('share', share.id).revoked).toBe(false);
  await registry.get('bob').initialize('bob vault password');
  const ctx = { vault: registry.facade(), registry, identities: store, audit: new Audit(join(fixtures[0].dir, 'audit.jsonl'), true), approvals: new Approvals() };
  await as('bob', () => broker.execute(ctx, 'bob', share.id, 'status', undefined));
  expect(vi.mocked(runSsh).mock.calls.at(-1)![1].hostname).toBe('original.example');
});
