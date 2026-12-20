import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { IdentityStore } from '../src/auth/store.js';
import { Vault } from '../src/vault/store.js';
import { AutomationVaults } from '../src/vault/automation.js';

vi.setConfig({ testTimeout: 20000 });
const fixtures: { dir: string; store: IdentityStore; automation: AutomationVaults }[] = [];
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'automation-vault-'));
  const store = new IdentityStore(dir);
  for (const id of ['alice', 'bob']) store.put('user', id, { id, name: id, role: 'member', password: 'x', secret: 'x', disabled: false, recovery: [], counter: -1 });
  const automation = new AutomationVaults(dir, store);
  const f = { dir, store, automation }; fixtures.push(f); return f;
}
afterEach(() => { for (const f of fixtures.splice(0)) { f.automation.lockAll(); f.store.db.close(); rmSync(f.dir, { recursive: true, force: true }); } });

it('keeps selected hosts isolated from the main vault and reopens after restart', async () => {
  const { dir, store, automation } = fixture();
  const source = new Vault(join(dir, 'main.json')); await source.create('main vault password');
  source.d.hosts.push({ id: 'one', name: 'Router', hostname: 'router', port: 22, user: 'audit', auth: 'password', password: 'sensitive-router-password', mode: 'approval', allowlist: [] }, { id: 'two', name: 'Private', hostname: 'other', port: 22, user: 'root', auth: 'password', password: 'other-secret', mode: 'free', allowlist: [] });
  source.save();
  await automation.configure('alice', source, ['one']);
  expect((await automation.get('alice'))!.d.hosts).toMatchObject([{ id: 'one', mode: 'free' }]);
  expect(await automation.list('bob')).toEqual([]);
  expect(readFileSync(join(dir, 'automation', readdirSync(join(dir, 'automation'))[0]), 'utf8')).not.toContain('sensitive-router-password');
  source.lock(); automation.lockAll();
  const restarted = new AutomationVaults(dir, store);
  expect((await restarted.list('alice')).map(h => h.id)).toEqual(['one']);
  expect(await restarted.list('bob')).toEqual([]);
  restarted.revoke('alice');
  expect(await restarted.get('alice')).toBeUndefined();
  expect(readdirSync(join(dir, 'automation'))).toEqual([]);
});

it('rejects unowned host IDs and disabled owners', async () => {
  const { dir, store, automation } = fixture();
  const source = new Vault(join(dir, 'main.json')); await source.create('main vault password');
  await expect(automation.configure('alice', source, ['missing'])).rejects.toThrow('Host unavailable');
  const alice = store.get<any>('user', 'alice'); store.put('user', 'alice', { ...alice, disabled: true });
  await expect(automation.list('alice')).rejects.toThrow('unauthorized');
});
