import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { IdentityStore } from '../src/auth/store.js';
import { OAuthProvider } from '../src/auth/oauth.js';
import { VaultRegistry } from '../src/vault/registry.js';
import { AutomationVaults } from '../src/vault/automation.js';
import { sha256 } from '../src/vault/store.js';
import { Audit } from '../src/audit.js';
import { Approvals } from '../src/policy/policy.js';
import { startMcp } from '../src/mcp/server.js';

vi.mock('../src/ssh/exec.js', () => ({ runSsh: vi.fn(async () => ({ stdout: 'router output', stderr: '', exitCode: 0, timedOut: false, truncated: false })) }));
vi.setConfig({ testTimeout: 20000 });

it('limits automation MCP calls to the token owner even while the main vault is locked', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'automation-mcp-')), store = new IdentityStore(dir), registry = new VaultRegistry(dir, store), automation = new AutomationVaults(dir, store);
  for (const id of ['alice', 'bob']) store.put('user', id, { id, name: id, role: 'member', password: 'x', secret: 'x', disabled: false, recovery: [], counter: -1 });
  const source = registry.get('alice'); await source.initialize('alice vault password');
  source.d.hosts.push({ id: 'router', name: 'Router', hostname: 'router', port: 22, user: 'audit', auth: 'password', password: 'secret', mode: 'approval', allowlist: [] }); source.save();
  await automation.configure('alice', source, ['router']); registry.lockOwner('alice');
  const ctx = { identities: store, registry, automation, vault: registry.facade(), approvals: new Approvals(), audit: new Audit(join(dir, 'audit.jsonl'), true) };
  const provider = new OAuthProvider(store, new URL('http://127.0.0.1/'), new URL('http://127.0.0.1/mcp'));
  for (const id of ['alice', 'bob']) store.put('access', sha256(id + '-token'), { id: sha256(id + '-token'), userId: id, clientId: id + '-client', resource: provider.resource.href, expires: Date.now() + 60000, scopes: ['mcp:use'] });
  const server = startMcp(ctx, 0, '127.0.0.1', provider);
  if (!server.listening) await new Promise<void>(resolve => server.once('listening', resolve));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const call = async (user: string, name: string, args: object) => {
    const res = await fetch(base + '/mcp', { method: 'POST', headers: { authorization: `Bearer ${user}-token`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) });
    return await res.text();
  };
  try {
    expect(await call('alice', 'run_automation_command', { host: 'router', command: '/system identity print' })).toContain('router output');
    expect(await call('bob', 'list_automation_hosts', {})).not.toContain('Router');
    expect(await call('bob', 'run_automation_command', { host: 'router', command: '/system identity print' })).toContain('not configured');
    automation.revoke('alice');
    expect(await call('alice', 'run_automation_command', { host: 'router', command: '/system identity print' })).toContain('not configured');
  } finally { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); automation.lockAll(); store.db.close(); rmSync(dir, { recursive: true, force: true }); }
});
