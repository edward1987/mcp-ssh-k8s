import { test, expect } from '@playwright/test';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { startAdmin } from '../../src/admin/server.js';
import { Audit } from '../../src/audit.js';
import { OAuthProvider } from '../../src/auth/oauth.js';
import { IdentityStore, randomToken } from '../../src/auth/store.js';
import { startMcp } from '../../src/mcp/server.js';
import { Approvals } from '../../src/policy/policy.js';
import { TunnelManager } from '../../src/tunnel/manager.js';
import { VaultRegistry } from '../../src/vault/registry.js';
import { sha256 } from '../../src/vault/store.js';

const portOf = (server: Server) => (server.address() as AddressInfo).port;
const stop = (server: Server) => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); });

test('imports a MikroTik router twice, edits its protocols and uses REST from the UI and MCP', async ({ page, context }) => {
  const dir = mkdtempSync(join(tmpdir(), 'mikrotik-ui-'));
  const identities = new IdentityStore(dir);
  const registry = new VaultRegistry(dir, identities);
  const servers: Server[] = [];
  try {
    identities.put('user', 'operator', { id: 'operator', name: 'Operator', role: 'member', password: 'test', secret: 'test', disabled: false, recovery: [], counter: -1 });
    await registry.get('operator').initialize('test vault passphrase');
    const reserve = createServer();
    await once(reserve.listen(0, '127.0.0.1'), 'listening');
    const adminPort = portOf(reserve);
    await stop(reserve);
    const base = `http://127.0.0.1:${adminPort}`;
    const ctx = { identities, registry, vault: registry.facade(), audit: new Audit(join(dir, 'audit.jsonl'), true), approvals: new Approvals() };
    const oauth = new OAuthProvider(identities, new URL(base), new URL(base + '/mcp'));
    const mcp = startMcp(ctx, 0, '127.0.0.1', oauth);
    servers.push(mcp);
    await once(mcp, 'listening');
    const mcpPort = portOf(mcp);
    const admin = startAdmin(ctx, adminPort, resolve('web'), new TunnelManager(registry.legacy, dir, mcpPort, identities), {
      dataDir: dir, scriptsDir: resolve('scripts'), mcpPort, bridgePath: resolve('dist/mcp/stdio.js'), oauth,
    });
    servers.push(admin);
    await once(admin, 'listening');
    const device = createServer((req, res) => {
      if (req.url === '/rest/system/identity' && req.headers.authorization === 'Basic b3BzOnN5bnRoZXRpYw==') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"name":"REST test device"}');
      } else res.writeHead(401).end();
    });
    servers.push(device);
    await once(device.listen(0, '127.0.0.1'), 'listening');

    const session = randomToken();
    identities.put('session', sha256(session), { id: sha256(session), csrf: randomToken(), userId: 'operator', expires: Date.now() + 60_000, idle: Date.now() + 60_000 });
    await context.addCookies([{ name: 'identity', value: session, url: base }]);
    await page.goto(base);
    await page.getByLabel('Parolă master', { exact: true }).fill('test vault passphrase');
    await page.getByRole('button', { name: 'Deblochează vaultul' }).click();
    await page.getByRole('button', { name: 'MikroTik', exact: true }).click();

    const wbx = Object.entries({ host: '127.0.0.1', login: 'ops', note: 'Edge router' }).map(([key, value]) => {
      return Buffer.concat([Buffer.from([1 + key.length + value.length, 0, key.length]), Buffer.from(key + value)]);
    });
    const file = { name: 'addresses.wbx', mimeType: 'application/octet-stream', buffer: Buffer.concat([Buffer.from('0f10c0be', 'hex'), ...wbx, Buffer.alloc(2)]) };
    for (const [added, updated] of [[1, 0], [0, 1]]) {
      await page.getByLabel('Lista de echipamente (.wbx sau .cdb)').setInputFiles(file);
      await page.getByRole('button', { name: 'Importă', exact: true }).click();
      await expect(page.getByText(`Adăugate ${added} · Actualizate ${updated} · Omise 0`)).toBeVisible();
    }
    await expect(page.getByRole('cell', { name: 'Edge router', exact: true })).toHaveCount(1);
    const record = Buffer.concat([Buffer.from('4d3205000000', 'hex'), ...[[1, '127.0.0.1'], [2, 'ops'], [3, 'synthetic']].map(([id, value]) => {
      const text = Buffer.from(String(value));
      return Buffer.concat([Buffer.from([Number(id), 0, 0, 0x21, text.length]), text]);
    })]);
    const size = Buffer.alloc(4);
    size.writeUInt32LE(record.length);
    await page.getByLabel('Lista de echipamente (.wbx sau .cdb)').setInputFiles({
      name: 'Addresses.cdb', mimeType: 'application/octet-stream',
      buffer: Buffer.concat([Buffer.from('0df01dc0', 'hex'), size, record]),
    });
    await page.getByRole('button', { name: 'Importă', exact: true }).click();
    await expect(page.getByText('Adăugate 0 · Actualizate 1 · Omise 0 · Parole completate 1')).toBeVisible();
    await page.getByRole('button', { name: 'Editează', exact: true }).click();
    const edit = page.getByRole('dialog', { name: 'Editează echipamentul' });
    await expect(edit.getByLabel('Parolă', { exact: true })).toHaveAttribute('placeholder', 'Parolă salvată');
    await edit.getByLabel('Protocol preferat').selectOption('rest');
    await edit.getByRole('combobox', { name: 'REST', exact: true }).selectOption('1');
    await edit.getByLabel('Port REST').fill(String(portOf(device)));
    await edit.getByLabel('Permite citirea identității, resurselor și interfețelor prin MCP').check();
    await edit.getByRole('button', { name: 'Salvează' }).click();
    await expect(edit).toHaveCount(0);
    await page.getByRole('button', { name: 'Conectare', exact: true }).click();
    await page.getByRole('button', { name: 'Testează conexiunea' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'REST test device' })).toBeVisible();

    const token = randomToken();
    identities.put('access', sha256(token), { id: sha256(token), clientId: 'browser-test', userId: 'operator', resource: oauth.resource.href, scopes: ['mcp:use'], expires: Date.now() + 60_000 });
    const [router] = registry.get('operator').d.mikrotik!;
    const result = await fetch(`http://127.0.0.1:${mcpPort}/mcp`, {
      method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'inspect_mikrotik_device', arguments: { id: router.id, check: 'identity' } } }),
    });
    expect(await result.text()).toContain('REST test device');
    expect(await (await context.request.get(base + '/api/mikrotik')).text()).not.toContain('synthetic');
  } finally {
    registry.lockAll();
    await Promise.all(servers.map(stop));
    identities.db.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
