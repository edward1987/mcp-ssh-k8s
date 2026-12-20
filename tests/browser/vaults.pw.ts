import { test, expect } from '@playwright/test';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createServer } from 'node:net';
import type { Server } from 'node:http';
import { VaultRegistry } from '../../src/vault/registry.js';
import { IdentityStore, randomToken } from '../../src/auth/store.js';
import { sha256 } from '../../src/vault/store.js';
import { identityContext } from '../../src/auth/context.js';
import { startAdmin } from '../../src/admin/server.js';
import { Audit } from '../../src/audit.js';
import { Approvals } from '../../src/policy/policy.js';
import { OAuthProvider } from '../../src/auth/oauth.js';
import { TunnelManager } from '../../src/tunnel/manager.js';

const dir = mkdtempSync(join(tmpdir(), 'vault-manager-ui-')), store = new IdentityStore(dir), registry = new VaultRegistry(dir, store);
let base: string, server: Server, originalId: string;
const password = 'portable master password';
test.beforeAll(async () => {
  for (const id of ['alice', 'bob']) store.put('user', id, { id, name: id, role: 'member', password: 'test', secret: 'test', disabled: false, recovery: [], counter: -1 });
  await registry.get('alice').initialize(password); originalId = registry.id('alice');
  registry.get('alice').d.hosts.push({ id: 'host', name: 'Production DB', hostname: 'private.test', port: 22, user: 'root', auth: 'password', password: 'PRIVATE-SSH-SECRET', mode: 'approval', allowlist: [], group: 'Production' }); registry.get('alice').save();
  const reserve = createServer(); await new Promise<void>(r => reserve.listen(0, '127.0.0.1', r)); const port = (reserve.address() as any).port; await new Promise<void>(r => reserve.close(() => r())); base = 'http://127.0.0.1:' + port;
  const ctx = { registry, identities: store, vault: registry.facade(), audit: new Audit(join(dir, 'audit.jsonl'), true), approvals: new Approvals() };
  server = startAdmin(ctx, port, resolve('web'), new TunnelManager(registry.legacy, dir, 7778, store), { dataDir: dir, scriptsDir: resolve('scripts'), mcpPort: 7778, bridgePath: resolve('dist/mcp/stdio.js'), oauth: new OAuthProvider(store, new URL(base), new URL(base + '/mcp')) });
  if (!server.listening) await new Promise<void>(r => server.once('listening', r));
});
test.afterAll(async () => { registry.lockAll(); server.closeAllConnections(); await new Promise<void>(r => server.close(() => r())); store.db.close(); rmSync(dir, { recursive: true, force: true }); });
async function login(page: import('@playwright/test').Page, context: import('@playwright/test').BrowserContext) {
  const token = randomToken(); store.put('session', sha256(token), { id: sha256(token), userId: 'alice', csrf: randomToken(), expires: Date.now() + 28800000, idle: Date.now() + 1800000 });
  await context.addCookies([{ name: 'identity', value: token, url: base, httpOnly: true, sameSite: 'Lax' }]);
  await page.goto(base); await page.locator('#pw').fill(password); await page.locator('#login button[type=submit]').click(); await expect(page.locator('#view')).toBeVisible();
}

test('creates, switches, exports and imports a complete vault through the interface', async ({ page, context }) => {
  await login(page, context); await page.getByRole('button', { name: 'Vaulturi', exact: true }).click();
  await page.getByText('Exportă vaultul deschis', { exact: true }).click();
  await page.getByLabel('Confirmă parola master').fill(password);
  const downloading = page.waitForEvent('download'); await page.getByRole('button', { name: 'Descarcă backup criptat' }).click(); const download = await downloading;
  const path = (await download.path())!; expect(readFileSync(path, 'utf8')).not.toContain('PRIVATE-SSH-SECRET');
  await page.getByRole('button', { name: 'Creează un vault', exact: true }).click();
  await page.getByLabel('Nume vault nou').fill('Development'); await page.getByLabel('Parolă pentru vaultul nou').fill('development master password');
  await page.getByRole('button', { name: 'Creează vault', exact: true }).click(); await expect(page.getByRole('heading', { name: 'Salvează cheia de recuperare' })).toBeVisible();
  await page.getByRole('button', { name: 'Am salvat cheia' }).click(); await expect(page.getByRole('heading', { name: 'Vaulturile mele' })).toBeVisible();
  expect(registry.get('alice', originalId).unlocked).toBe(false);
  await page.getByRole('button', { name: 'Deschide Vault personal', exact: true }).click();
  const opening = page.getByRole('dialog', { name: 'Deschide vaultul', exact: true });
  await opening.getByLabel('Parolă master').fill(password);
  await opening.getByRole('button', { name: 'Deschide vaultul', exact: true }).click();
  await expect(page.locator('#connection-state')).toHaveText('Vault personal');
  await page.getByRole('button', { name: 'Importă backup', exact: true }).click();
  await page.getByLabel('Nume pentru vaultul importat').fill('Production copy'); await page.getByLabel('Fișier backup criptat').setInputFiles(path); await page.getByLabel('Parola master din backup').fill(password);
  await page.getByRole('button', { name: 'Importă vault', exact: true }).click(); await expect(page.locator('#connection-state')).toHaveText('Production copy');
  expect(registry.get('alice').d.hosts[0].password).toBe('PRIVATE-SSH-SECRET'); expect(registry.list('alice').filter(v => v.unlocked)).toHaveLength(1);
  await expect(page.locator('.operation-progress')).toHaveCount(0);
  await page.screenshot({ path: 'test-results/vaults-desktop.png', fullPage: true });
});

test('keeps vault entry together on wide and narrow screens, with keyboard-accessible native dialogs', async ({ page, context }) => {
  const token = randomToken();
  store.put('session', sha256(token), { id: sha256(token), userId: 'alice', csrf: randomToken(), expires: Date.now() + 60_000, idle: Date.now() + 60_000 });
  await context.addCookies([{ name: 'identity', value: token, url: base }]);
  await page.setViewportSize({ width: 2086, height: 1250 });
  await page.goto(base);
  await expect(page.getByRole('heading', { name: 'Vaulturile mele' })).toBeVisible();
  const unlock = await page.locator('.access-unlock').boundingBox();
  const inventory = await page.locator('.vault-inventory').boundingBox();
  expect(Math.abs(unlock!.y - inventory!.y)).toBeLessThan(3);
  expect(inventory!.x - (unlock!.x + unlock!.width)).toBeLessThan(28);
  await expect(page.locator('#pw')).not.toBeFocused();
  await page.screenshot({ path: test.info().outputPath('vault-access-wide.png'), fullPage: true });
  const importAction = page.getByRole('button', { name: 'Importă backup' });
  await importAction.click();
  const modal = page.getByRole('dialog', { name: 'Importă un backup criptat' });
  await expect(modal).toBeVisible();
  await modal.getByLabel('Parola master din backup').fill('temporary-private-draft');
  await page.keyboard.press('Escape');
  await expect(modal).toHaveCount(0);
  await importAction.click();
  await expect(modal.getByLabel('Parola master din backup')).toHaveValue('');
  await page.keyboard.press('Escape');
  await page.setViewportSize({ width: 390, height: 844 });
  const mobileUnlock = await page.locator('.access-unlock').boundingBox();
  const mobileVaults = await page.locator('.vault-inventory').boundingBox();
  expect(mobileVaults!.y).toBeGreaterThan(mobileUnlock!.y);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.screenshot({ path: test.info().outputPath('vault-access-mobile.png'), fullPage: true });
});

test('filters command history, paginates it, and keeps another user’s records private', async ({ page, context }) => {
  const audit = new Audit(join(dir, 'audit.jsonl'), true), vaultId = registry.id('alice');
  identityContext.run({ userId: 'alice', clientId: 'codex-test' }, () => {
    for (let i = 0; i < 55; i++) audit.log({ client: 'codex', vaultId, host: 'Production DB', resourceType: 'host', group: 'Production', action: 'run_command', command: 'uptime ' + i, mode: 'approval', outcome: i === 54 ? 'error' : 'ok', exitCode: i === 54 ? 1 : 0, ms: 42 });
    audit.log({ client: 'codex', vaultId, host: 'Development API', resourceType: 'host', action: 'run_command', command: 'whoami', outcome: 'ok' });
  });
  identityContext.run({ userId: 'bob', clientId: 'private-client' }, () => audit.log({ client: 'ai', host: 'BOB-PRIVATE-HOST', action: 'run_command', command: 'BOB-PRIVATE-COMMAND', outcome: 'ok' }));
  await login(page, context); await page.getByRole('button', { name: /Jurnal de audit/ }).click();
  await expect(page.getByRole('heading', { name: 'Comenzi executate de AI' })).toBeVisible();
  await expect(page.locator('tbody tr')).toHaveCount(50); expect(await page.content()).not.toContain('BOB-PRIVATE');
  await page.getByRole('button', { name: 'Înainte →' }).click(); await expect(page.locator('tbody tr')).toHaveCount(6);
  await page.getByLabel('Server / cluster', { exact: true }).selectOption('Production DB'); await page.getByLabel('Rezultat', { exact: true }).selectOption('error');
  await page.getByRole('button', { name: 'Aplică filtrele' }).click(); await expect(page.locator('tbody tr')).toHaveCount(1); await expect(page.locator('.audit-command')).toHaveText('uptime 54');
  await page.getByRole('button', { name: 'Resetează' }).click(); await expect(page.locator('tbody tr')).toHaveCount(50);
  await page.getByLabel('Caută în comenzi').fill('whoami'); await page.getByRole('button', { name: 'Aplică filtrele' }).click(); await expect(page.locator('tbody tr')).toHaveCount(1); await expect(page.locator('.audit-command')).toHaveText('whoami');
  await expect(page.locator('.operation-progress')).toHaveCount(0);
  await page.screenshot({ path: 'test-results/audit-desktop.png', fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => page.locator('.sidebar').evaluate(el => el.getBoundingClientRect().right)).toBeLessThanOrEqual(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: 'test-results/audit-mobile.png', fullPage: true });
});
