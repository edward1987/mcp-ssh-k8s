import { mkdtempSync, rmSync, readFileSync, statSync, appendFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it } from 'vitest';
import { Audit, redactAudit } from '../src/audit.js';
import { identityContext } from '../src/auth/context.js';
const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach(dir => rmSync(dir, { recursive: true, force: true })));
it('redacts common command credentials and writes a private audit file on Linux', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-test-')); dirs.push(dir);
  const path = join(dir, 'audit.jsonl'), audit = new Audit(path);
  audit.log({ client: 'test', host: 'test', action: 'run', command: 'curl --token=TOPSECRET --password "PRIVATE VALUE" https://user:URLSECRET@example.com', outcome: 'Bearer TOKENVALUE' });
  const disk = readFileSync(path, 'utf8');
  for (const secret of ['TOPSECRET', 'PRIVATE VALUE', 'URLSECRET', 'TOKENVALUE']) expect(disk).not.toContain(secret);
  expect(audit.tail()[0].command).toContain('[REDACTED]');
  if (process.platform !== 'win32') expect(statSync(path).mode & 0o777).toBe(0o600);
  expect(redactAudit('-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----')).toBe('[REDACTED KEY]');
});

it('filters before paginating, searches older history, and never leaks another user’s rows or filter options', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-query-')); dirs.push(dir);
  const path = join(dir, 'audit.jsonl'), audit = new Audit(path, true);
  const as = <T>(userId: string, fn: () => T) => identityContext.run({ userId, clientId: userId + '-ai' }, fn);
  as('alice', () => {
    for (let i = 0; i < 5; i++) audit.log({ client: 'ai', host: 'production', vaultId: 'prod', resourceType: 'host', group: 'Servers', action: 'run_command', command: 'uptime ' + i, outcome: i === 0 ? 'error' : 'ok', exitCode: i === 0 ? 1 : 0 });
  });
  appendFileSync(path, JSON.stringify({ padding: 'x'.repeat(5 * 1024 * 1024) }) + '\n');
  as('bob', () => { for (let i = 0; i < 350; i++) audit.log({ client: 'private-ai', host: 'BOB-PRIVATE-SERVER', action: 'run_command', command: 'BOB-PRIVATE-COMMAND', outcome: 'ok' }); });
  appendFileSync(path, '{unfinished record\n');
  const page = as('alice', () => audit.query({ host: 'production', client: 'alice-ai', vaultId: 'prod', resourceType: 'host', group: 'Servers', outcome: 'ok', search: 'UPTIME', page: 2, limit: 2 }));
  expect(page.total).toBe(4); expect(page.rows.map(r => r.command)).toEqual(['uptime 2', 'uptime 1']);
  expect(JSON.stringify(page)).not.toContain('BOB-PRIVATE'); expect(page.facets.clients).toEqual(['alice-ai']);
  expect(as('alice', () => audit.tail(2)).map(r => r.command)).toEqual(['uptime 4', 'uptime 3']);
  expect(audit.query().rows).toEqual([]);
  expect(as('alice', () => audit.query({ outcome: 'error' })).total).toBe(1);
  expect(as('alice', () => audit.query({ from: '2099-01-01T00:00:00.000Z' })).total).toBe(0);
});
it('reads a bounded suffix of a large log and skips a partial first record', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-test-')); dirs.push(dir);
  const path = join(dir, 'audit.jsonl'), audit = new Audit(path);
  appendFileSync(path, JSON.stringify({ padding: 'x'.repeat(5 * 1024 * 1024) }) + '\n');
  for (let n = 0; n < 3; n++) audit.log({ client: 'test', host: 'test', action: String(n), outcome: 'ok' });
  expect(audit.tail(2).map(e => e.action)).toEqual(['2', '1']);
});
