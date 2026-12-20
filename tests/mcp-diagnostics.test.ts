import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { expect, it, vi } from 'vitest';
import { OAuthProvider } from '../src/auth/oauth.js';
import { UnauthorizedIdentityError, type IdentityStore } from '../src/auth/store.js';
import { startMcp } from '../src/mcp/server.js';
import type { Ctx } from '../src/service.js';

it('correlates MCP failures without logging request or error contents', async () => {
  const secret = 'private-test-value';
  const origin = new URL('http://127.0.0.1');
  const resource = new URL('/mcp', origin);
  const user = vi.fn(() => ({}));
  const identities = {
    get: () => ({ clientId: secret, userId: secret, scopes: ['mcp:use'], resource: resource.href, expires: Date.now() + 60_000 }),
    user,
  } as unknown as IdentityStore;
  const oauth = new OAuthProvider(identities, origin, resource);
  const log = vi.spyOn(console, 'error').mockImplementation(() => {});
  const ctx = {
    identities,
    vault: { unlocked: false },
    audit: { log: vi.fn() },
  } as unknown as Ctx;
  const server = startMcp(ctx, 0, '127.0.0.1', oauth);
  try {
    await once(server, 'listening');
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp?secret=${secret}`;
    const call = (body: string) => fetch(url, {
      method: 'POST',
      headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body,
    });
    const request = (method: string, params = {}) => JSON.stringify({ jsonrpc: '2.0', id: secret, method, params });
    const locked = await call(request('tools/call', { name: 'list_hosts', arguments: { secret } }));
    expect(locked.status).toBe(200);
    expect(await locked.text()).toContain('VAULT_LOCKED');
    const rpc = await call(request(secret));
    expect(rpc.status).toBe(200);
    expect(await rpc.text()).toContain('-32601');
    const malformed = await call('{' + secret);
    expect(malformed.status).toBe(400);
    await malformed.text();
    user.mockImplementationOnce(() => { throw new UnauthorizedIdentityError(); });
    const denied = await call(request('tools/list'));
    expect(denied.status).toBe(401);
    await denied.text();
    user.mockImplementationOnce(() => { throw Object.assign(new Error(secret), { code: 'ERR_SQLITE_ERROR' }); });
    const auth = await call(request('tools/list'));
    expect(auth.status).toBe(500);
    expect(await auth.text()).not.toContain(secret);

    const logs = log.mock.calls.map(([line]) => String(line));
    const correlated = (response: Response) => logs.filter(line => line.includes(response.headers.get('x-request-id')!)).map(line => JSON.parse(line));
    expect(correlated(locked)).toContainEqual(expect.objectContaining({ event: 'tool_error', tool: 'list_hosts', reason: 'vault_locked' }));
    expect(correlated(rpc)).toContainEqual(expect.objectContaining({ event: 'rpc_error', rpc_code: -32601 }));
    expect(correlated(malformed)).toContainEqual(expect.objectContaining({ event: 'http_error', status: 400, reason: 'invalid_json' }));
    expect(correlated(denied)).toContainEqual(expect.objectContaining({ event: 'http_error', status: 401, reason: 'invalid_credentials' }));
    expect(correlated(auth)).toContainEqual(expect.objectContaining({ event: 'http_error', status: 500, reason: 'oauth_verification_failed', error_code: 'ERR_SQLITE_ERROR' }));
    expect(logs.join('\n')).not.toContain(secret);
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
    log.mockRestore();
  }
});
