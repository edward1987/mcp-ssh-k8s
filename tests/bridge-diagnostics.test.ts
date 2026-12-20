import { UnauthorizedError } from '@modelcontextprotocol/sdk/client/auth.js';
import { expect, it, vi } from 'vitest';
import { startStdioBridge } from '../src/mcp/bridge.js';

const mocks = vi.hoisted(() => ({
  http: { start: vi.fn(), close: vi.fn(), send: vi.fn(), finishAuth: vi.fn() },
  stdio: { start: vi.fn(), close: vi.fn(), send: vi.fn(), onmessage: (_message: object) => {} },
  oauth: { prepare: vi.fn(), close: vi.fn(), authorizationCode: vi.fn() },
}));
vi.mock('@modelcontextprotocol/sdk/client/streamableHttp.js', () => ({
  StreamableHTTPClientTransport: class { constructor() { return mocks.http; } },
  StreamableHTTPError: class extends Error {},
}));
vi.mock('@modelcontextprotocol/sdk/server/stdio.js', () => ({
  StdioServerTransport: class { constructor() { return mocks.stdio; } },
}));
vi.mock('../src/mcp/oauthClient.js', () => ({
  BridgeOAuth: class { constructor() { return mocks.oauth; } },
}));

it('answers failed OAuth reauthentication and keeps the bridge open for subsequent requests', async () => {
  const secret = 'private-test-value';
  mocks.http.send.mockRejectedValueOnce(new UnauthorizedError()).mockResolvedValueOnce(undefined);
  mocks.oauth.authorizationCode.mockResolvedValueOnce(secret);
  mocks.http.finishAuth.mockRejectedValueOnce(new Error(secret));
  const log = vi.spyOn(console, 'error').mockImplementation(() => {});
  const close = await startStdioBridge('http://127.0.0.1/mcp');
  try {
    mocks.stdio.onmessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    await vi.waitFor(() => expect(mocks.stdio.send).toHaveBeenCalledOnce());
    const [line] = log.mock.calls[0];
    const entry = JSON.parse(line);
    expect(entry).toMatchObject({ event: 'relay_failed', phase: 'oauth_reauthentication' });
    expect(line).not.toContain(secret);
    expect(mocks.stdio.send).toHaveBeenCalledWith({
      jsonrpc: '2.0', id: 1, error: { code: -32000, message: expect.stringContaining(entry.request_id) },
    });
    expect(mocks.http.close).not.toHaveBeenCalled();
    mocks.stdio.onmessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    expect(mocks.http.send).toHaveBeenCalledTimes(2);
  } finally {
    await close();
    log.mockRestore();
  }
});
