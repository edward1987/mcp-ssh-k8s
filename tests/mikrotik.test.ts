import { once } from 'node:events';
import { createServer as httpServer } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { createRequire } from 'node:module';
import { createServer as tcpServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { createServer as tlsServer } from 'node:tls';
import { expect, it, vi } from 'vitest';
import type { Vault, VaultData } from '../src/vault/store.js';
import { inspectRouter, executeRouter, routerOperation } from '../src/mikrotik/client.js';
import { mergeWinbox, routers, saveRouter, type Router } from '../src/mikrotik/inventory.js';
import { parseWinbox } from '../src/import/winbox.js';
import { runSsh } from '../src/ssh/exec.js';

vi.mock('../src/ssh/exec.js', () => ({ runSsh: vi.fn() }));
const require = createRequire(import.meta.url);
const forge = createRequire(require.resolve('acme-client'))('node-forge');
const config = { name: 'Edge', hostname: '127.0.0.1', user: 'netops', password: 'synthetic', preferred: 'api', ports: {} } satisfies Omit<Router, 'id'>;
const fixtureVault = () => ({ d: { keys: [], knownHosts: {}, settings: { maxOutputBytes: 8192 } } as unknown as VaultData, save: vi.fn() }) as unknown as Vault;

function wbx(fields: Record<string, string>, layout: 0 | 1 | 2 = 2) {
  const record = Object.entries(fields).map(([field, value]) => {
    const key = Buffer.from(field), data = Buffer.from(value);
    const length = 1 + key.length + data.length;
    const header = layout === 0 ? [length, key.length] : [length + (layout === 1 ? 1 : 0), 0, key.length];
    return Buffer.concat([Buffer.from(header), key, data]);
  });
  return Buffer.concat([Buffer.from('0f10c0be', 'hex'), ...record, Buffer.alloc(2)]);
}

function cdb(fields: Record<number, string>) {
  const record = Buffer.concat([Buffer.from('4d3205000000', 'hex'), ...Object.entries(fields).map(([id, value]) => {
    const text = Buffer.from(value);
    return Buffer.concat([Buffer.from([Number(id), 0, 0, 0x21, text.length]), text]);
  })]);
  const size = Buffer.alloc(4);
  size.writeUInt32LE(record.length);
  return Buffer.concat([Buffer.from('0df01dc0', 'hex'), size, record]);
}

it('upserts WinBox address books and fills missing CDB passwords without replacing saved credentials', () => {
  const vault = fixtureVault();
  for (const layout of [0, 1, 2] as const) {
    const file = wbx({ host: 'ROUTER.example.:8290', login: 'netops', note: 'Edge', pwd: 'source-secret' }, layout);
    const { entries, skipped } = parseWinbox(file);
    expect(skipped).toBe(0);
    expect(entries).toEqual([expect.objectContaining({ hostname: 'router.example', name: 'Edge', user: 'netops', winboxPort: 8290 })]);
    expect(JSON.stringify(entries)).not.toContain('source-secret');
    expect(mergeWinbox(vault, entries)).toEqual({ added: layout === 0 ? 1 : 0, updated: layout === 0 ? 0 : 1, passwordsAdded: 0 });
  }
  const [device] = routers(vault.d);
  const firstCdb = parseWinbox(cdb({ 1: 'router.example', 2: 'netops', 3: 'cdb-secret' }));
  expect(mergeWinbox(vault, firstCdb.entries)).toEqual({ added: 0, updated: 1, passwordsAdded: 1 });
  expect(routers(vault.d)[0]).toMatchObject({ id: device.id, password: 'cdb-secret' });
  const binaryPassword = cdb({ 1: 'other.example', 2: 'netops', 3: '\u0001opaque' });
  expect(parseWinbox(binaryPassword).entries[0].password).toBeUndefined();
  saveRouter(vault, { ...device, password: 'vault-secret', preferred: 'api-ssl', ports: { 'api-ssl': 19729 } }, device.id);
  const next = parseWinbox(cdb({ 1: 'router.example', 2: 'netops', 3: 'source-secret', 4: 'New comment', 8: 'Office' }));
  expect(mergeWinbox(vault, next.entries)).toEqual({ added: 0, updated: 1, passwordsAdded: 0 });
  expect(routers(vault.d)).toEqual([expect.objectContaining({
    id: device.id, name: 'New comment', group: 'Office', password: 'vault-secret', preferred: 'api-ssl', ports: { 'api-ssl': 19729 },
  })]);
  expect(parseWinbox(wbx({ host: '00:01:02:03:04:05' }))).toEqual({ entries: [], skipped: 1 });
  expect(() => parseWinbox(cdb({ 1: '192.0.2.1' }).subarray(0, -1))).toThrow('damaged');
});

function certificates() {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = new Date(Date.now() - 86400_000);
  cert.validity.notAfter = new Date(Date.now() + 86400_000);
  cert.setSubject([{ name: 'commonName', value: 'router.test' }]);
  cert.setIssuer(cert.subject.attributes);
  cert.setExtensions([{ name: 'basicConstraints', cA: true }, { name: 'subjectAltName', altNames: [{ type: 7, ip: '127.0.0.1' }] }]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return { key: forge.pki.privateKeyToPem(keys.privateKey), cert: forge.pki.certificateToPem(cert) };
}

async function listening(server: Server) {
  await once(server.listen(0, '127.0.0.1'), 'listening');
  return (server.address() as AddressInfo).port;
}

it('executes SSH, binary API and REST with verified API-SSL and HTTPS connections', async () => {
  const vault = fixtureVault();
  const cert = certificates();
  const operations: string[][] = [];
  const routerApi = (socket: Socket) => {
    socket.on('error', () => {});
    let remaining: Buffer<ArrayBufferLike> = Buffer.alloc(0);
    let sentence: string[] = [];
    socket.on('data', chunk => {
      remaining = Buffer.concat([remaining, chunk]);
      while (remaining.length > remaining[0]) {
        const length = remaining[0];
        if (length) sentence.push(remaining.subarray(1, length + 1).toString());
        else {
          operations.push(sentence);
          if (sentence[0] === '/login') socket.write(Buffer.from([5, ...Buffer.from('!done'), 0]));
          else {
            const value = Buffer.from('=name=' + 'x'.repeat(140));
            const response = Buffer.concat([Buffer.from([3]), Buffer.from('!re'), Buffer.from([0x80, value.length]), value, Buffer.from([0, 5]), Buffer.from('!done'), Buffer.from([0])]);
            socket.write(response.subarray(0, 5));
            setImmediate(() => socket.write(response.subarray(5)));
          }
          sentence = [];
        }
        remaining = remaining.subarray(length + 1);
      }
    });
  };
  const plainApi = tcpServer(routerApi);
  const secureApi = tlsServer(cert, routerApi);
  const restHandler: import('node:http').RequestListener = async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ url: req.url, method: req.method, basic: req.headers.authorization === 'Basic bmV0b3BzOnN5bnRoZXRpYw==', body: Buffer.concat(chunks).toString() }));
  };
  const https = httpsServer(cert, restHandler);
  const http = httpServer(restHandler);
  const servers = [plainApi, secureApi, https, http];
  try {
    const [api, apiSsl, httpsPort, httpPort] = await Promise.all(servers.map(listening));
    const router: Router = { ...config, id: 'test-router', ports: { ssh: 2222, api, 'api-ssl': apiSsl, rest: httpsPort }, ca: cert.cert };
    vi.mocked(runSsh).mockResolvedValueOnce({ stdout: 'router', stderr: '', exitCode: 0, truncated: false, timedOut: false });
    expect(await inspectRouter(vault, router, 'ssh', 'identity')).toEqual({ output: 'router', truncated: false });
    expect(runSsh).toHaveBeenCalledWith(vault, expect.objectContaining({ port: 2222, user: 'netops' }), '/system identity print', 15);
    for (const transport of ['api', 'api-ssl'] as const) {
      expect(await inspectRouter(vault, router, transport, 'identity')).toEqual([{ name: 'x'.repeat(140) }]);
    }
    expect(operations).toEqual(Array.from({ length: 2 }, () => [['/login', '=name=netops', '=password=synthetic'], ['/system/identity/print']]).flat());
    await expect(inspectRouter(vault, { ...router, ca: undefined }, 'api-ssl', 'identity')).rejects.toThrow(/certificate/i);
    await expect(inspectRouter(vault, { ...router, ca: undefined }, 'rest', 'identity')).rejects.toThrow(/certificate/i);
    expect(await inspectRouter(vault, router, 'rest', 'identity')).toMatchObject({ url: '/rest/system/identity', method: 'GET', basic: true });
    const update = routerOperation.parse({ transport: 'rest', path: '/interface/Office LAN', method: 'PATCH', body: { comment: 'Updated', disabled: false } });
    expect(await executeRouter(vault, { ...router, restHttp: true, ports: { rest: httpPort } }, update))
      .toMatchObject({ url: '/rest/interface/Office%20LAN', method: 'PATCH', basic: true, body: '{"comment":"Updated","disabled":false}' });
    const print = routerOperation.parse({ transport: 'rest', path: '/interface/print', method: 'POST', body: { '.proplist': ['name', 'type'], '.query': ['type=ether'] } });
    expect(await executeRouter(vault, router, print)).toMatchObject({ method: 'POST', body: '{".proplist":["name","type"],".query":["type=ether"]}' });
    expect(routerOperation.safeParse({ transport: 'rest', path: '/../token', method: 'GET' }).success).toBe(false);
  } finally { await Promise.all(servers.filter(server => server.listening).map(server => new Promise(resolve => server.close(resolve)))); }
});
