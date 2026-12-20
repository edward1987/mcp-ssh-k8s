import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, readdirSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { tmpdir } from 'node:os';
import { generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { afterEach, expect, it } from 'vitest';
import { deploymentLock, renderHomeDeployment, runtimeHelper, scopedDnsArgs } from '../scripts/home-deployment.mjs';

const dirs: string[] = [];
const temp = () => { const dir = mkdtempSync(join(tmpdir(), 'home-deploy-')); dirs.push(dir); return dir; };
afterEach(() => dirs.splice(0).forEach(path => rmSync(path, { recursive: true, force: true })));
const config = { namespace: 'mcp-ssh', domain: 'mcps.pcro.eu', dnsZone: 'pcro.eu', dnsTarget: '188.26.7.110', clusterIssuer: 'letsencrypt-cloudflare', ingressClass: 'traefik', ingressNamespace: 'traefik', storageClass: 'longhorn', storageSize: '5Gi' };
const image = 'harbor.pcro.eu/apps/mcp-ssh@sha256:' + 'a'.repeat(64);
const publicKey = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
it('refuses concurrent data operations and releases only its own deployment lock', () => {
  const path = join(temp(), 'upgrade.lock');
  const first = deploymentLock(path); expect(() => deploymentLock(path)).toThrow('Another deployment');
  first(); const second = deploymentLock(path); first();
  expect(() => deploymentLock(path)).toThrow('Another deployment'); second();
  const final = deploymentLock(path); final();
});
it('scopes DNS synchronization to this namespace/domain and passes separate record-type flags', () => {
  const args = scopedDnsArgs(config, ['--txt-owner-id=existing-owner', '--txt-prefix=_existing']);
  expect(args).toContain('--namespace=mcp-ssh'); expect(args).toContain('--domain-filter=pcro.eu'); expect(args).toContain('--annotation-filter=external-dns.alpha.kubernetes.io/hostname=mcps.pcro.eu'); expect(args).toContain('--once');
  expect(args).toContain('--txt-owner-id=existing-owner'); expect(args).toContain('--txt-prefix=_existing');
  expect(args.filter(a => a.startsWith('--managed-record-types='))).toEqual(['--managed-record-types=A', '--managed-record-types=AAAA', '--managed-record-types=CNAME']);
  expect(args).toContain('--policy=upsert-only');
});
it('renders the home domain, DNS target, existing issuer, persistent storage and a single isolated writer', () => {
  const docs = renderHomeDeployment(config, image, publicKey);
  const app = docs.find(d => d.kind === 'Deployment')!, ingress = docs.find(d => d.kind === 'Ingress' && d.metadata.name === 'mcp-ssh')!;
  expect(app.spec.strategy.type).toBe('Recreate'); expect(app.spec.replicas).toBe(1);
  expect(app.spec.template.spec.automountServiceAccountToken).toBe(false);
  expect(app.spec.template.spec.containers[0].image).toBe(image);
  expect(app.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem).toBe(true);
  expect(app.spec.template.spec.volumes[0].persistentVolumeClaim.claimName).toBe('mcp-ssh-data');
  expect(docs.find(d => d.kind === 'PersistentVolumeClaim')!.spec.storageClassName).toBe('longhorn');
  expect(ingress.spec.rules[0].host).toBe('mcps.pcro.eu');
  expect(ingress.metadata.annotations['external-dns.alpha.kubernetes.io/target']).toBe('188.26.7.110');
  expect(ingress.metadata.annotations['cert-manager.io/cluster-issuer']).toBe('letsencrypt-cloudflare');
  expect(docs.find(d => d.metadata.name === 'mcp-ssh-http')!.metadata.annotations['external-dns.alpha.kubernetes.io/controller']).toBe('ignore');
  expect(app.spec.template.spec.containers[0].env.find((e: any) => e.name === 'AUTH_URL').value).toBe('https://mcps.pcro.eu');
  const helper = runtimeHelper(config, 'backup-helper', image, { readOnly: true, code: 'setInterval(()=>{},1000)' });
  expect(helper.spec.containers[0].volumeMounts[0].readOnly).toBe(true);
  expect(helper.spec.automountServiceAccountToken).toBe(false);
  expect(helper.spec.containers[0].startupProbe).toBeUndefined();
});

const moduleUrl = JSON.stringify(pathToFileURL(resolve('scripts/home-data.mjs')).href);
const archive = (dir: string) => spawnSync(process.execPath, ['--input-type=module', '-e', `const {streamData}=await import(${moduleUrl}); await streamData(${JSON.stringify(dir)});`], { encoding: 'utf8', windowsHide: true, timeout: 5000, maxBuffer: 8 * 1024 * 1024 });
const restore = (dir: string, input: string) => spawnSync(process.execPath, ['--input-type=module', '-e', `const {restoreData}=await import(${moduleUrl}); await restoreData(${JSON.stringify(dir)});`], { input, encoding: 'utf8', windowsHide: true, timeout: 5000 });
it('round-trips binary keys, SQLite, vault envelopes and audit through a bounded streaming archive', () => {
  const source = temp(), target = temp(); mkdirSync(join(source, 'identity')); mkdirSync(join(source, 'vaults'));
  const binary = Buffer.from(Array.from({ length: 200000 }, (_, i) => i % 256));
  writeFileSync(join(source, 'identity/identity.key'), binary); writeFileSync(join(source, 'identity/identity.sqlite'), binary.subarray(0, 4000));
  writeFileSync(join(source, 'vaults/vault.envelope.json'), '{"encrypted":"sample"}'); writeFileSync(join(source, 'audit.jsonl'), '{"command":"uptime"}\n');
  const backup = archive(source); expect(backup.status, backup.stderr).toBe(0);
  const result = restore(target, backup.stdout); expect(result.status, result.stderr).toBe(0);
  for (const path of ['identity/identity.key', 'identity/identity.sqlite', 'vaults/vault.envelope.json', 'audit.jsonl']) expect(readFileSync(join(target, path))).toEqual(readFileSync(join(source, path)));
  expect(readFileSync(join(source, 'identity/identity.key'))).toEqual(binary);
  expect(restore(target, backup.stdout).status).not.toBe(0);
  expect(readFileSync(join(target, 'identity/identity.key'))).toEqual(binary);
});

it('rejects traversal, corrupt file contents and truncated archives without overwriting an existing data directory', () => {
  const source = temp(); writeFileSync(join(source, 'file'), 'original');
  const backup = archive(source).stdout;
  for (const path of ['../escape', '/absolute', 'a/../../escape', 'C:\\escape', 'a/./file']) {
    const target = temp(); const result = restore(target, backup.replace('"path":"file"', '"path":' + JSON.stringify(path)));
    expect(result.status).not.toBe(0); expect(readdirSync(target)).toEqual([]);
  }
  expect(restore(temp(), backup.replace(Buffer.from('original').toString('base64'), Buffer.from('tampered').toString('base64'))).status).not.toBe(0);
  expect(restore(temp(), backup.split('\n').slice(0, -2).join('\n')).status).not.toBe(0);
  const existing = temp(); writeFileSync(join(existing, 'vault.json'), 'keep-existing');
  expect(restore(existing, backup).status).not.toBe(0); expect(readFileSync(join(existing, 'vault.json'), 'utf8')).toBe('keep-existing');
});
