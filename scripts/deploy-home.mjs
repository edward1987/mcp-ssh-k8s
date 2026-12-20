import { spawn, spawnSync, execFileSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { appendFileSync, chmodSync, closeSync, createReadStream, createWriteStream, existsSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { pipeline } from 'node:stream/promises';
import { Writable } from 'node:stream';
import { createGzip, createGunzip } from 'node:zlib';
import { stringify } from 'yaml';
import { deploymentLock, renderHomeDeployment, runtimeHelper, scopedDnsArgs } from './home-deployment.mjs';
import { streamData, restoreData } from './home-data.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const argv = process.argv.slice(2), action = argv[0] || 'upgrade';
const value = flag => { const i = argv.indexOf(flag); if (i < 0) return undefined; if (!argv[i + 1] || argv[i + 1].startsWith('--')) throw new Error('Missing ' + flag); return argv[i + 1]; };
if (!['deploy', 'upgrade', 'backup', 'rollback', 'status', 'dns'].includes(action)) throw new Error('Use deploy|upgrade|backup|rollback|status|dns [--kubeconfig path] [--migrate-local data-directory] [--reuse-build metadata.json]');
const config = JSON.parse(readFileSync(join(root, 'deploy/home/config.json'), 'utf8'));
config.kubeconfig = resolve(value('--kubeconfig') || config.kubeconfig);
const stateDir = join(root, '.release-cache/home'), releaseDir = join(stateDir, 'releases');
const keyFile = join(stateDir, 'integrity-signing-key.pem'), backupKeyFile = join(stateDir, 'backup-key.bin');
const kubectl = process.env.HOME_KUBECTL_PATH || (process.platform === 'win32' ? 'kubectl.exe' : 'kubectl');
const docker = process.platform === 'win32' ? 'docker.exe' : 'docker';
const baseArgs = ['--kubeconfig', config.kubeconfig, '--context', config.context, '--request-timeout=30s'];
const ns = ['-n', config.namespace];

function run(program, args, { input, inherit = false, env = process.env, timeout = 300000 } = {}) {
  const result = spawnSync(program, args, { cwd: root, encoding: 'utf8', input, env, windowsHide: true, timeout, maxBuffer: 16 * 1024 * 1024, stdio: inherit ? 'inherit' : 'pipe' });
  if (result.status !== 0) throw new Error(`${program} ${args.slice(0, 3).join(' ')} failed: ${result.error?.message || result.stderr?.trim() || 'exit ' + result.status}`);
  return result.stdout?.trim() || '';
}
const k = (...args) => run(kubectl, [...baseArgs, ...args]);
const apply = docs => run(kubectl, [...baseArgs, 'apply', '--server-side', '--field-manager=mcp-ssh-home', '-f', '-'], { input: docs.map(d => stringify(d)).join('---\n') });
function object(kind, name, namespace = config.namespace) {
  const result = run(kubectl, [...baseArgs, ...(namespace ? ['-n', namespace] : []), 'get', kind, name, '--ignore-not-found', '-o', 'json']);
  return result ? JSON.parse(result) : undefined;
}
function protect(path, directory = false) {
  if (process.platform !== 'win32') return chmodSync(path, directory ? 0o700 : 0o600);
  const sid = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true }).match(/S-1-5-[\d-]+/)?.[0];
  if (!sid) throw new Error('Cannot determine deployment key owner');
  const inherited = directory ? '(OI)(CI)' : '';
  execFileSync('icacls.exe', [path, '/inheritance:r', '/grant:r', `*${sid}:${inherited}F`, `*S-1-5-18:${inherited}F`, `*S-1-5-32-544:${inherited}F`], { windowsHide: true, stdio: 'pipe' });
}
function saveJson(path, data) { writeFileSync(path, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 }); }
function ensureBackupKey() {
  if (!existsSync(backupKeyFile)) {
    if (existsSync(join(stateDir, 'backups')) && readdirSync(join(stateDir, 'backups')).some(f => f.endsWith('.aes'))) throw new Error('Backup encryption key is missing; restore it instead of generating a replacement');
    writeFileSync(backupKeyFile, randomBytes(32), { mode: 0o600, flag: 'wx' }); protect(backupKeyFile);
  }
  const key = readFileSync(backupKeyFile); if (key.length !== 32) throw new Error('Invalid backup encryption key'); return key;
}
function signingKey(existing) {
  if (!existsSync(keyFile)) {
    if (existing) throw new Error('Deployment signing key is missing. Restore .release-cache/home/integrity-signing-key.pem before upgrading.');
    writeFileSync(keyFile, generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' }); protect(keyFile);
  }
  const key = createPrivateKey(readFileSync(keyFile)); if (key.asymmetricKeyType !== 'ed25519') throw new Error('Invalid deployment signing key');
  const publicKey = createPublicKey(key).export({ type: 'spki', format: 'der' }).toString('base64');
  const pinned = existing && object('configmap', 'mcp-ssh-integrity')?.data?.['public-key']?.trim();
  if (existing && pinned !== publicKey) throw new Error('Signing key does not match the deployed trust anchor; refusing an implicit key rotation');
  return { privateKey: key.export({ type: 'pkcs8', format: 'pem' }).toString(), publicKey };
}
function registrySecret() {
  const host = config.imageRepository.split('/')[0], dockerConfig = JSON.parse(readFileSync(join(process.env.DOCKER_CONFIG || join(homedir(), '.docker'), 'config.json'), 'utf8'));
  let credentials = dockerConfig.auths?.[host] || dockerConfig.auths?.['https://' + host];
  if (!credentials?.auth) {
    const helper = dockerConfig.credHelpers?.[host] || dockerConfig.credsStore;
    if (!helper) throw new Error('Sign into ' + host + ' with docker login before deploying');
    const result = JSON.parse(run('docker-credential-' + helper, ['get'], { input: host + '\n' }));
    credentials = { auth: Buffer.from(result.Username + ':' + result.Secret).toString('base64') };
  }
  return { apiVersion: 'v1', kind: 'Secret', metadata: { name: 'mcp-ssh-registry', namespace: config.namespace }, type: 'kubernetes.io/dockerconfigjson', data: { '.dockerconfigjson': Buffer.from(JSON.stringify({ auths: { [host]: credentials } })).toString('base64') } };
}
function scale(replicas) { console.log(k(...ns, 'patch', 'deployment', 'mcp-ssh', '--type=merge', '--field-manager=mcp-ssh-home', '-p', JSON.stringify({ spec: { replicas } }))); }
function waitStopped() {
  console.log(k(...ns, 'wait', '--for=delete', 'pod', '-l', 'app=mcp-ssh', '--timeout=120s'));
  const pods = JSON.parse(k(...ns, 'get', 'pods', '-l', 'app=mcp-ssh', '-o', 'json'));
  if (pods.items.length) throw new Error('Application is still writing data; backup aborted');
}
function rollout() { console.log(run(kubectl, [...baseArgs, '--request-timeout=0', ...ns, 'rollout', 'status', 'deployment/mcp-ssh', '--timeout=300s'], { timeout: 330000 })); }
async function helper(image, readOnly, fn) {
  const name = 'mcp-ssh-data-' + randomBytes(5).toString('hex');
  const pod = runtimeHelper(config, name, image, { readOnly, code: "process.on('SIGTERM',()=>process.exit(0)); console.log('Data helper ready'); setInterval(()=>{},1000);" });
  try {
    apply([pod]);
    k(...ns, 'wait', '--for=condition=Ready', 'pod/' + name, '--timeout=120s');
    return await fn(name);
  } finally { k(...ns, 'delete', 'pod', name, '--ignore-not-found', '--wait=true', '--timeout=120s'); }
}
function childExec(name, code, input = false) {
  const child = spawn(kubectl, [...baseArgs, ...ns, 'exec', ...(input ? ['-i'] : []), name, '--', '/nodejs/bin/node', '--input-type=module', '-e', code], { windowsHide: true, stdio: [input ? 'pipe' : 'ignore', 'pipe', 'pipe'] });
  let stderr = ''; child.stderr.on('data', b => { if (stderr.length < 4000) stderr += b; });
  const closed = new Promise((resolve, reject) => { child.once('error', reject); child.once('close', status => status === 0 ? resolve() : reject(new Error('Data helper failed: ' + stderr.trim()))); });
  closed.catch(() => {}); return { child, closed };
}
const magic = Buffer.from('MCPSSHB1');
function decryption(path) {
  const file = Buffer.alloc(20), tag = Buffer.alloc(16), length = statSync(path).size;
  if (length < 36) throw new Error('Truncated encrypted backup');
  const fd = openSync(path, 'r');
  try { readSync(fd, file, 0, 20, 0); readSync(fd, tag, 0, 16, length - 16); } finally { closeSync(fd); }
  if (!file.subarray(0, 8).equals(magic)) throw new Error('Invalid encrypted backup');
  const key = ensureBackupKey(), decipher = createDecipheriv('aes-256-gcm', key, file.subarray(8, 20)); key.fill(0); decipher.setAuthTag(tag);
  return { source: createReadStream(path, { start: 20, end: length - 17 }), decipher };
}
async function verifyEncryptedBackup(path) {
  const { source, decipher } = decryption(path);
  await pipeline(source, decipher, createGunzip(), new Writable({ write(_chunk, _encoding, done) { done(); } }));
}
async function backup(name, tag) {
  const folder = join(stateDir, 'backups'); mkdirSync(folder, { recursive: true, mode: 0o700 }); protect(folder, true);
  const path = join(folder, tag + '.data.jsonl.gz.aes'), partial = path + '.partial';
  const nonce = randomBytes(12), key = ensureBackupKey(), cipher = createCipheriv('aes-256-gcm', key, nonce); key.fill(0);
  const { child, closed } = childExec(name, `await (${streamData.toString()})('/var/lib/mcp-ssh');`);
  try {
    const out = createWriteStream(partial, { mode: 0o600, flags: 'wx' }); out.write(Buffer.concat([magic, nonce]));
    await Promise.all([pipeline(child.stdout, createGzip(), cipher, out), closed]);
    appendFileSync(partial, cipher.getAuthTag()); await verifyEncryptedBackup(partial); renameSync(partial, path); protect(path);
    const digest = createHash('sha256'); for await (const chunk of createReadStream(path)) digest.update(chunk);
    saveJson(path + '.json', { format: 'mcp-ssh-data-aes256gcm-v1', created: new Date().toISOString(), namespace: config.namespace, sha256: digest.digest('hex') });
    console.log('Encrypted data backup: ' + path); return path;
  } catch (error) { child.kill(); if (existsSync(partial)) unlinkSync(partial); throw error; }
}
async function migrateLocal(name, source) {
  if (existsSync(join(source, 'integrity-incident.json'))) throw new Error('The local data contains an active integrity incident. Complete operator recovery before migration.');
  const { child, closed } = childExec(name, `await (${restoreData.toString()})('/var/lib/mcp-ssh');`, true);
  // Run the same streaming archiver locally; its data is never written to a plaintext file.
  const local = spawn(process.execPath, ['--input-type=module', '-e', `await (${streamData.toString()})(${JSON.stringify(resolve(source))});`], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let errors = ''; local.stderr.on('data', b => { errors += b; });
  const localClosed = new Promise((resolve, reject) => { local.once('error', reject); local.once('exit', code => code === 0 ? resolve() : reject(new Error('Local archive failed: ' + errors))); });
  localClosed.catch(() => {});
  try { await Promise.all([pipeline(local.stdout, child.stdin), localClosed, closed]); }
  finally { child.kill(); local.kill(); }
  console.log('Existing local accounts, vaults and audit copied. Original local files retained.');
}
function restoreTemplate(previous) {
  const patch = [{ op: 'replace', path: '/spec/template', value: previous.spec.template }, { op: 'replace', path: '/spec/replicas', value: previous.spec.replicas ?? 1 }];
  run(kubectl, [...baseArgs, ...ns, 'patch', 'deployment', 'mcp-ssh', '--type=json', '--field-manager=mcp-ssh-home', '-p', JSON.stringify(patch)]);
  rollout();
}
function syncDns() {
  const namespace = config.externalDnsNamespace || 'external-dns';
  const controller = object('deployment', 'external-dns', namespace);
  if (!controller) throw new Error('The existing ExternalDNS controller was not found');
  // Reuse its process environment/credential references, with a separate ephemeral
  // metrics port. Explicit namespace + domain filters prevent changes to other apps.
  // Repeated managed-record-types flags are required by the installed v0.19 parser.
  const args = [...baseArgs, '-n', namespace, 'exec', 'deployment/external-dns', '--', '/proc/1/exe', ...scopedDnsArgs(config, controller.spec.template.spec.containers[0].args)];
  const result = spawnSync(kubectl, args, { encoding: 'utf8', windowsHide: true, timeout: 120000, maxBuffer: 4 * 1024 * 1024 });
  if (result.status !== 0) throw new Error('Scoped ExternalDNS synchronization failed for ' + config.domain + '. Application data is retained; retry with node scripts/deploy-home.mjs dns.');
  console.log('ExternalDNS synchronized only ' + config.domain + ' -> ' + config.dnsTarget);
}

mkdirSync(releaseDir, { recursive: true, mode: 0o700 }); protect(stateDir, true);
if (['deploy', 'upgrade', 'backup', 'rollback'].includes(action)) {
  const unlock = deploymentLock(join(stateDir, 'upgrade.lock')); process.once('exit', unlock);
}
const previous = object('deployment', 'mcp-ssh');
const existingPvc = object('pvc', 'mcp-ssh-data');
if (action === 'status') {
  console.log(k(...ns, 'get', 'deployment,pods,pvc,ingress,certificate')); process.exit(0);
}
if (action === 'dns') { syncDns(); process.exit(0); }
const runId = new Date().toISOString().replace(/[-:.]/g, '').replace('Z', '') + '-' + randomBytes(3).toString('hex');
const migration = value('--migrate-local');
if (migration && (previous || (existingPvc && (!argv.includes('--resume-initial') || existingPvc.metadata.annotations?.['mcp-ssh.pcro.eu/preserve-data'] !== 'true')))) throw new Error('Local migration is only allowed for a new installation; existing PVCs are never overwritten. An interrupted initial setup may use --resume-initial; restore still refuses any existing files.');
if (migration) {
  const { createConnection } = await import('node:net');
  const running = await new Promise(resolve => { const socket = createConnection({ host: '127.0.0.1', port: 7777 }); socket.once('connect', () => { socket.destroy(); resolve(true); }); socket.once('error', () => resolve(false)); });
  if (running) throw new Error('Stop the local server before taking a consistent migration copy');
}
if (action === 'backup') {
  if (!previous) throw new Error('Application is not deployed');
  try { scale(0); waitStopped(); await helper(previous.spec.template.spec.containers[0].image, true, name => backup(name, runId)); }
  finally { scale(previous.spec.replicas ?? 1); if (previous.spec.replicas) rollout(); }
  process.exit(0);
}
if (action === 'rollback') {
  const latest = JSON.parse(readFileSync(join(stateDir, 'last-upgrade.json'), 'utf8'));
  const target = JSON.parse(readFileSync(join(latest.release, 'previous-deployment.json'), 'utf8'));
  if (!previous || !existingPvc) throw new Error('No existing application to roll back');
  try { scale(0); waitStopped(); await helper(previous.spec.template.spec.containers[0].image, true, name => backup(name, runId + '-before-rollback')); restoreTemplate(target); }
  catch (error) { restoreTemplate(previous); throw error; }
  console.log('Previous application image restored. PVC and current data retained.'); process.exit(0);
}

const signing = signingKey(previous);
const release = join(releaseDir, runId); mkdirSync(release);
if (previous) saveJson(join(release, 'previous-deployment.json'), previous);
if (existingPvc) saveJson(join(release, 'pvc.json'), existingPvc);
let metadata;
if (value('--reuse-build')) {
  metadata = JSON.parse(readFileSync(resolve(value('--reuse-build')), 'utf8'));
  if (metadata.testKey || metadata.publicKey !== signing.publicKey || !metadata.image.startsWith(config.imageRepository + ':')) throw new Error('Reused image does not match this deployment signing key/repository');
} else {
  const version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;
  const image = config.imageRepository + ':' + version + '-home-' + runId.toLowerCase();
  const output = join(release, 'build.json');
  console.log('Building a signed application image before stopping the running version.');
  run(process.execPath, ['scripts/build-container.mjs', '--tag', image, '--output', output], { inherit: true, timeout: 1800000, env: { ...process.env, MCP_SSH_INTEGRITY_SIGNING_KEY: signing.privateKey } });
  metadata = JSON.parse(readFileSync(output, 'utf8'));
}
console.log('Publishing image to ' + config.imageRepository);
run(docker, ['push', metadata.image], { inherit: true, timeout: 600000 });
const imageInfo = JSON.parse(run(docker, ['image', 'inspect', metadata.image]))[0];
const image = imageInfo.RepoDigests?.find(d => d.startsWith(config.imageRepository + '@sha256:'));
if (!image) throw new Error('Registry did not return a pinned image digest');
// Verify the exact runtime payload that will be started, before touching live data.
run(docker, ['run', '--rm', '--entrypoint', '/nodejs/bin/node', image, 'scripts/integrity.mjs', 'verify', '/app'], { inherit: true });
const docs = renderHomeDeployment(config, image, signing.publicKey);
writeFileSync(join(release, 'kubernetes.yaml'), docs.map(d => stringify(d)).join('---\n'));
let stopped = false, changed = false, backupPath;
try {
  // Namespace and credentials can be prepared while the old application keeps serving.
  console.log(apply([docs.find(d => d.kind === 'Namespace')]));
  console.log(apply([registrySecret()]));
  if (!existingPvc) console.log(apply([docs.find(d => d.kind === 'PersistentVolumeClaim')]));
  k(...ns, 'wait', '--for=jsonpath={.status.phase}=Bound', 'pvc/mcp-ssh-data', '--timeout=120s');
  const pvc = object('pvc', 'mcp-ssh-data');
  if (existingPvc && existingPvc.metadata.uid !== pvc.metadata.uid) throw new Error('PVC identity changed; refusing deployment');
  if (pvc.spec.volumeName) run(kubectl, [...baseArgs, 'patch', 'pv', pvc.spec.volumeName, '--type=merge', '-p', JSON.stringify({ spec: { persistentVolumeReclaimPolicy: 'Retain' } })]);
  if (previous) {
    stopped = true; scale(0); waitStopped();
    backupPath = await helper(previous.spec.template.spec.containers[0].image, true, name => backup(name, runId));
  } else if (migration) {
    await helper(image, false, async name => { await migrateLocal(name, resolve(migration)); backupPath = await backup(name, runId + '-initial-migration'); });
  }
  // Do not re-apply the PVC during upgrades. Image rollout never recreates storage.
  changed = true;
  const resources = docs.filter(d => !['Namespace', 'PersistentVolumeClaim'].includes(d.kind)).map(doc => previous && doc.kind === 'Deployment' ? { ...doc, spec: { ...doc.spec, replicas: 0 } } : doc);
  // Keep zero replicas while applying the new template. Scale is an Update field
  // manager, so applying replicas=1 directly would conflict with its value of 0.
  console.log(apply(resources));
  if (previous) scale(1);
  rollout();
  k(...ns, 'exec', 'deployment/mcp-ssh', '--', '/nodejs/bin/node', 'scripts/healthcheck.mjs');
  k(...ns, 'exec', 'deployment/mcp-ssh', '--', '/nodejs/bin/node', 'scripts/integrity.mjs', 'verify', '/app');
  syncDns();
  const after = object('pvc', 'mcp-ssh-data');
  if (after.metadata.uid !== pvc.metadata.uid) throw new Error('PVC identity changed after rollout');
  const details = { release, image, publicKey: signing.publicKey, backupPath, pvcUid: after.metadata.uid, deployedAt: new Date().toISOString() };
  saveJson(join(release, 'release.json'), details); saveJson(join(stateDir, 'last-upgrade.json'), details);
  writeFileSync(join(root, 'deploy/home/kubernetes.yaml'), docs.map(d => stringify(d)).join('---\n'));
  console.log('Application ready: https://' + config.domain);
  console.log('Data retained on PVC ' + config.namespace + '/mcp-ssh-data (' + after.metadata.uid + ')');
  if (previous) console.log('Rollback if needed: node scripts/deploy-home.mjs rollback');
} catch (error) {
  console.error(error.message);
  if (previous && (stopped || changed)) {
    console.error('Restoring the previous application template without replacing data.');
    try { restoreTemplate(previous); } catch (rollbackError) { console.error('Automatic application rollback failed: ' + rollbackError.message); }
  }
  if (!previous && changed) try { scale(0); } catch {}
  console.error('Persistent data and any completed encrypted backup have been preserved.');
  process.exitCode = 1;
}
