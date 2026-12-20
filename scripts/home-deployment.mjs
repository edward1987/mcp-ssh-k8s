import { closeSync, existsSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { parseAllDocuments } from 'yaml';
import { renderDeployment } from './render-deployment.mjs';

export function deploymentLock(path) {
  const token = randomUUID();
  if (existsSync(path)) {
    const prior = JSON.parse(readFileSync(path, 'utf8'));
    if (!Number.isInteger(prior.pid) || prior.pid <= 0) throw new Error('Invalid deployment lock; inspect it before continuing');
    let running = true;
    try { process.kill(prior.pid, 0); } catch (error) { if (error.code === 'ESRCH') running = false; }
    if (running) throw new Error('Another deployment operation is running (PID ' + prior.pid + ')');
    unlinkSync(path);
  }
  const fd = openSync(path, 'wx', 0o600);
  try { writeFileSync(fd, JSON.stringify({ pid: process.pid, token, started: new Date().toISOString() })); } finally { closeSync(fd); }
  return () => { if (existsSync(path) && JSON.parse(readFileSync(path, 'utf8')).token === token) unlinkSync(path); };
}

export function scopedDnsArgs(config, controllerArgs = []) {
  const option = (name, fallback) => controllerArgs.find(a => a.startsWith(name + '='))?.slice(name.length + 1) || fallback;
  return ['--source=ingress', '--namespace=' + config.namespace, '--annotation-filter=external-dns.alpha.kubernetes.io/hostname=' + config.domain, '--provider=cloudflare', '--domain-filter=' + config.dnsZone, '--policy=upsert-only', '--registry=txt', '--txt-owner-id=' + option('--txt-owner-id', 'k8s-homelab'), '--txt-prefix=' + option('--txt-prefix', '_extdns'), '--managed-record-types=A', '--managed-record-types=AAAA', '--managed-record-types=CNAME', '--metrics-address=127.0.0.1:0', '--once'];
}

export function renderHomeDeployment(config, image, publicKey) {
  if (!/^[a-z0-9][a-z0-9-]*$/.test(config.namespace) || !/^[a-z0-9.-]+$/.test(config.domain)) throw new Error('Invalid home deployment name');
  const result = renderDeployment(image, publicKey, 'https://' + config.domain);
  const docs = parseAllDocuments(result.kubernetes).map(d => d.toJSON());
  for (const doc of docs) {
    if (doc.kind === 'Namespace') doc.metadata.name = config.namespace;
    else doc.metadata.namespace = config.namespace;
    if (doc.kind === 'PersistentVolumeClaim') {
      doc.spec.storageClassName = config.storageClass; doc.spec.resources.requests.storage = config.storageSize;
      doc.metadata.annotations = { 'mcp-ssh.pcro.eu/preserve-data': 'true' };
    }
    if (doc.kind === 'Deployment') {
      doc.spec.revisionHistoryLimit = 10;
      doc.spec.progressDeadlineSeconds = 300;
      doc.spec.template.spec.imagePullSecrets = [{ name: 'mcp-ssh-registry' }];
      doc.spec.template.metadata.annotations = { 'mcp-ssh.pcro.eu/image': image };
    }
    if (doc.kind === 'Ingress') {
      Object.assign(doc.metadata.annotations, {
        'cert-manager.io/cluster-issuer': config.clusterIssuer,
        'external-dns.alpha.kubernetes.io/hostname': config.domain,
        'external-dns.alpha.kubernetes.io/target': config.dnsTarget,
        'external-dns.alpha.kubernetes.io/cloudflare-proxied': 'false',
      });
      doc.spec.ingressClassName = config.ingressClass;
    }
    if (doc.kind === 'NetworkPolicy') {
      doc.spec.ingress[0].from[0].namespaceSelector.matchLabels['kubernetes.io/metadata.name'] = config.ingressNamespace;
      // Vault users choose their own SSH/API hosts and custom TCP ports. Only DNS uses UDP.
      doc.spec.egress = [
        { to: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } } }], ports: [{ protocol: 'UDP', port: 53 }, { protocol: 'TCP', port: 53 }] },
        { ports: [{ protocol: 'TCP', port: 1, endPort: 65535 }] },
      ];
    }
  }
  // Port 80 only redirects; the application backend remains TLS-only at the ingress.
  docs.push({ apiVersion: 'traefik.io/v1alpha1', kind: 'Middleware', metadata: { name: 'mcp-ssh-https', namespace: config.namespace }, spec: { redirectScheme: { scheme: 'https', permanent: true } } });
  docs.push({ apiVersion: 'networking.k8s.io/v1', kind: 'Ingress', metadata: { name: 'mcp-ssh-http', namespace: config.namespace, annotations: { 'external-dns.alpha.kubernetes.io/controller': 'ignore', 'traefik.ingress.kubernetes.io/router.entrypoints': 'web', 'traefik.ingress.kubernetes.io/router.middlewares': config.namespace + '-mcp-ssh-https@kubernetescrd' } }, spec: { ingressClassName: config.ingressClass, rules: [{ host: config.domain, http: { paths: [{ path: '/', pathType: 'Prefix', backend: { service: { name: 'mcp-ssh', port: { name: 'http' } } } }] } }] } });
  return docs;
}

export function runtimeHelper(config, name, image, { readOnly = true, code } = {}) {
  const base = parseAllDocuments(readFileSync(fileURLToPath(new URL('../deploy/k8s/workload.yaml', import.meta.url)), 'utf8')).map(d => d.toJSON()).find(d => d.kind === 'Deployment');
  const pod = structuredClone(base.spec.template.spec);
  pod.restartPolicy = 'Never';
  pod.imagePullSecrets = [{ name: 'mcp-ssh-registry' }];
  const app = pod.containers[0];
  app.image = image; app.command = ['/nodejs/bin/node']; app.args = ['--input-type=module', '-e', code];
  app.volumeMounts[0].readOnly = readOnly;
  delete app.startupProbe; delete app.readinessProbe; delete app.livenessProbe; delete app.env;
  return { apiVersion: 'v1', kind: 'Pod', metadata: { name, namespace: config.namespace, labels: { 'mcp-ssh.pcro.eu/helper': 'data' } }, spec: pod };
}
