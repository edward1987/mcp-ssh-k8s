import express from 'express';
import { instanceDocument, instanceVersion, notice, panel, sectionUrl, type AdminSection } from './layout.js';
import { renderInfrastructure, type AdminJob, type AdminSnapshot } from './infrastructure-view.js';
import { session } from '../auth/session.js';
import type { OAuthProvider } from '../auth/oauth.js';
import type { Ctx } from '../service.js';
import type { TunnelManager } from '../tunnel/manager.js';
import { helperReady, setupHelper } from '../import/termiusLocal.js';
import type { WebTunnelManager } from '../tunnel/web.js';
import { CloudflareSetup, CloudflareSetupError } from '../tunnel/cloudflare.js';

/** Instance-wide controls. Deliberately independent of any personal vault. */
export function infrastructureRouter(ctx: Ctx, provider: OAuthProvider, tunnel: TunnelManager, dataDir: string, webTunnel?: WebTunnelManager) {
  const router = express.Router();
  const cloudflare = webTunnel ? new CloudflareSetup(provider.store, webTunnel) : undefined;
  const jobs = new Map<string, AdminJob>();
  router.use((req, res, next) => {
    const s = session(provider.store, req);
    if (!s) return void res.status(401).send('Authentication required');
    if (s.user.role !== 'administrator') return void res.status(403).send('Administrator required');
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.body?.csrf !== s.csrf) return void res.status(403).send('Invalid CSRF token');
    if (req.method !== 'GET' && req.method !== 'HEAD') session(provider.store, req, true);
    next();
  });
  const snapshot = async (): Promise<AdminSnapshot> => {
    const openai = await tunnel.status();
    return {
      endpoint: provider.resource.href, openai, web: webTunnel?.status(),
      tls: ctx.tls?.status(), cloudflare: cloudflare?.status(), jobs: Array.from(jobs),
      busy: Array.from(jobs.values()).some(job => job.state === 'running') || Boolean(cloudflare?.busy),
      termiusReady: process.platform === 'win32' && helperReady(dataDir),
    };
  };
  router.get('/status', async (_req, res) => { res.json({ version: instanceVersion(await snapshot()) }); });
  router.get('/', async (req, res) => {
    const s = session(provider.store, req)!;
    const state = await snapshot();
    const requested = req.query.view;
    const section: AdminSection = requested === 'connections' || requested === 'openai' || requested === 'components' ||
      (requested === 'cloudflare' && state.web) ? requested : 'overview';
    res.type('html').send(instanceDocument({
      section, title: section === 'overview' ? 'Administrare instanță' : undefined, user: s.user.name,
      body: renderInfrastructure(section, state, s.csrf, webTunnel?.mcpPort ?? 7778),
      hasCloudflare: !!state.web, hasTls: !!state.tls,
      refresh: { url: '/identity/admin/status', key: instanceVersion(state) },
    }));
  });
  const rejected = (req: express.Request, res: express.Response, section: AdminSection, status: number, message: string) => {
    const user = session(provider.store, req)!.user.name;
    res.status(status).type('html').send(instanceDocument({
      section, user, hasCloudflare: !!webTunnel, hasTls: !!ctx.tls, title: 'Operație întreruptă',
      body: panel('Detalii', notice(message, status === 409 ? 'warn' : 'bad')),
    }));
  };
  router.post('/tunnel/configure', (req, res) => {
    if ([...jobs.values()].some(j => j.state === 'running')) return rejected(req, res, 'openai', 409, 'Așteaptă finalizarea operației curente.');
    try { tunnel.configure({ tunnelId: req.body.tunnelId, apiKey: req.body.apiKey, autoStart: req.body.autoStart === 'yes' }); ctx.audit.log({ client: 'admin-ui', host: '-', action: 'tunnel-configure', outcome: 'ok' }); res.redirect(sectionUrl('openai')); }
    catch { rejected(req, res, 'openai', 400, 'Verifică identificatorul tunelului și cheia API OpenAI.'); }
  });
  for (const operation of ['start', 'stop'] as const) router.post('/tunnel/' + operation, (req, res) => {
    if ([...jobs.values()].some(j => j.state === 'running')) return rejected(req, res, 'openai', 409, 'Așteaptă finalizarea operației curente.');
    try { tunnel[operation](); ctx.audit.log({ client: 'admin-ui', host: '-', action: 'tunnel-' + operation, outcome: 'ok' }); res.redirect(sectionUrl('openai')); }
    catch { rejected(req, res, 'openai', 400, 'Verifică setările tunelului și starea runtime-ului OpenAI.'); }
  });
  const install = (path: string, id: string, operation: () => Promise<unknown>) => router.post(path, (req, res) => {
    if (req.body.confirm !== 'yes') return void res.status(400).send('Installation acknowledgement required');
    if ([...jobs.values()].some(j => j.state === 'running')) return void res.status(409).send('An installation is already running');
    jobs.set(id, { state: 'running', message: 'Instalare în curs. Reîncarcă starea pentru rezultat.' });
    ctx.audit.log({ client: 'admin-ui', host: '-', action: id, outcome: 'started' });
    void Promise.resolve().then(operation).then(() => { jobs.set(id, { state: 'completed', message: 'Instalare finalizată.' }); ctx.audit.log({ client: 'admin-ui', host: '-', action: id, outcome: 'ok' }); }, () => { jobs.set(id, { state: 'failed', message: 'Instalarea a eșuat. Verifică dependențele și accesul la Internet.' }); ctx.audit.log({ client: 'admin-ui', host: '-', action: id, outcome: 'failed' }); });
    res.redirect(sectionUrl('components'));
  });
  install('/tunnel/install', 'tunnel-install', () => tunnel.install());
  if (webTunnel) {
    router.post('/cloudflare/connect', (req, res) => {
      if ([...jobs.values()].some(j => j.state === 'running') || cloudflare!.busy) return void res.status(409).send('An operation is already running');
      jobs.set('cloudflare-connect', { state: 'running', message: 'Conectare Cloudflare si incarcare domenii in curs.' });
      void cloudflare!.connect({ secret: req.body.secret ?? '', mode: req.body.mode ?? 'token', email: req.body.email ?? '' }).then(() => {
        jobs.set('cloudflare-connect', { state: 'completed', message: 'Cont Cloudflare conectat. Alege domeniul si subdomeniul.' });
        ctx.audit.log({ client: 'admin-ui', host: '-', action: 'cloudflare-connect', outcome: 'ok' });
      }, (error: unknown) => {
        jobs.set('cloudflare-connect', { state: 'failed', message: error instanceof CloudflareSetupError ? error.message : 'Conectarea Cloudflare a esuat. Verifica credentialele si accesul la Internet.' });
        ctx.audit.log({ client: 'admin-ui', host: '-', action: 'cloudflare-connect', outcome: 'failed' });
      });
      res.redirect(sectionUrl('cloudflare'));
    });
    router.post('/cloudflare/provision', (req, res) => {
      if ([...jobs.values()].some(j => j.state === 'running') || cloudflare!.busy) return void res.status(409).send('An operation is already running');
      jobs.set('cloudflare-provision', { state: 'running', message: 'Configurare Cloudflare in curs. Progresul se actualizeaza automat.' });
      const input = { zoneId: req.body.zoneId, subdomain: req.body.subdomain, autoStart: req.body.autoStart === 'yes' };
      ctx.audit.log({ client: 'admin-ui', host: '-', action: 'cloudflare-provision', outcome: 'started' });
      void cloudflare!.provision(input).then(() => {
        jobs.set('cloudflare-provision', { state: 'completed', message: 'Cloudflare configurat. Verifica starea conexiunii si adauga URL-ul MCP in Gemini / Claude.' });
        ctx.audit.log({ client: 'admin-ui', host: '-', action: 'cloudflare-provision', outcome: 'ok' });
      }, (error: unknown) => {
        jobs.set('cloudflare-provision', { state: 'failed', message: error instanceof CloudflareSetupError ? error.message : 'Configurarea Cloudflare nu s-a finalizat. Verifica etapa afisata, credentialele, DNS si variabilele AUTH_URL / MCP_PUBLIC_URL, apoi reia operatia.' });
        ctx.audit.log({ client: 'admin-ui', host: '-', action: 'cloudflare-provision', outcome: 'failed' });
      });
      res.redirect(sectionUrl('cloudflare'));
    });
    install('/web-tunnel/install', 'web-tunnel-install', () => webTunnel.install());
    router.post('/web-tunnel/configure', (req, res) => {
      try {
        if ([...jobs.values()].some(j => j.state === 'running')) return void res.status(409).send('Installation running');
        webTunnel.configure({ origin: req.body.origin, token: req.body.token ?? '', autoStart: req.body.autoStart === 'yes' });
        ctx.audit.log({ client: 'admin-ui', host: '-', action: 'web-tunnel-configure', outcome: 'ok' });
        res.redirect(sectionUrl('cloudflare'));
      } catch { rejected(req, res, 'cloudflare', 400, 'Verifică originea publică HTTPS și tokenul tunelului Cloudflare.'); }
    });
    for (const operation of ['start', 'stop'] as const) router.post('/web-tunnel/' + operation, (req, res) => {
      try {
        if ([...jobs.values()].some(j => j.state === 'running')) return void res.status(409).send('Installation running');
        if (operation === 'start' && provider.resource.href !== new URL('/mcp', provider.issuer).href) throw new Error('OAuth origin mismatch');
        webTunnel[operation]();
        ctx.audit.log({ client: 'admin-ui', host: '-', action: 'web-tunnel-' + operation, outcome: 'ok' });
        res.redirect(sectionUrl('cloudflare'));
      } catch { rejected(req, res, 'cloudflare', 400, 'Verifică starea runtime-ului și repornește instanța dacă URL-ul OAuth s-a schimbat.'); }
    });
  }
  install('/software/termius', 'termius-install', async () => { if (process.platform !== 'win32') throw new Error('Unsupported platform'); await setupHelper(dataDir); });
  return router;
}
