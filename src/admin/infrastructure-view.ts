import { escapeHtml as e } from '../auth/ui.js';
import { clientSetup } from '../clients.js';
import type { CloudflareSetup } from '../tunnel/cloudflare.js';
import type { TunnelManager } from '../tunnel/manager.js';
import type { WebTunnelManager } from '../tunnel/web.js';
import type { CloudflareTls } from '../tls/cloudflare.js';
import { cloudflarePanel } from './cloudflare.js';
import { copyField, notice, panel, sectionUrl, statusPill, type AdminSection } from './layout.js';

export type AdminJob = { state: 'running' | 'completed' | 'failed'; message: string };
export interface AdminSnapshot {
  endpoint: string;
  openai: Awaited<ReturnType<TunnelManager['status']>>;
  web?: ReturnType<WebTunnelManager['status']>;
  tls?: ReturnType<CloudflareTls['status']>;
  cloudflare?: ReturnType<CloudflareSetup['status']>;
  jobs: Array<[string, AdminJob]>;
  busy: boolean;
  termiusReady: boolean;
}

function jobNotice(job: AdminJob) {
  const tone = job.state === 'failed' ? 'bad' : job.state === 'completed' ? 'ok' : 'warn';
  return notice(job.message, tone, job.state === 'running');
}

function openAiStatus(state: AdminSnapshot['openai']) {
  if (state.ready && state.running) return statusPill('Conectat', 'ok');
  if (state.running) return statusPill('Se conectează', 'warn');
  if (state.lastError) return statusPill('Eroare', 'bad');
  return statusPill(state.configured ? 'Oprit' : 'Neconfigurat');
}

function webStatus(web: NonNullable<AdminSnapshot['web']>) {
  if (web.restartRequired) return statusPill('Restart necesar', 'warn');
  if (web.connected) return statusPill('Conectat', 'ok');
  if (web.reconnecting) return statusPill('Se reconectează', 'warn');
  if (web.running) return statusPill('Se conectează', 'warn');
  if (web.lastError) return statusPill('Eroare', 'bad');
  return statusPill(web.hasToken ? 'Oprit' : 'Neconfigurat');
}

function tlsStatus(tls: NonNullable<AdminSnapshot['tls']>) {
  if (tls.busy) return statusPill('Se emite', 'warn');
  if (tls.expires) return tls.expires > Date.now() ? statusPill('Certificat valid', 'ok') : statusPill('Certificat expirat', 'bad');
  return statusPill(tls.configured ? 'Așteaptă certificatul' : 'Neconfigurat');
}

function metric(section: AdminSection, label: string, value: string, detail: string) {
  return `<a class="instance-metric" href="${e(sectionUrl(section))}"><span class="instance-metric-label">${e(label)} <span aria-hidden="true">↗</span></span>${value}<span class="instance-metric-detail">${e(detail)}</span></a>`;
}

const check = (name: string, label: string, checked = false, required = false) =>
  `<label class="instance-check"><input name="${name}" type="checkbox" value="yes"${checked ? ' checked' : ''}${required ? ' required' : ''}><span>${label}</span></label>`;

export function renderInfrastructure(section: AdminSection, state: AdminSnapshot, csrf: string, localMcpPort: number) {
  const { endpoint, openai, web, tls, cloudflare, jobs, busy, termiusReady } = state;
  const job = (id: string) => {
    const item = jobs.find(([name]) => name === id)?.[1];
    return item ? jobNotice(item) : '';
  };
  const form = (action: string, label: string, fields = '', disabled = false, tone = 'p') =>
    `<form method="post" class="instance-form" action="/identity/admin/${action}"><input type="hidden" name="csrf" value="${e(csrf)}">${fields}
      <button class="${tone}" type="submit"${disabled ? ' disabled' : ''}>${label}</button></form>`;
  const transport = new URL(endpoint).protocol === 'https:' ? 'HTTPS' : 'HTTP local';
  const connection = `<section class="instance-hero"><div class="instance-hero-heading"><div><h2>Endpoint MCP direct</h2><p>Streamable HTTP · OAuth cu MFA</p></div>${statusPill(transport)}</div>
    ${copyField('URL pentru clienți', endpoint)}
    ${section === 'overview' ? `<div class="instance-hero-links"><a class="button" href="${e(sectionUrl('connections'))}">Configurare clienți</a></div>` : ''}
    </section>`;

  if (section === 'overview') {
    const installed = [openai.installed, web?.installed, process.platform === 'win32' ? termiusReady : undefined].filter(flag => flag !== undefined);
    const summaries = [
      metric('openai', 'Tunel OpenAI', openAiStatus(openai), openai.installed ? 'Runtime instalat' : 'Runtime neinstalat'),
      web ? metric('cloudflare', 'Cloudflare', webStatus(web), web.origin || 'Tunel HTTPS opțional') : '',
      tls ? metric('tls', 'HTTPS privat', tlsStatus(tls), tls.hostname || 'Certificat prin DNS-01') : '',
      metric('components', 'Componente', statusPill(`${installed.filter(Boolean).length} / ${installed.length} instalate`, installed.every(Boolean) ? 'ok' : 'idle'),
        busy ? 'Operație în curs' : ['OpenAI', web ? 'cloudflared' : '', process.platform === 'win32' ? 'Termius' : ''].filter(Boolean).join(' · ')),
    ].join('');
    return `${connection}<div class="instance-metrics">${summaries}</div>${jobs.length ?
      panel('Operații recente', [...jobs].reverse().map(([, item]) => jobNotice(item)).join('')) : ''}`;
  }

  if (section === 'connections') {
    const clients = ['claude-web', 'claude-cli', 'gemini-web', 'gemini-cli', 'codex-cli'].map(id => {
      const client = clientSetup(id, '', { endpoint, nodePath: '', bridgePath: '' });
      return `<details class="instance-disclosure"><summary>${e(client.name)}</summary><div><p>${e(client.instructions)}</p>
        ${client.blocks.map(block => `<p><strong>${e(block.title)}</strong></p><pre>${e(block.content)}</pre>`).join('')}</div></details>`;
    }).join('');
    return `${connection}${panel('Configurări pe client', clients)}`;
  }

  if (section === 'openai') {
    return panel('Configurația tunelului', `<p>În ChatGPT selectează <strong>Connection → Tunnel</strong> și <strong>Authentication → OAuth</strong>.</p>
      ${openai.lastError ? notice(openai.lastError, 'bad') : ''}
      ${openai.running && !openai.ready ? notice('Clientul OpenAI a pornit și așteaptă conectarea.', 'warn', true) : ''}
      ${form('tunnel/configure', 'Salvează configurația', `<div class="instance-fields">
        <label>Tunnel ID<input required name="tunnelId" value="${e(openai.tunnelId)}" autocomplete="off"></label>
        <label>API key runtime<input name="apiKey" type="password" autocomplete="new-password"${openai.hasApiKey ? ' placeholder="Cheie salvată"' : ' required'}></label></div>
        ${check('autoStart', 'Pornește automat cu instanța', openai.autoStart)}
        ${openai.hasApiKey ? '<p class="form-note">Un câmp gol păstrează cheia salvată.</p>' : ''}`, busy)}
      <div class="instance-action-row">${openai.running
        ? form('tunnel/stop', 'Oprește tunelul', '', busy, 'd')
        : form('tunnel/start', 'Pornește tunelul', '', busy || !openai.configured || !openai.installed, '')}
        <a href="${e(sectionUrl('components'))}">Gestionează runtime-ul →</a></div>`, openAiStatus(openai));
  }

  if (section === 'cloudflare' && web && cloudflare) {
    const active = web.running || web.reconnecting;
    return `
      ${cloudflarePanel(cloudflare, csrf, busy, web.autoStart, job('cloudflare-connect') + job('cloudflare-provision'))}
      ${panel('Tunel HTTPS existent', `<p>Folosit pentru Gemini Web și Claude Web atunci când endpointul este publicat prin Cloudflare.</p>
        ${web.restartRequired ? notice('Repornește aplicația pentru a activa noul URL OAuth. Verifică AUTH_URL și MCP_PUBLIC_URL dacă sunt definite în mediu.') : ''}
        ${web.lastError ? notice(web.lastError, 'bad') : ''}
        ${active && !web.connected ? notice('Se așteaptă conexiunea cu Cloudflare.', 'warn', true) : ''}
        ${form('web-tunnel/configure', 'Salvează conexiunea web', `<div class="instance-fields">
          <label>URL public HTTPS<input required type="url" name="origin" placeholder="https://mcp.example.com" value="${e(web.origin)}"></label>
          <label>Cloudflare Tunnel token<input type="password" name="token" autocomplete="new-password"${web.hasToken ? ' placeholder="Token salvat"' : ' required'}></label></div>
          ${check('autoStart', 'Conectează automat la pornirea instanței', web.autoStart)}
          ${web.hasToken ? '<p class="form-note">Un câmp gol păstrează tokenul salvat.</p>' : ''}`, busy)}
        <div class="instance-action-row">${active
          ? form('web-tunnel/stop', 'Deconectează tunelul', '', busy, 'd')
          : form('web-tunnel/start', 'Pornește tunelul', '', busy || !web.installed || !web.hasToken || web.restartRequired, '')}
          <a href="${e(sectionUrl('components'))}">Gestionează cloudflared →</a></div>
        <details class="instance-disclosure"><summary>Configurația manuală în Cloudflare Zero Trust</summary><div><ol>
          <li>Creează un tunel Cloudflared administrat din dashboard și copiază tokenul de rulare.</li>
          <li>Asociază hostname-ul public cu serviciul local <code>http://127.0.0.1:${localMcpPort}</code>.</li>
          <li>Salvează setările, repornește aplicația pentru a activa URL-ul OAuth și pornește tunelul.</li>
        </ol><p>Un login interactiv Cloudflare Access pe ruta MCP împiedică conectarea clienților web.</p></div></details>`, webStatus(web))}`;
  }

  return `<div class="instance-panels">
    ${panel('OpenAI tunnel-client', `<p>Runtime oficial OpenAI, verificat SHA-256. Actualizarea poate opri tunelul.</p>${job('tunnel-install')}
      ${form('tunnel/install', openai.installed ? 'Actualizează runtime-ul' : 'Instalează runtime-ul', check('confirm', 'Confirm instalarea sau actualizarea componentei comune.', false, true), busy || openai.installing)}`, statusPill(openai.installed ? openai.version || 'Instalat' : 'Neinstalat', openai.installed ? 'ok' : 'idle'))}
    ${web ? panel('cloudflared', `<p>Runtime oficial Cloudflare, verificat SHA-256. Oprește tunelul înainte de actualizare.</p>${job('web-tunnel-install')}
      ${form('web-tunnel/install', web.installed ? 'Actualizează cloudflared' : 'Instalează cloudflared', check('confirm', 'Confirm descărcarea runtime-ului Cloudflare.', false, true), busy || web.installing || web.running || web.reconnecting)}`, statusPill(web.installed ? 'Instalat' : 'Neinstalat', web.installed ? 'ok' : 'idle')) : ''}
    ${panel('Import Termius Desktop', `${process.platform === 'win32'
      ? `<p>Ajutorul de import rulează într-un mediu Python izolat. Instalarea cere Python 3, Git și acces la internet.</p>${job('termius-install')}
        ${form('software/termius', 'Instalează ajutorul Termius', check('confirm', 'Confirm descărcarea și instalarea.', false, true), busy)}`
      : '<p>Importul local din Termius Desktop este disponibil pe Windows. Importul CSV se face din vault.</p>'}`,
      statusPill(process.platform === 'win32' ? termiusReady ? 'Instalat' : 'Neinstalat' : 'Disponibil pe Windows', termiusReady ? 'ok' : 'idle'))}
  </div>`;
}
