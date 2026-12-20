import { escapeHtml as e } from '../auth/ui.js';
import { CLOUDFLARE_TOKEN_URL, type CloudflareSetup } from '../tunnel/cloudflare.js';
import { notice, panel, statusPill } from './layout.js';

export function cloudflarePanel(s: ReturnType<CloudflareSetup['status']>, csrf: string, busy: boolean, autoStart: boolean, jobs: string) {
  const managed = s.managed;
  const subdomain = s.draft?.subdomain ?? managed?.hostname.split('.')[0] ?? 'mcp';
  const form = (action: string, fields: string, label: string, disabled = false) =>
    `<form class="instance-form" method="post" action="/identity/admin/cloudflare/${action}">
      <input type="hidden" name="csrf" value="${e(csrf)}">${fields}
      <button class="p" type="submit"${disabled || busy ? ' disabled' : ''}>${label}</button></form>`;
  const connect = form('connect', `
    <div class="instance-fields">
      <label>Tip de credențială<select name="mode" data-instance-credential>
        <option value="token"${s.mode === 'token' ? ' selected' : ''}>API Token</option>
        <option value="global"${s.mode === 'global' ? ' selected' : ''}>Global API Key</option>
      </select></label>
      <label>API token / API key Cloudflare<input type="password" name="secret" autocomplete="new-password"${s.hasCredential ? ' placeholder="Credențială salvată"' : ' required'}></label>
      <label data-instance-credential-email>Email Cloudflare pentru Global API Key<input type="email" name="email" value="${e(s.email)}" autocomplete="off"></label>
    </div>
    <p class="form-note">${s.hasCredential ? 'Un câmp gol păstrează credențiala salvată pentru tipul și contul configurate.' : 'Tokenul are nevoie de Zone Read, DNS Edit și Cloudflare Tunnel Edit.'}</p>
    `, s.hasCredential ? 'Verifică și reîncarcă domeniile' : 'Conectează contul');
  const publish = form('provision', `
    <div class="instance-fields">
      <label>Domeniu Cloudflare<select required name="zoneId"><option value="">Alege domeniul</option>
        ${s.zones.map(zone => {
          const selected = (s.draft?.zoneId ?? managed?.zoneId) === zone.id || (!s.draft && !managed && s.zones.length === 1);
          return `<option value="${e(zone.id)}"${selected ? ' selected' : ''}>${e(zone.name)} — ${e(zone.account.name ?? zone.account.id)}</option>`;
        }).join('')}
      </select></label>
      <label>Subdomeniu<input required name="subdomain" maxlength="63" pattern="[a-z0-9](?:(?:[a-z0-9]|-){0,61}[a-z0-9])?" value="${e(subdomain)}" placeholder="mcp"></label>
    </div>
    <label class="instance-check"><input type="checkbox" name="autoStart" value="yes"${(s.draft?.autoStart ?? autoStart) ? ' checked' : ''}><span>Conectează automat la pornirea instanței</span></label>
    <p class="form-note">${s.zones.length ? 'Publică MCP și paginile OAuth pe hostname-ul ales. Schimbarea URL-ului OAuth cere reautorizarea conectorilor.' : 'Conectează un cont Cloudflare pentru a încărca domeniile.'}</p>
    `, managed ? 'Reia publicarea și conectează' : 'Publică și conectează', !s.hasCredential || !s.zones.length);
  return panel('Configurare automată Cloudflare', `
    ${jobs || (s.busy ? notice('Configurare Cloudflare în curs.', 'warn', true) : '')}
    ${managed ? `<dl class="instance-facts"><div><dt>Hostname</dt><dd>${e(managed.hostname)}</dd></div><div><dt>Etapă</dt><dd>${e(managed.phase)}</dd></div></dl>` : ''}
    ${managed?.error ? notice(managed.error, 'bad') : ''}
    <div class="instance-panels">
      <section class="instance-subpanel"><div class="instance-panel-title"><h3>Cont Cloudflare</h3></div>${connect}
        <p><a href="${e(CLOUDFLARE_TOKEN_URL)}" target="_blank" rel="noreferrer">Creează API token Cloudflare <span aria-hidden="true">↗</span></a></p></section>
      <section class="instance-subpanel"><div class="instance-panel-title"><h3>Publicare endpoint</h3></div>${publish}</section>
    </div>`, s.hasCredential ? statusPill(`${s.zones.length} domenii încărcate`, 'ok') : statusPill('Cont neconectat'));
}
