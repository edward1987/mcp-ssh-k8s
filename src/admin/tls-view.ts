import { escapeHtml as e } from '../auth/ui.js';
import type { CloudflareTls } from '../tls/cloudflare.js';
import { copyField, notice, panel, statusPill } from './layout.js';

const certDate = new Intl.DateTimeFormat('ro-RO', { dateStyle: 'long', timeZone: 'Europe/Bucharest' });

export function tlsView(status: ReturnType<CloudflareTls['status']>, csrf: string) {
  const hidden = `<input type="hidden" name="csrf" value="${e(csrf)}">`;
  const expires = status.expires ? certDate.format(status.expires) : '';
  const badge = status.busy ? statusPill('Emitere în curs', 'warn')
    : status.expires && status.expires > Date.now() ? statusPill('Certificat valid', 'ok')
    : statusPill(status.expires ? 'Certificat expirat' : 'Fără certificat', status.expires ? 'bad' : 'idle');
  const details = panel('Certificat și adresă', `
    ${status.url ? copyField('Adresă HTTPS privată', status.url) : '<p>Configurează un nume de domeniu și IP-ul privat pentru a emite certificatul.</p>'}
    <dl class="instance-facts"><div><dt>Furnizor certificat</dt><dd>Let’s Encrypt</dd></div>
    <div><dt>Validare</dt><dd>DNS-01 Cloudflare</dd></div>
    ${expires ? `<div><dt>Expiră la</dt><dd>${e(expires)}</dd></div>` : ''}
    ${status.configured ? `<div><dt>Mediu</dt><dd>${status.staging ? 'Test (staging)' : 'Producție'}</dd></div>` : ''}</dl>
    ${status.busy ? notice('Se emite certificatul. Starea se actualizează automat.', 'warn', true) : ''}
    ${status.lastError ? notice(status.lastError, 'bad') : ''}
    ${status.configured ? `<form class="instance-form" method="post" action="/identity/admin/tls/issue">${hidden}
      <button class="p" type="submit"${status.busy ? ' disabled' : ''}>${expires ? 'Reînnoiește certificatul' : 'Emite certificatul'}</button>
    </form>` : ''}`, badge);
  const config = panel('Configurare DNS și emitere', `
    <p>DNS-only către IP privat. Numele de domeniu va fi vizibil în Certificate Transparency.</p>
    <form class="instance-form" method="post" action="/identity/admin/tls">${hidden}
      <div class="instance-fields">
        <label>Hostname<input required name="hostname" value="${e(status.hostname)}" placeholder="mcp.example.com"></label>
        <label>IP privat VPN<input required name="privateIp" value="${e(status.privateIp)}" placeholder="10.0.0.10"></label>
        <label>Cloudflare Zone ID<input required name="zoneId" value="${e(status.zoneId)}"></label>
        <label>Email ACME<input required type="email" name="email" value="${e(status.email)}"></label>
      </div>
      <label>Cloudflare API token — DNS Edit pentru zona aleasă<input type="password" name="token" autocomplete="new-password"${status.configured ? ' placeholder="Token salvat"' : ' required'}></label>
      ${status.configured ? '<p class="form-note">Un câmp gol păstrează tokenul salvat.</p>' : ''}
      <label class="instance-check"><input type="checkbox" name="staging" value="yes"${status.staging ? ' checked' : ''}><span>Folosește mediul de test Let’s Encrypt.</span></label>
      <label class="instance-check"><input required type="checkbox" name="terms" value="yes"><span>Accept termenii Let’s Encrypt și publicarea DNS și Certificate Transparency.</span></label>
      <button class="p" type="submit">Salvează configurația</button>
    </form>`);
  return `<div class="instance-panels instance-tls">${details}${config}</div>`;
}
