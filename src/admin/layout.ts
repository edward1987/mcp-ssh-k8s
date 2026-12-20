import { escapeHtml as e } from '../auth/ui.js';
import { createHash } from 'node:crypto';

const sections = {
  overview: { title: 'Prezentare generală', href: '/identity/admin' },
  connections: { title: 'Conexiuni MCP', href: '/identity/admin?view=connections' },
  cloudflare: { title: 'Cloudflare', href: '/identity/admin?view=cloudflare' },
  openai: { title: 'Tunel OpenAI', href: '/identity/admin?view=openai' },
  tls: { title: 'HTTPS privat', href: '/identity/admin/tls' },
  components: { title: 'Componente', href: '/identity/admin?view=components' },
} as const;

export type AdminSection = keyof typeof sections;
export const sectionUrl = (section: AdminSection) => sections[section].href;
export const instanceVersion = (state: unknown) => createHash('sha256').update(JSON.stringify(state)).digest('base64url');

export function instanceDocument(options: {
  section: AdminSection; title?: string; user: string; body: string;
  hasCloudflare?: boolean; hasTls?: boolean;
  refresh?: { url: string; key: string };
}) {
  const { section, title = sections[section].title, user, body, refresh } = options;
  const nav = (Object.entries(sections) as Array<[AdminSection, typeof sections[AdminSection]]>)
    .filter(([id]) => (id !== 'cloudflare' || options.hasCloudflare !== false) && (id !== 'tls' || options.hasTls !== false))
    .map(([id, item]) => `<a href="${e(item.href)}"${id === section ? ' aria-current="page"' : ''}>${e(item.title)}</a>`).join('');
  return `<!doctype html>
    <html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="color-scheme" content="dark light"><title>${e(title)} · MCP SSH</title>
    <link rel="stylesheet" href="/identity/style.css"><script src="/identity/progress.js" defer></script></head>
    <body class="instance-admin" data-instance-admin${refresh ? ` data-refresh-url="${e(refresh.url)}" data-refresh-key="${e(refresh.key)}"` : ''}>
    <a class="skip-link" href="#instance-content">Sari la conținut</a>
    <header class="instance-top">
      <a class="brand" href="/identity/admin"><span class="brand-mark" aria-hidden="true">›_</span><strong>MCP SSH</strong></a>
      <div class="instance-top-actions"><span class="instance-user">${e(user)}</span><button type="button" data-instance-theme hidden>Temă luminoasă</button><a class="button" href="/">Vaultul meu</a></div>
    </header>
    <div class="instance-layout">
      <aside class="instance-sidebar"><nav aria-label="Administrarea instanței">${nav}</nav><a class="instance-accounts" href="/identity/">Conturi și acces <span aria-hidden="true">↗</span></a></aside>
      <main class="instance-main" id="instance-content" tabindex="-1">
        <div class="instance-title"><h1>${e(title)}</h1><a class="button" href="${e(sectionUrl(section))}">Reîncarcă</a></div>
        <div class="instance-notice" data-instance-notice hidden role="status"></div>
        ${body}
      </main>
    </div></body></html>`;
}

export function panel(heading: string, content: string, aside = '') {
  return `<section class="instance-panel"><div class="instance-panel-title"><h2>${e(heading)}</h2>${aside}</div>${content}</section>`;
}

export function statusPill(label: string, tone: 'ok' | 'warn' | 'bad' | 'idle' = 'idle') {
  return `<span class="instance-status" data-tone="${tone}">${e(label)}</span>`;
}

export function notice(content: string, tone: 'ok' | 'warn' | 'bad' = 'warn', working = false) {
  return `<div class="instance-notice" data-tone="${tone}" role="${tone === 'bad' ? 'alert' : 'status'}">${e(content)}${working ? '<progress aria-label="Operație în curs"></progress>' : ''}</div>`;
}

export function copyField(label: string, value: string) {
  return `<div class="instance-copy" data-instance-copy><label><span>${e(label)}</span><input type="text" readonly value="${e(value)}" spellcheck="false"></label><button type="button" data-instance-copy-button hidden>Copiază</button></div>`;
}
