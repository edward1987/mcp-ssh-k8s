"use strict";
const $app = document.getElementById("app");
const { notify, confirmAction, decorate, openDialog } = window.SecureUI;
let csrf = null, tab = "overview", poll = null, renderSeq = 0, navSeq = 0, viewAbort = new AbortController();
let identityUser = null, lastApprovals = '', activeVaultId = null, supportsMultiVault = false;
let auditFilters = { source: 'ai' }, auditPage = 1;
const selected = new Set(), pendingGets = new Map();
try { document.documentElement.dataset.theme = localStorage.getItem('mcp-theme') === 'light' ? 'light' : 'dark'; } catch {}
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
async function api(method, url, body, background = false) {
  const key = url + ':' + (background ? 'background' : navSeq);
  const requestCsrf = csrf;
  if (method === 'GET' && pendingGets.has(key)) return pendingGets.get(key);
  const request = (async () => {
    const r = await fetch(url, { method, credentials: 'same-origin', cache: 'no-store', signal: method === 'GET' && !background ? viewAbort.signal : undefined,
      headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF-Token': csrf } : {}), ...(activeVaultId ? { 'X-Vault-Id': activeVaultId } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (j.code === 'APPLICATION_INTEGRITY_FAILED') { clearSensitive(); entry('Integritatea aplicației nu a putut fi verificată', 'Nu introduce parole. Reinstalează aplicația dintr-o sursă de încredere.', ''); throw new Error(j.error); }
    if (r.status === 401 || j.code === 'VAULT_CHANGED') { if (requestCsrf === csrf) { clearSensitive(); void render(); } throw new Error('locked'); }
    if (!r.ok) throw new Error(j.error || 'Cererea nu a putut fi finalizată.');
    return j;
  })();
  if (method === 'GET') { pendingGets.set(key, request); request.finally(() => { if (pendingGets.get(key) === request) pendingGets.delete(key); }).catch(() => {}); }
  return request;
}
function clearSensitive() {
  renderSeq++; navSeq++; auditFilters = { source: 'ai' }; auditPage = 1;
  csrf = null; activeVaultId = null; selected.clear(); pendingGets.clear(); clearTimeout(poll); viewAbort.abort(); viewAbort = new AbortController();
  document.dispatchEvent(new Event('security-lock'));
  document.querySelectorAll('dialog').forEach(d => d.remove());
  $app.replaceChildren();
}
const act = fn => async (...args) => {
  if (args[0]?.type === 'submit') args[0].preventDefault();
  const button = args[0]?.currentTarget instanceof HTMLButtonElement ? args[0].currentTarget : args[0]?.submitter instanceof HTMLButtonElement ? args[0].submitter : null;
  if (button?.disabled) return;
  const modal = button?.closest('dialog[open]');
  const modalBody = modal && (button.closest('form') || modal.querySelector('.workspace-dialog-body') || modal);
  modalBody?.querySelector('[data-action-error]')?.remove();
  if (button) { button.disabled = true; button.setAttribute('aria-busy', 'true'); }
  const finishProgress = window.OperationProgress.start(button?.closest('form, dialog, .card') || document.getElementById('view') || $app, button?.textContent.trim() || 'Procesare date');
  try { await fn(...args); decorate(); } catch (error) {
    if (error.name !== 'AbortError' && error.message !== 'locked') {
      if (modal?.open && modalBody?.isConnected) {
        const feedback = el('<p class="form-feedback" role="alert" data-action-error></p>');
        feedback.textContent = error.message;
        modalBody.append(feedback);
        feedback.scrollIntoView({ block: 'nearest' });
      } else notify(error.message, true);
    }
  }
  finally { finishProgress(); if (button?.isConnected) { button.disabled = false; button.removeAttribute('aria-busy'); } }
};
const val = id => document.getElementById(id).value;
const el = html => { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstChild; };
function toggleTheme() {
  const theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem('mcp-theme', theme); } catch {}
}
const brand = `<a class="brand" href="/"><span class="brand-mark" aria-hidden="true">›_</span><strong>MCP SSH</strong></a>`;
function accessShell(body) {
  $app.innerHTML = `<div class="access-shell">
    <header class="access-header">${brand}<div class="access-nav">
      ${identityUser ? `<span class="access-user">${esc(identityUser.name)}</span><a href="/identity/">Cont și sesiuni →</a>` : ''}
      ${identityUser?.role === 'administrator' ? '<a href="/identity/admin">Administrare instanță →</a>' : ''}
      <button type="button" data-access-theme aria-label="Schimbă tema">◐</button></div></header>
    ${body}</div>`;
  $app.querySelector('[data-access-theme]').onclick = toggleTheme;
}
const navigation = [
  ['vaults', '▣', 'Vaulturi', 'Vaulturi personale, backup criptat și transfer între servere.'],
  ['overview', '◈', 'Privire de ansamblu', 'Starea infrastructurii și evenimentele recente, într-un singur loc.'],
  ['hosts', '⌘', 'Hosturi SSH', 'Conexiuni, politici de execuție și disponibilitatea serverelor.'],
  ['mikrotik', '◇', 'MikroTik', 'Echipamente RouterOS, conexiuni și import WinBox.'],
  ['checklist', '✓', 'Checklist securitate', 'Verificări și rezultate pentru serverele selectate.'],
  ['k8s', '⬡', 'Kubernetes', 'Clustere și politici pentru operațiile kubectl.'],
  ['keys', '⚿', 'Chei SSH', 'Credențiale stocate în vaultul criptat.'],
  ['import', '↗', 'Import', 'Adaugă infrastructura din configurațiile existente.'],
  ['clients', '⇄', 'Clienți AI', 'Conectare individuală prin OAuth și MFA.'],
  ['approvals', '◇', 'Aprobări', 'Examinează comenzile înainte de a permite execuția.'],
  ['audit', '≡', 'Jurnal de audit', 'Comenzi executate de AI, servere și rezultate, cu filtre.'],
  ['settings', '⚙', 'Setări', 'Blocare automată, limite și parola master.'],
];
function entry(title, description, actions = '') {
  accessShell(`<main class="access-content access-single" id="view"><section class="access-panel"><h1>${esc(title)}</h1>
    <p class="mut">${esc(description)}</p><div class="access-actions">${actions}</div></section></main>`);
}
async function updateBadges() {
  const [a, cl] = await Promise.all([api('GET', '/api/approvals', undefined, true), api('GET', '/api/checklist', undefined, true)]);
  const b = document.getElementById('badge-approvals'); if (b) b.textContent = a.length ? ` ${a.length}` : '';
  const c = document.getElementById('badge-checklist'); if (c) c.textContent = cl.length ? ` ${cl.length}` : '';
  document.title = (a.length ? `(${a.length}) ` : '') + 'MCP SSH · Control Center';
  return { approvals: a, checklist: cl };
}
async function switchTab(nextTab) {
  if (!navigation.some(n => n[0] === nextTab)) return;
  viewAbort.abort(); viewAbort = new AbortController(); tab = nextTab; const sequence = ++navSeq;
  document.querySelector('.workspace-nav-dialog[open]')?.close();
  document.querySelectorAll('nav button').forEach(b => { b.classList.toggle('on', b.dataset.t === tab); b.setAttribute('aria-current', b.dataset.t === tab ? 'page' : 'false'); });
  const current = navigation.find(n => n[0] === tab);
  document.getElementById('page-title').textContent = current[2]; document.getElementById('page-description').textContent = current[3]; document.getElementById('breadcrumb-page').textContent = current[2];
  const view = document.getElementById('view'); view.setAttribute('aria-busy', 'true'); view.innerHTML = '<div class="loading" role="status" aria-label="Se încarcă"></div>';
  try { await views[tab](); if (sequence === navSeq) { decorate(view); view.focus({ preventScroll: true }); } }
  catch (error) { if (error.name !== 'AbortError' && error.message !== 'locked' && sequence === navSeq) { view.innerHTML = `<div class="view-error"><h3>Nu am putut încărca datele</h3><p>${esc(error.message)}</p><button id="retry-view">Încearcă din nou</button></div>`; document.getElementById('retry-view').onclick = () => switchTab(tab); } }
  finally { if (sequence === navSeq && view.isConnected) view.removeAttribute('aria-busy'); }
}
const visibleNavigation = () => navigation.filter(([id]) => supportsMultiVault || id !== 'vaults');
function navigationMarkup() {
  const groups = [
    ['Spațiu de lucru', ['overview', 'vaults']],
    ['Infrastructură', ['hosts', 'mikrotik', 'k8s', 'keys', 'import']],
    ['Acces și control', ['clients', 'approvals', 'checklist', 'audit', 'settings']],
  ];
  return groups.map(([label, ids]) => `<div class="workspace-nav-group"><p class="nav-label">${label}</p>
    ${ids.flatMap(id => visibleNavigation().filter(item => item[0] === id)).map(([id, symbol, title]) =>
      `<button type="button" data-t="${id}"><span class="nav-symbol" aria-hidden="true">${symbol}</span>${title}<span id="badge-${id}" class="workspace-nav-count"></span></button>`).join('')}</div>`).join('');
}
function openPageSearch() {
  if (!csrf || document.querySelector('dialog[open]')) return;
  const content = el(`<div class="workspace-dialog-body navigation-search">
    <label for="workspace-search">Nume pagină</label><input id="workspace-search" type="search" autocomplete="off" placeholder="De exemplu: MikroTik, audit, vaulturi" autofocus>
    <ul class="navigation-results"></ul><p class="mut" data-no-page hidden>Nicio pagină găsită.</p></div>`);
  const dialog = openDialog('Mergi la o pagină', content, { className: 'workspace-search-dialog' });
  const search = content.querySelector('input'), list = content.querySelector('ul');
  const build = () => {
    const normalize = value => value.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase();
    const query = normalize(search.value.trim());
    const pages = visibleNavigation().filter(([id, , title, description]) => normalize([id, title, description].join(' ')).includes(query));
    list.innerHTML = pages.map(([id, symbol, title]) => `<li><button type="button" data-jump="${id}"><span aria-hidden="true">${symbol}</span>${title}<span aria-hidden="true">→</span></button></li>`).join('');
    content.querySelector('[data-no-page]').hidden = pages.length > 0;
  };
  search.oninput = build;
  search.onkeydown = event => {
    const first = list.querySelector('button');
    if (event.key === 'Enter' && first) { event.preventDefault(); first.click(); }
    if (event.key === 'ArrowDown' && first) { event.preventDefault(); first.focus(); }
  };
  list.onclick = event => {
    const button = event.target.closest('button[data-jump]');
    if (button) { dialog.close(); void switchTab(button.dataset.jump); }
  };
  build();
}
function renderWorkspace(user) {
  $app.innerHTML = `<div class="shell workspace-shell">
    <aside class="sidebar"><div class="workspace-brand">${brand}</div><nav aria-label="Navigare principală">${navigationMarkup()}</nav>
      <div class="sidebar-bottom">
        ${user.role === 'administrator' ? '<a href="/identity/admin">Administrare instanță ↗</a>' : ''}
        <a href="/identity/">Conturi și acces ↗</a><a href="/identity/shares">Partajări temporare ↗</a>
        <button class="b d" type="button" id="lock">Blochează vaultul</button>
      </div>
    </aside>
    <div class="workspace"><header class="topbar"><div class="workspace-location">
      <button class="mobile-toggle" id="menu-toggle" aria-label="Deschide meniul" aria-expanded="false">☰</button>
      <span class="breadcrumb"><strong id="breadcrumb-page"></strong></span></div>
      <div class="top-actions"><button type="button" id="page-search"><span>Caută pagină</span><kbd aria-hidden="true">Ctrl K</kbd></button>
      <button type="button" id="connection-state" class="vault-switch" ${supportsMultiVault ? '' : 'disabled'} title="Deschide Vaulturi"></button>
      <button id="theme-toggle" aria-label="Schimbă tema">◐</button></div></header>
      <main class="content"><div class="page-intro"><div><h1 id="page-title"></h1><p id="page-description"></p></div></div>
      <section id="view" tabindex="-1" aria-label="Conținut pagină"></section></main>
    </div></div>`;
  const shell = $app.querySelector('.shell'), sidebar = shell.querySelector('.sidebar');
  sidebar.querySelectorAll('nav button').forEach(button => { button.onclick = () => switchTab(button.dataset.t); });
  document.getElementById('lock').onclick = act(async () => { await api('POST', '/api/lock', {}); clearSensitive(); await render(); });
  document.getElementById('theme-toggle').onclick = toggleTheme;
  document.getElementById('page-search').onclick = openPageSearch;
  document.getElementById('connection-state').onclick = () => switchTab('vaults');
  const menu = document.getElementById('menu-toggle');
  menu.onclick = () => {
    const dialog = openDialog('Navigare', sidebar, { className: 'workspace-nav-dialog' });
    menu.setAttribute('aria-expanded', 'true');
    dialog.addEventListener('close', () => {
      if (shell.isConnected) shell.prepend(sidebar);
      menu.setAttribute('aria-expanded', 'false');
    }, { once: true });
  };
}
document.addEventListener('keydown', event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k' && csrf && !document.querySelector('dialog[open]')) {
    event.preventDefault(); openPageSearch();
  }
});
function schedulePoll() {
  clearTimeout(poll);
  poll = setTimeout(async () => {
    if (document.hidden || !csrf) return;
    try {
      const current = await api('GET', '/api/status', undefined, true);
      if (!current.unlocked || current.vaultId !== activeVaultId) { clearSensitive(); await render(); return; }
      const { approvals } = await updateBadges();
      const signature = JSON.stringify(approvals.map(a => a.id));
      // Never replace a focused approval button while the operator is deciding.
      if (tab === 'approvals' && signature !== lastApprovals && !(document.activeElement?.tagName === 'BUTTON' && document.getElementById('view')?.contains(document.activeElement))) { await views.approvals(); decorate(); }
      const state = document.getElementById('connection-state'); if (state) state.textContent = current.vaultName || 'Vault deblocat';
    } catch (e) { if (e.message !== 'locked' && e.name !== 'AbortError') { const state = document.getElementById('connection-state'); if (state) state.textContent = 'Conexiune întreruptă'; } }
    if (csrf) schedulePoll();
  }, 8000);
}
async function render() {
  clearTimeout(poll); const sequence = ++renderSeq;
  try {
    const identity = await fetch('/identity/me', { cache: 'no-store', credentials: 'same-origin' }).then(r => r.json());
    if (sequence !== renderSeq) return;
    identityUser = identity.user;
    if (!identity.user) { clearSensitive(); entry('Administrare securizată', 'Autentifică-te cu propriul cont pentru a continua.', '<a class="button p" href="/identity/login">Autentificare cu MFA →</a><a class="button" href="/identity/bootstrap">Configurare inițială</a>'); return; }

    const response = await fetch('/api/status', { cache: 'no-store', credentials: 'same-origin' });
    if (response.status === 401) { clearSensitive(); entry('Sesiunea a expirat', 'Autentifică-te din nou pentru a accesa administrarea.', '<a class="button p" href="/identity/login">Autentificare</a>'); return; }
    const status = await response.json(); if (sequence !== renderSeq) return;
    supportsMultiVault = !!status.multiVault;
    if (!status.unlocked) {
      clearSensitive();
      renderLogin(status);
      if (supportsMultiVault) await renderVaultManager(document.getElementById('access-vaults'), true);
      return;
    }
    csrf = status.csrf; activeVaultId = status.vaultId;
    if (!$app.querySelector('.shell')) renderWorkspace(identity.user);
    document.getElementById('connection-state').textContent = status.vaultName || 'Vault deblocat';
    document.getElementById('legacy-migration')?.remove();
    if (status.legacyAvailable) appendLegacyMigration(document.querySelector('.content'), status.exists);
    await switchTab(tab); if (sequence === renderSeq && csrf) schedulePoll();
  } catch (e) { if (sequence === renderSeq) { clearSensitive(); entry('Serviciu indisponibil', 'Verifică dacă aplicația rulează și reîncarcă pagina.', '<a class="button p" href="/">Reîncarcă</a>'); } }
}
function showRecoveryKey(key, buttonLabel = 'Am păstrat cheia în siguranță') {
  clearSensitive();
  entry('Vault creat', 'Salvează cheia de recuperare pentru a finaliza configurarea.');
  const body = el(`<div class="workspace-dialog-body">
    <p>Păstrează cheia separat de backup. O poți folosi pentru a recupera vaultul dacă uiți parola master.</p>
    <pre class="recovery-key">${esc(key)}</pre>
    <p data-copy-status class="mut" role="status"></p><div class="dialog-actions">
      <button type="button" data-copy-key>Copiază cheia</button><button type="button" class="p" id="recovery-saved">${esc(buttonLabel)}</button></div></div>`);
  const dialog = openDialog('Salvează cheia de recuperare', body, { dismissible: false });
  body.querySelector('[data-copy-key]').onclick = async () => {
    const feedback = body.querySelector('[data-copy-status]');
    try { await navigator.clipboard.writeText(key); feedback.textContent = 'Cheie copiată.'; }
    catch {
      const selection = getSelection(), range = document.createRange();
      range.selectNodeContents(body.querySelector('pre')); selection.removeAllRanges(); selection.addRange(range);
      feedback.textContent = 'Cheia este selectată. Copiaz-o folosind tastatura.';
    }
  };
  body.querySelector('#recovery-saved').onclick = () => { dialog.close(); clearSensitive(); void render(); };
}
function vaultForm(title, content, submit, handler) {
  const form = el(`<form class="workspace-dialog-body vault-form">${content}<p class="form-feedback" role="alert" hidden></p>
    <div class="dialog-actions"><button type="button" data-cancel>Anulează</button><button type="submit" class="p">${esc(submit)}</button></div></form>`);
  const dialog = openDialog(title, form);
  form.querySelector('[data-cancel]').onclick = () => { if (!form.querySelector('[aria-busy="true"]')) dialog.close(); };
  form.onsubmit = act(async () => {
    const feedback = form.querySelector('.form-feedback');
    feedback.hidden = true;
    try { await handler(new FormData(form), dialog); }
    catch (error) {
      if (error.message !== 'locked') { feedback.textContent = error.message; feedback.hidden = false; }
    }
  });
  return dialog;
}
const masterInput = (name, label, create = false) => `<label class="form-field">${esc(label)}
  <input name="${name}" type="password" required ${create ? 'minlength="12" autocomplete="new-password"' : 'autocomplete="current-password"'} maxlength="1024"></label>`;
function recoverVault(name) {
  vaultForm('Recuperează vaultul', `<p>Folosește cheia de recuperare pentru <strong>${esc(name)}</strong> și setează o parolă nouă.</p>
    <label class="form-field">Cheie de recuperare<input name="recovery" required autocomplete="off" spellcheck="false"></label>
    ${masterInput('password', 'Parolă master nouă', true)}`, 'Recuperează', async (fields, dialog) => {
    const result = await api('POST', '/api/recover', { password: fields.get('password'), recovery: fields.get('recovery') });
    if (dialog.isConnected) showRecoveryKey(result.recoveryKey);
  });
}
function renderLogin(status) {
  const { exists, legacyAvailable } = status;
  const name = status.vaultName || 'Vault personal';
  const title = exists ? 'Deblochează vaultul' : 'Creează vaultul personal';
  accessShell(`<main id="view" class="access-content ${supportsMultiVault ? 'access-grid' : 'access-single'}">
    <section class="access-panel access-unlock">
      <div class="access-panel-heading"><span class="vault-symbol" aria-hidden="true">▣</span>
      <span class="access-state">${exists ? 'Blocat' : 'De configurat'}</span></div>
      <h1>${title}</h1>
      <p class="access-vault-name">${esc(name)}</p>
      <form id="login">
        <input type="text" name="username" value="mcp-ssh-vault" autocomplete="username" hidden>
        <label for="pw">Parolă master</label>
        <div class="password-control"><input name="password" id="pw" type="password" required maxlength="1024" aria-describedby="unlock-hint"
          ${exists ? 'autocomplete="current-password"' : 'autocomplete="new-password" minlength="12"'}>
          <button type="button" id="show-master" aria-controls="pw" aria-pressed="false">Arată</button></div>
        <p id="unlock-hint" class="mut">${exists ? 'Folosește parola master a acestui vault.' : 'Alege o parolă de cel puțin 12 caractere.'}</p>
        <p id="err" class="form-feedback" role="alert" hidden></p>
        <button type="submit" class="p unlock-submit">${exists ? 'Deblochează vaultul' : 'Creează vaultul'}</button>
      </form>
      ${exists && supportsMultiVault ? '<button type="button" class="text-action" id="recover-vault">Recuperează vaultul</button>' : ''}
      ${legacyAvailable ? '<div id="legacy-slot"></div>' : ''}
    </section>
    ${supportsMultiVault ? '<div id="access-vaults" aria-busy="true"><div class="loading" role="status" aria-label="Se încarcă vaulturile"></div></div>' : ''}
    </main>`);
  const form = document.getElementById('login');
  const password = form.querySelector('#pw');
  const show = form.querySelector('#show-master');
  show.onclick = () => {
    const visible = password.type === 'password';
    password.type = visible ? 'text' : 'password';
    show.textContent = visible ? 'Ascunde' : 'Arată';
    show.setAttribute('aria-pressed', String(visible));
  };
  form.onsubmit = act(async () => {
    const feedback = form.querySelector('#err');
    feedback.hidden = true;
    password.removeAttribute('aria-invalid');
    try {
      const result = await api('POST', exists ? '/api/unlock' : '/api/setup', { password: password.value });
      form.reset();
      if (!form.isConnected) return;
      if (result.recoveryKey) showRecoveryKey(result.recoveryKey);
      else await render();
    } catch (error) {
      if (error.message !== 'locked') {
        password.setAttribute('aria-invalid', 'true');
        feedback.textContent = error.message;
        feedback.hidden = false;
      }
    }
  });
  const recover = document.getElementById('recover-vault');
  if (recover) recover.onclick = () => recoverVault(name);
  if (legacyAvailable) appendLegacyMigration(document.getElementById('legacy-slot'), exists);
}
function appendLegacyMigration(target, exists) {
  const panel = el(`<section class="migration-callout" id="legacy-migration"><h2>Vaultul vechi este disponibil</h2>
    <button type="button" class="text-action">Importă vaultul vechi</button></section>`);
  target.prepend(panel);
  panel.querySelector('button').onclick = () => vaultForm('Importă vaultul vechi', `
    <p>${exists ? 'Importul este disponibil când vaultul personal este gol. Cheia de recuperare existentă rămâne valabilă.' : 'Aplicația creează un vault personal și păstrează o copie a vaultului vechi.'}</p>
    ${masterInput('oldPassword', 'Parola master a vaultului vechi')}
    ${masterInput('password', exists ? 'Parola master a vaultului personal existent' : 'Parolă master pentru noul vault personal', !exists)}
    <label class="instance-check"><input required type="checkbox" name="confirm"><span>Confirm că vaultul vechi îmi aparține și îl import în acest cont.</span></label>`,
    'Importă vaultul vechi în contul meu', async (fields, dialog) => {
      const result = await api('POST', '/api/migrate', { oldPassword: fields.get('oldPassword'), password: fields.get('password') });
      if (result.recoveryKey) showRecoveryKey(result.recoveryKey, 'Deschide vaultul');
      else { dialog.close(); await render(); notify('Vaultul vechi a fost importat.'); }
    });
}

document.addEventListener('visibilitychange', () => { if (document.hidden) clearTimeout(poll); else if (csrf) { void api('GET', '/api/status', undefined, true).then(() => schedulePoll()).catch(() => {}); } });
let lastActivitySent = 0;
const recordInteraction = event => {
  if (!event.isTrusted || !csrf || document.hidden || event.target.closest?.('#lock') || Date.now() - lastActivitySent < 60000) return;
  lastActivitySent = Date.now();
  void api('POST', '/api/activity', {}).catch(() => {});
};
document.addEventListener('pointerdown', recordInteraction, { passive: true });
document.addEventListener('keydown', recordInteraction, { passive: true });
window.addEventListener('pageshow', event => { if (event.persisted) { clearSensitive(); void render(); } });
window.addEventListener('pagehide', () => clearSensitive());

// ---- views ----
async function renderVaultManager(container, compact = false) {
  const sequence = navSeq;
  let state;
  try { state = await api('GET', '/api/vaults'); }
  catch (error) {
    if (container.isConnected && sequence === navSeq && error.message !== 'locked') {
      container.removeAttribute('aria-busy');
      container.innerHTML = '<div class="view-error"><p>Lista vaulturilor nu a putut fi încărcată.</p><button type="button">Reîncearcă</button></div>';
      container.querySelector('button').onclick = () => renderVaultManager(container, compact);
    }
    return;
  }
  if (!container.isConnected || sequence !== navSeq) return;
  const panel = el(`<section class="${compact ? 'access-panel' : 'workspace-section'} vault-inventory">
    <div class="vault-panel-heading"><h2>Vaulturile mele</h2><span class="vault-count">${state.vaults.length}</span></div>
    <ul class="vault-list">${state.vaults.map(v => `<li class="vault-list-item"${v.selected ? ' data-selected' : ''}>
      <span class="vault-symbol" aria-hidden="true">▣</span><div class="vault-description"><strong>${esc(v.name)}</strong>
      <span>${v.selected ? 'Selectat · ' : ''}${v.unlocked ? compact ? 'Deschis în altă sesiune' : 'Deschis' : v.exists ? 'Blocat' : 'De configurat'}</span></div>
      ${compact && v.selected || !compact && v.unlocked ? '' : `<button type="button" class="vault-open-action" data-vault-open="${esc(v.id)}"
      aria-label="${v.exists ? 'Deschide' : 'Alege'} ${esc(v.name)}">${v.exists ? 'Deschide' : 'Alege'}</button>`}
    </li>`).join('')}</ul>
    <div class="vault-actions">
      <button type="button" class="${compact ? '' : 'p'}" data-vault-create>Creează un vault</button>
      <button type="button" data-vault-import>Importă backup</button>
      ${!compact && csrf ? '<button type="button" data-vault-export>Exportă vaultul deschis</button>' : ''}
    </div></section>`);
  container.replaceChildren(panel);
  if (compact) container.removeAttribute('aria-busy');
  const management = (url, body) => api('POST', url, { ...body, csrf: state.csrf });
  const switchVault = async (id, password) => {
    await management(`/api/vaults/${encodeURIComponent(id)}/${password === undefined ? 'select' : 'open'}`, password === undefined ? {} : { password });
    clearSensitive();
    await render();
  };
  panel.querySelectorAll('[data-vault-open]').forEach(button => {
    const vault = state.vaults.find(item => item.id === button.dataset.vaultOpen);
    button.onclick = vault.exists ? () => vaultForm('Deschide vaultul', `
      <p>Vault selectat pentru deschidere: <strong>${esc(vault.name)}</strong>.</p>
      ${!compact ? '<p class="mut">Vaultul deschis acum se va bloca după autentificare.</p>' : ''}
      ${masterInput('password', 'Parolă master')}`, 'Deschide vaultul', fields => switchVault(vault.id, fields.get('password')))
      : act(() => switchVault(vault.id));
  });
  panel.querySelector('[data-vault-create]').onclick = () => vaultForm('Creează un vault', `
    <label class="form-field">Nume vault nou<input name="name" required maxlength="100" autocomplete="off"></label>
    ${masterInput('password', 'Parolă pentru vaultul nou', true)}`, 'Creează vault', async fields => {
    const result = await management('/api/vaults', { name: fields.get('name'), password: fields.get('password') });
    showRecoveryKey(result.recoveryKey, 'Am salvat cheia');
  });
  panel.querySelector('[data-vault-import]').onclick = () => vaultForm('Importă un backup criptat', `
    <p>Alege un backup JSON exportat din MCP SSH. Importul creează un vault separat și păstrează cheia lui de recuperare.</p>
    <label class="form-field">Fișier backup criptat<input name="file" type="file" accept=".json,application/json" required></label>
    <label class="form-field">Nume pentru vaultul importat<input name="name" required maxlength="100" autocomplete="off"></label>
    ${masterInput('password', 'Parola master din backup')}`, 'Importă vault', async fields => {
    const file = fields.get('file');
    if (!file?.size || file.size > 18 * 1024 * 1024) throw new Error('Alege un backup JSON de maximum 18 MiB.');
    let backup; try { backup = JSON.parse(await file.text()); } catch { throw new Error('Fișierul nu conține un backup JSON valid.'); }
    await management('/api/vaults/import', { name: fields.get('name'), password: fields.get('password'), backup });
    clearSensitive(); await render(); notify('Vault importat și deschis.');
  });
  const exportButton = panel.querySelector('[data-vault-export]');
  if (exportButton) exportButton.onclick = () => vaultForm('Exportă vaultul deschis', `
    <p>Descarcă o copie criptată. Pentru import vei avea nevoie de parola master.</p>
    ${masterInput('password', 'Confirmă parola master')}`, 'Descarcă backup criptat', async (fields, dialog) => {
    const backup = await api('POST', '/api/vaults/export', { password: fields.get('password') });
    const url = URL.createObjectURL(new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' }));
    const anchor = document.createElement('a');
    anchor.href = url; anchor.download = `vault-${state.selectedId}-${new Date().toISOString().slice(0, 10)}.json`;
    anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    dialog.close(); notify('Backup criptat descărcat.');
  });
}

const routerProtocols = [['ssh', 'SSH'], ['api', 'API'], ['api-ssl', 'API-SSL'], ['rest', 'REST']];
const routerProtocolOptions = preferred => routerProtocols.map(([value, name]) =>
  `<option value="${value}" ${value === preferred ? 'selected' : ''}>${name}</option>`).join('');
const routerCanAuthenticate = (router, protocol) => router.hasPassword || (protocol === 'ssh' && !!router.sshKeyId);

function routerDialog(title, content) {
  return openDialog(title, el(`<div class="workspace-dialog-body">${content}</div>`));
}

async function renderMikrotik() {
  const view = document.getElementById('view'), sequence = navSeq, sessionCsrf = csrf;
  const [devices, keys] = await Promise.all([api('GET', '/api/mikrotik'), api('GET', '/api/keys')]);
  const active = () => navSeq === sequence && csrf === sessionCsrf && view.isConnected;
  if (!active()) return;
  view.innerHTML = `<div class="card">
    <div class="section-title"><h3>Echipamente</h3><button type="button" class="b p" id="mk-new">Adaugă echipament</button></div>
    ${devices.length ? `<div class="table-wrap"><table><thead><tr><th>Echipament</th><th>Adresă</th><th>Utilizator</th><th>Protocol preferat</th><th>Acțiuni</th></tr></thead><tbody>
      ${devices.map(router => `<tr><td><strong>${esc(router.name)}</strong>${router.group ? `<br><span class="mut">${esc(router.group)}</span>` : ''}</td>
        <td>${esc(router.hostname)}</td><td>${esc(router.user)}</td><td>${esc(routerProtocols.find(([id]) => id === router.preferred)?.[1])}
          ${routerCanAuthenticate(router, router.preferred) ? '' : '<br><span class="tag bad">Credențiale lipsă</span>'}</td>
        <td><div class="row"><button type="button" data-mk-access="${esc(router.id)}">Conectare</button><button type="button" data-mk-edit="${esc(router.id)}">Editează</button><button type="button" class="b d" data-mk-delete="${esc(router.id)}">Șterge</button></div></td></tr>`).join('')}
      </tbody></table></div>` : '<div class="empty-state">Adaugă un echipament sau importă lista din WinBox.</div>'}
    </div><form class="card" id="mk-import"><h3>Import WinBox</h3><label>Lista de echipamente (.wbx sau .cdb)<input name="file" type="file" accept=".wbx,.cdb" required></label>
      <p class="mut">Reimportul recunoaște echipamentele după adresă și utilizator. Parolele disponibile în lista CDB completează intrările fără parolă.</p>
      <button type="submit" class="b">Importă</button></form>`;

  const form = (router = {}) => {
    const dialog = routerDialog(router.id ? 'Editează echipamentul' : 'Adaugă echipament', `<form>
      <div class="grid">
      <label>Nume<input name="name" required maxlength="255" value="${esc(router.name)}"></label>
      <label>Adresă IP sau nume DNS<input name="hostname" required maxlength="255" value="${esc(router.hostname)}"></label>
      <label>Utilizator<input name="user" required maxlength="255" value="${esc(router.user ?? '')}"></label>
      <label>Grup<input name="group" maxlength="255" value="${esc(router.group)}"></label>
      <label>Parolă<input name="password" type="password" autocomplete="new-password" placeholder="${router.hasPassword ? 'Parolă salvată' : ''}"></label>
      <label>Cheie SSH<select name="sshKeyId"><option value="">Folosește parola</option>${keys.map(key =>
        `<option value="${esc(key.id)}" ${key.id === router.sshKeyId ? 'selected' : ''}>${esc(key.name)}</option>`).join('')}</select></label>
      <label>Protocol preferat<select name="preferred">${routerProtocolOptions(router.preferred)}</select></label>
      <label>REST<select name="restHttp"><option value="">HTTPS</option><option value="1" ${router.restHttp ? 'selected' : ''}>HTTP (necriptat)</option></select></label>
      ${routerProtocols.map(([id, label], index) => `<label>Port ${label}<input name="port-${id}" type="number" min="1" max="65535" step="1" placeholder="${[22, 8728, 8729, router.restHttp ? 80 : 443][index]}" value="${esc(router.ports?.[id])}"></label>`).join('')}
      </div>
      ${router.winboxPort ? `<p class="mut">Port WinBox din import ${esc(router.winboxPort)}</p>` : ''}
      <label>Notițe<textarea name="note" maxlength="4096">${esc(router.note)}</textarea></label>
      <label>Certificat CA pentru API-SSL și HTTPS REST<textarea name="ca" maxlength="65536" placeholder="${router.hasCa ? 'Certificat salvat' : 'PEM, opțional'}"></textarea></label>
      <label><input type="checkbox" name="emptyPassword"> Folosește o parolă goală</label>
      ${router.hasPassword ? '<label><input type="checkbox" name="clearPassword"> Șterge parola salvată</label>' : ''}
      ${router.hasCa ? '<label><input type="checkbox" name="clearCa"> Șterge certificatul salvat</label>' : ''}
      ${supportsMultiVault ? `<label><input type="checkbox" name="mcpRead" ${router.mcpRead ? 'checked' : ''}> Permite citirea identității, resurselor și interfețelor prin MCP</label>` : ''}
      <div class="dialog-actions"><button class="b p" type="submit">Salvează</button></div>
      </form>`);
    dialog.querySelector('form').onsubmit = act(async event => {
      const data = new FormData(event.currentTarget);
      const ports = Object.fromEntries(routerProtocols.flatMap(([id]) => data.get('port-' + id) ? [[id, Number(data.get('port-' + id))]] : []));
      const { name, hostname, user, group, note, preferred, sshKeyId } = Object.fromEntries(data);
      const password = data.has('emptyPassword') ? '' : data.get('password') || undefined;
      const ca = data.has('clearCa') ? '' : data.get('ca') || undefined;
      await api(router.id ? 'PUT' : 'POST', '/api/mikrotik' + (router.id ? '/' + encodeURIComponent(router.id) : ''), {
        name, hostname, user, group, note, preferred, sshKeyId, password, ca, ports,
        clearPassword: data.has('clearPassword'), restHttp: data.has('restHttp') && !!data.get('restHttp'), mcpRead: data.has('mcpRead'),
      });
      if (dialog.isConnected) dialog.close();
      if (active()) await renderMikrotik();
    });
  };
  const access = router => {
    const dialog = routerDialog(router.name, `<div class="row"><label>Protocol<select id="mk-protocol">${routerProtocolOptions(router.preferred)}</select></label>
      <button type="button" id="mk-test">Testează conexiunea</button></div>
      <div id="mk-auth-hint" class="form-feedback" hidden><span></span> <button type="button" class="text-action">Editează credențialele →</button></div>
      <form><div id="mk-operation"></div><button class="b p" type="submit">Execută</button></form>
      <pre id="mk-result" role="status" hidden></pre>`);
    const endpoint = '/api/mikrotik/' + encodeURIComponent(router.id);
    const protocol = dialog.querySelector('#mk-protocol');
    const fields = dialog.querySelector('#mk-operation');
    const output = dialog.querySelector('#mk-result');
    const authHint = dialog.querySelector('#mk-auth-hint');
    authHint.querySelector('button').onclick = () => { dialog.close(); form(router); };
    const show = result => { if (!dialog.isConnected || !active()) return; output.hidden = false; output.textContent = JSON.stringify(result, null, 2); };
    const update = () => {
      const needsCredential = !routerCanAuthenticate(router, protocol.value);
      authHint.hidden = !needsCredential;
      authHint.querySelector('span').textContent = protocol.value === 'ssh' ? 'Configurează o parolă sau o cheie SSH.' : 'Acest protocol cere o parolă RouterOS.';
      dialog.querySelector('#mk-test').disabled = needsCredential;
      dialog.querySelector('button[type=submit]').disabled = needsCredential;
      if (protocol.value === 'rest') {
        fields.innerHTML = `<div class="grid"><label>Metodă<select name="method">${['GET','POST','PUT','PATCH','DELETE'].map(method => `<option>${method}</option>`).join('')}</select></label>
          <label>Cale după /rest<input name="path" required placeholder="/system/identity"></label></div>
          <label>Parametri de căutare (obiect JSON)<textarea name="query"></textarea></label>
          <label>Corpul cererii (obiect JSON)<textarea name="body"></textarea></label>`;
      } else {
        const ssh = protocol.value === 'ssh';
        fields.innerHTML = `<label>Comandă RouterOS<input name="command" required placeholder="${ssh ? '/system identity print' : '/system/identity/print'}"></label>
          ${ssh ? '' : '<label>Argumente API, câte unul pe linie<textarea name="words" placeholder="=.proplist=name"></textarea></label>'}`;
      }
    };
    protocol.onchange = update;
    update();
    dialog.querySelector('#mk-test').onclick = act(async () => {
      output.hidden = true;
      const { result } = await api('POST', endpoint + '/test', { transport: protocol.value });
      show(result);
    });
    dialog.querySelector('form').onsubmit = act(async event => {
      const transport = protocol.value;
      const data = new FormData(event.currentTarget);
      const property = name => data.get(name)?.trim() ? JSON.parse(data.get(name)) : undefined;
      const request = transport === 'rest'
        ? { transport, method: data.get('method'), path: data.get('path').trim(), body: property('body'), query: property('query') }
        : { transport, command: data.get('command').trim(), ...(transport === 'ssh' ? {} : { words: data.get('words').split('\n').map(line => line.trim()).filter(Boolean) }) };
      if (request.method !== 'GET' && !await confirmAction(`Execuți operația pe ${router.name} prin ${routerProtocols.find(([id]) => id === transport)[1]}?`)) return;
      if (!active() || !dialog.isConnected) return;
      output.hidden = true;
      const { result } = await api('POST', endpoint + '/run', request);
      show(result);
    });
  };
  const byId = new Map(devices.map(router => [router.id, router]));
  view.querySelector('#mk-new').onclick = () => form();
  view.querySelectorAll('[data-mk-edit]').forEach(button => { button.onclick = () => form(byId.get(button.dataset.mkEdit)); });
  view.querySelectorAll('[data-mk-access]').forEach(button => { button.onclick = () => access(byId.get(button.dataset.mkAccess)); });
  view.querySelectorAll('[data-mk-delete]').forEach(button => {
    button.onclick = act(async () => {
      const router = byId.get(button.dataset.mkDelete);
      if (!await confirmAction(`Ștergi echipamentul ${router.name} din vault?`) || !active()) return;
      await api('DELETE', '/api/mikrotik/' + encodeURIComponent(router.id));
      if (active()) await renderMikrotik();
    });
  });
  view.querySelector('#mk-import').onsubmit = act(async event => {
    const file = new FormData(event.currentTarget).get('file');
    if (!file?.size || file.size > 2 * 1024 * 1024) throw new Error('Selectează un fișier WinBox de maximum 2 MiB.');
    const buffer = new Uint8Array(await file.arrayBuffer());
    if (!active()) return;
    const parts = [];
    for (let offset = 0; offset < buffer.length; offset += 16384) parts.push(String.fromCharCode(...buffer.subarray(offset, offset + 16384)));
    const { added, updated, skipped, passwordsAdded } = await api('POST', '/api/mikrotik/import', { file: btoa(parts.join('')) });
    if (!active()) return;
    notify(`Adăugate ${added} · Actualizate ${updated} · Omise ${skipped}${passwordsAdded ? ` · Parole completate ${passwordsAdded}` : ''}`);
    await renderMikrotik();
  });
}

const views = {
  mikrotik: renderMikrotik,
  async vaults() { const view = document.getElementById('view'); view.replaceChildren(); await renderVaultManager(view); },
  async overview() {
    const sequence = navSeq;
    const [hosts, clusters, approvals, audit] = await Promise.all([
      api('GET', '/api/hosts'), api('GET', '/api/clusters'), api('GET', '/api/approvals'), api('GET', '/api/audit'),
    ]);
    if (sequence !== navSeq) return;
    const online = hosts.filter(host => host.online === true).length;
    const checked = hosts.filter(host => typeof host.online === 'boolean').length;
    const unrestricted = [...hosts, ...clusters].filter(resource => resource.mode === 'free').length;
    const metric = (id, symbol, label, value, note, warning = false) => `<button type="button" class="metric workspace-metric${warning ? ' warning' : ''}" data-overview="${id}">
      <span class="workspace-metric-symbol" aria-hidden="true">${symbol}</span><span class="metric-label">${label}</span>
      <strong class="metric-value">${value}</strong><span class="metric-note">${note}</span></button>`;
    const recent = audit.slice(0, 6);
    const date = new Intl.DateTimeFormat('ro-RO', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    const view = document.getElementById('view');
    view.innerHTML = `<div class="metrics workspace-metrics">
      ${metric('hosts', '⌘', 'Hosturi SSH', hosts.length, checked ? `${online} din ${checked} verificate sunt online` : 'Fără verificări recente')}
      ${metric('k8s', '⬡', 'Clustere Kubernetes', clusters.length, 'Configurate în vault')}
      ${metric('approvals', '◇', 'Aprobări în așteptare', approvals.length, approvals.length ? 'Necesită o decizie' : 'Coada este goală', approvals.length > 0)}
      ${metric('hosts', '⚑', 'Execuție fără aprobare', unrestricted, 'Hosturi și clustere în modul FREE', unrestricted > 0)}
    </div>
    <div class="overview-grid workspace-overview">
      <section class="workspace-section"><div class="workspace-section-header"><h2>Activitate recentă</h2><button type="button" class="text-action" data-overview="audit">Deschide jurnalul →</button></div>
        ${recent.length ? `<ul class="workspace-activity">${recent.map(row => {
          const occurred = Date.parse(row.ts);
          const success = row.outcome === 'ok' || /^[23]\d\d$/.test(row.outcome);
          const outcome = success ? 'Reușit' : row.outcome === 'timeout' ? 'Expirat' : row.outcome?.startsWith('blocked') ? 'Blocat' : row.outcome === 'denied' ? 'Respins' : row.outcome;
          const actor = row.userId === identityUser?.id ? identityUser.name : row.userId || row.client;
          return `<li><div><strong>${esc(row.host === '-' ? row.action : row.host)}</strong>
            <span>${esc(row.host === '-' ? actor : row.action)}</span></div>
            <div class="workspace-activity-meta"><span class="workspace-outcome" data-success="${success}">${esc(outcome)}</span>
            <time>${Number.isFinite(occurred) ? esc(date.format(occurred)) : ''}</time></div></li>`;
        }).join('')}</ul>` : '<div class="workspace-empty"><strong>Nicio activitate recentă</strong><p>Aici apar operațiile din vault și apelurile MCP.</p></div>'}
      </section>
      <section class="workspace-section"><div class="workspace-section-header"><h2>Acțiuni rapide</h2></div>
        <div class="workspace-shortcuts">
          <button type="button" data-overview="hosts"><strong>Hosturi SSH</strong><span>Adaugă sau verifică o conexiune SSH</span></button>
          <button type="button" data-overview="mikrotik"><strong>Echipamente MikroTik</strong><span>Conectează RouterOS sau importă din WinBox</span></button>
          <button type="button" data-overview="clients"><strong>Conectează un client AI</strong><span>Configurare MCP pentru Claude și Codex</span></button>
        </div></section>
    </div>`;
    view.querySelectorAll('[data-overview]').forEach(button => { button.onclick = () => switchTab(button.dataset.overview); });
  },
  async hosts() {
    const dot = (h) => `<span data-dot="${esc(h.id)}">${h.online === undefined ? "" : h.online ? '<span class="ok" title="accesibil">●</span>' : `<b class="bad" title="${esc(h.offlineReason || "")}">●</b>`}</span>`;
    const [hosts, keys, checklist] = await Promise.all([api("GET", "/api/hosts"), api("GET", "/api/keys"), api("GET", "/api/checklist")]);
    const checkHostIds = new Set(checklist.map((c) => c.hostId));
    const v = document.getElementById("view");
    v.innerHTML = `<div class="row" data-layout="legacy-0"><h2>Hosturi</h2><div class="row"><button class="b" id="recheck">Verifică disponibilitatea</button><button class="b p" id="new">+ Host nou</button></div></div>
      <dialog id="host-dialog"></dialog>
      ${hosts.length ? `<div class="card row" id="bulk" data-layout="legacy-1">
        <label data-layout="legacy-2"><input type="checkbox" id="sel-all" data-layout="legacy-3"> toate</label>
        <select id="sel-group" data-layout="legacy-3"><option value="">selectează grup…</option>${[...new Set(hosts.map((h) => h.group).filter(Boolean))].map((g) => `<option>${esc(g)}</option>`).join("")}</select>
        <span class="mut" id="sel-n"></span>
        <span data-layout="legacy-4"></span>
        <button class="b" id="bulk-checklist">+ Adaugă în Checklist</button>
        <label data-layout="legacy-2">Mod: <select id="bulk-mode" data-layout="legacy-3"><option value="approval">approval</option><option value="read-only">read-only</option><option value="free">free</option></select></label>
        <button class="b p" id="bulk-go">Aplică mod</button></div>` : ""}
      ${hosts.length ? "" : '<p class="mut">Niciun host. Adaugă unul sau folosește Import.</p>'}
      ${hosts.map((h) => `<div class="card" id="host-card-${esc(h.id)}"><div class="row" data-layout="legacy-0">
        <div><input type="checkbox" class="sel" data-id="${esc(h.id)}" data-layout="legacy-3" ${selected.has(h.id) ? "checked" : ""}> ${dot(h)} <b>${esc(h.name)}</b>${h.online === false ? ' <span class="tag">offline – ascuns din MCP</span>' : ""} <span class="mut">${esc(h.user)}@${esc(h.hostname)}:${esc(h.port)}</span>
        <span class="tag">${esc(h.mode)}</span> <span class="tag">${h.auth === "key" ? "cheie" : "parolă"}</span>
        ${h.group ? `<span class="tag">${esc(h.group)}</span>` : ""}
        <span id="cl-tag-${esc(h.id)}">${checkHostIds.has(h.id) ? '<span class="tag ok">✓ Checklist</span>' : ""}</span>
        ${h.auth === "key" ? `<div data-layout="legacy-5">cheie: <b>${esc(h.keyName || "?")}</b> ${h.keyValid ? '<span class="ok">valid</span>' : '<b class="bad">INVALID (nu conține cheia privată)</b>'} <span class="mut">${esc(h.keyFingerprint || "")}</span></div>` : ""}
        <div class="mut" data-layout="legacy-5">${h.fingerprint ? "host key: " + esc(h.fingerprint) : "host key nefixat (se fixează la prima conectare)"}</div></div>
        <div class="row"><span id="cl-btn-${esc(h.id)}">${checkHostIds.has(h.id) ? `<button class="b" data-check-del="${esc(h.id)}">Scoate din Checklist</button>` : `<button class="b" data-check-add="${esc(h.id)}">+ Checklist</button>`}</span><button class="b" data-test="${esc(h.id)}">Test</button><button class="b" data-edit="${esc(h.id)}">Editează</button><button class="b d" data-del="${esc(h.id)}">Șterge</button></div></div>
        <pre class="hidden" id="out-${esc(h.id)}"></pre></div>`).join("")}`;
    document.getElementById("recheck").onclick = act(async () => {
      await api("POST", "/api/hosts/check", {});
      // results land per host while the sweep runs: refresh the dots a few times without blocking the page
      for (let i = 0; i < 5 && tab === "hosts"; i++) { await new Promise((r) => setTimeout(r, 1500)); if (tab === "hosts") await refreshDots(); }
    });
    const hostIds = hosts.map((h) => h.id);
    const syncSel = () => {
      for (const id of [...selected]) if (!hostIds.includes(id)) selected.delete(id);
      v.querySelectorAll(".sel").forEach((c) => (c.checked = selected.has(c.dataset.id)));
      const all = document.getElementById("sel-all");
      if (all) { all.checked = hostIds.length > 0 && selected.size === hostIds.length; all.indeterminate = selected.size > 0 && selected.size < hostIds.length; }
      const n = document.getElementById("sel-n"); if (n) n.textContent = selected.size ? `${selected.size} selectate` : "";
    };
    v.querySelectorAll(".sel").forEach((c) => (c.onchange = () => { c.checked ? selected.add(c.dataset.id) : selected.delete(c.dataset.id); syncSel(); }));
    if (hosts.length) {
      document.getElementById("sel-all").onchange = (e) => { selected.clear(); if (e.target.checked) hosts.filter(h => !document.getElementById('host-card-' + h.id)?.hidden).forEach(h => selected.add(h.id)); syncSel(); };
      document.getElementById("sel-group").onchange = (e) => {
        if (e.target.value) hosts.filter((h) => h.group === e.target.value).forEach((h) => selected.add(h.id));
        e.target.value = ""; syncSel();
      };
      const bClBulk = document.getElementById("bulk-checklist");
      if (bClBulk) bClBulk.onclick = act(async () => {
        if (!selected.size) throw new Error("Nu e selectat niciun host");
        await api("POST", "/api/checklist", { hostIds: [...selected] });
        for (const id of selected) updateChecklistUI(id, true);
        void updateBadges();
      });
      document.getElementById("bulk-go").onclick = act(async () => {
        if (!selected.size) throw new Error("Nu e selectat niciun host");
        const mode = val("bulk-mode");
        if (mode === "free" && !await confirmAction(`Setezi ${selected.size} hosturi pe FREE? AI-ul va rula orice comandă fără aprobare.`)) return;
        await api("POST", "/api/hosts/mode", { ids: [...selected], mode });
        render();
      });
      syncSel();
    }
    const toolbar = document.createElement('div'); toolbar.className = 'toolbar';
    toolbar.innerHTML = '<input type="search" id="host-search" placeholder="Caută host, adresă, utilizator sau grup…" aria-label="Caută hosturi"><select id="host-mode" aria-label="Filtrează după politică"><option value="">Toate politicile</option><option>read-only</option><option>approval</option><option>free</option></select><span class="mut tiny" id="host-count" role="status"></span>';
    document.getElementById('bulk')?.before(toolbar);
    if (!toolbar.isConnected) v.querySelector('dialog').after(toolbar);
    const filterHosts = () => {
      const query = val('host-search').toLocaleLowerCase('ro'), mode = val('host-mode'); let count = 0;
      hosts.forEach(h => { const card = document.getElementById('host-card-' + h.id); const visible = (!mode || h.mode === mode) && [h.name,h.hostname,h.user,h.group,...(h.tags || [])].join(' ').toLocaleLowerCase('ro').includes(query); if (card) card.hidden = !visible; if (visible) count++; });
      document.getElementById('host-count').textContent = `${count} din ${hosts.length} hosturi`;
    };
    document.getElementById('host-search').oninput = filterHosts; document.getElementById('host-mode').onchange = filterHosts; filterHosts();
    const refreshDots = async () => {
      for (const h of await api("GET", "/api/hosts")) {
        const d = document.querySelector(`[data-dot="${CSS.escape(h.id)}"]`);
        if (d) d.outerHTML = dot(h);
      }
    };
    const form = (h = {}) => {
      const dlg = document.getElementById("host-dialog");
      dlg.innerHTML = `
        <div class="row" data-layout="legacy-6">
          <h3 data-layout="legacy-2">${h.id ? `Editează Host: ${esc(h.name)}` : "Host nou"}</h3>
          <button class="b" id="dlg-close" type="button" data-layout="legacy-7">×</button>
        </div>
        <form id="f-host-form">
          <div class="grid">
            <div><label>Nume</label><input id="f-name" value="${esc(h.name)}" required></div>
            <div><label>Hostname / IP</label><input id="f-host" value="${esc(h.hostname)}" required></div>
            <div><label>Port</label><input id="f-port" type="number" value="${h.port || 22}"></div>
            <div><label>Utilizator</label><input id="f-user" value="${esc(h.user)}" required></div>
            <div><label>Autentificare</label><select id="f-auth"><option value="key">Cheie SSH</option><option value="password">Parolă</option></select></div>
            <div id="w-key"><label>Cheie</label><select id="f-key">${keys.map((k) => `<option value="${esc(k.id)}" ${k.id === h.keyId ? "selected" : ""}>${esc(k.name)}</option>`).join("")}</select></div>
            <div id="w-pw"><label>Parolă ${h.hasPassword ? "(lasă gol = neschimbată)" : ""}</label><input id="f-pw" type="password" autocomplete="new-password"></div>
            <div><label>Mod siguranță</label><select id="f-mode">
              <option value="approval">approval - aprobi fiecare comandă</option>
              <option value="read-only">read-only - doar comenzi din allowlist</option>
              <option value="free">free - AI-ul rulează orice</option></select></div>
            <div><label>Grup</label><input id="f-group" value="${esc(h.group)}"></div>
          </div>
          <label data-layout="legacy-8">Allowlist suplimentar read-only (un prefix de comandă pe linie, ex: <code>systemctl status</code>)</label>
          <textarea id="f-allow">${esc((h.allowlist || []).join("\n"))}</textarea>
          ${h.id ? `<label data-layout="legacy-9"><input type="checkbox" id="f-reset" data-layout="legacy-3"> Resetează host key fixat (după reinstalare server)</label>` : ""}
          <div class="row" data-layout="legacy-10">
            <button class="b" id="cancel" type="button">Anulează</button>
            <button class="b p" id="save" type="submit">Salvează</button>
          </div>
        </form>`;

      document.getElementById("f-auth").value = h.auth || "key";
      document.getElementById("f-mode").value = h.mode || "approval";

      const sync = () => {
        const k = val("f-auth") === "key";
        document.getElementById("w-key").classList.toggle("hidden", !k);
        document.getElementById("w-pw").classList.toggle("hidden", k);
      };
      document.getElementById("f-auth").onchange = sync;
      sync();

      const close = () => {
        dlg.close();
        dlg.innerHTML = "";
      };
      document.getElementById("cancel").onclick = close;
      document.getElementById("dlg-close").onclick = close;

      dlg.onclick = (e) => {
        if (e.target === dlg) close();
      };

      document.getElementById("f-host-form").onsubmit = act(async (e) => {
        e.preventDefault();
        const body = {
          name: val("f-name"),
          hostname: val("f-host"),
          port: Number(val("f-port")) || 22,
          user: val("f-user"),
          auth: val("f-auth"),
          keyId: document.getElementById("f-key")?.value || undefined,
          password: val("f-pw") || undefined,
          mode: val("f-mode"),
          group: val("f-group") || undefined,
          allowlist: val("f-allow").split("\n").map((s) => s.trim()).filter(Boolean),
          resetFingerprint: document.getElementById("f-reset")?.checked,
        };
        if (body.mode === 'free' && h.mode !== 'free' && !await confirmAction('Modul FREE permite execuția comenzilor fără aprobarea operatorului. Continui?', 'Schimbare politică de execuție')) return;
        if (body.resetFingerprint && !await confirmAction('La următoarea conexiune va fi acceptată o nouă identitate a serverului SSH. Verifică separat amprenta serverului înainte de resetare.', 'Resetează identitatea SSH')) return;
        await api(h.id ? "PUT" : "POST", h.id ? "/api/hosts/" + h.id : "/api/hosts", body);
        close();
        await views.hosts();
        void updateBadges();
      });

      decorate(dlg); dlg.showModal();
      setTimeout(() => document.getElementById("f-name")?.focus(), 50);
    };
    document.getElementById("new").onclick = () => form();
    const updateChecklistUI = (id, inList) => {
      checkHostIds[inList ? "add" : "delete"](id);
      const tag = document.getElementById(`cl-tag-${id}`);
      if (tag) tag.innerHTML = inList ? '<span class="tag ok">✓ Checklist</span>' : "";
      const btn = document.getElementById(`cl-btn-${id}`);
      if (btn) {
        btn.innerHTML = inList
          ? `<button class="b" data-check-del="${id}">Scoate din Checklist</button>`
          : `<button class="b" data-check-add="${id}">+ Checklist</button>`;
        bindCheckButtons(btn);
      }
    };
    const bindCheckButtons = (scope = v) => {
      scope.querySelectorAll("[data-check-add]").forEach((b) => (b.onclick = act(async () => {
        const id = b.dataset.checkAdd;
        await api("POST", "/api/checklist", { hostId: id });
        updateChecklistUI(id, true);
        void updateBadges();
      })));
      scope.querySelectorAll("[data-check-del]").forEach((b) => (b.onclick = act(async () => {
        const id = b.dataset.checkDel;
        await api("DELETE", `/api/checklist/${id}`);
        updateChecklistUI(id, false);
        void updateBadges();
      })));
    };
    bindCheckButtons();
    v.querySelectorAll("[data-edit]").forEach((b) => (b.onclick = () => {
      const target = hosts.find((h) => String(h.id) === String(b.dataset.edit));
      if (target) form(target);
    }));
    v.querySelectorAll("[data-del]").forEach((b) => (b.onclick = act(async () => {
      if (await confirmAction("Ștergi hostul?")) {
        await api("DELETE", "/api/hosts/" + b.dataset.del);
        await views.hosts();
        void updateBadges();
      }
    })));
    v.querySelectorAll("[data-test]").forEach((b) => (b.onclick = act(async () => {
      const o = document.getElementById("out-" + b.dataset.test); o.classList.remove("hidden"); o.textContent = "se conectează...";
      try { o.textContent = (await api("POST", `/api/hosts/${b.dataset.test}/test`, {})).output; } catch (e) { o.textContent = "Eroare: " + e.message; }
    })));
  },

  async checklist() {
    const dot = (h) => `<span data-dot="${esc(h.id)}">${h.online === undefined ? "" : h.online ? '<span class="ok" title="accesibil">●</span>' : `<b class="bad" title="${esc(h.offlineReason || "")}">●</b>`}</span>`;
    const [items, allHosts] = await Promise.all([
      api("GET", "/api/checklist"),
      api("GET", "/api/hosts"),
    ]);
    const v = document.getElementById("view");
    const itemHostIds = new Set(items.map((it) => it.hostId));
    const availableHosts = allHosts.filter((h) => !itemHostIds.has(h.id));

    const statusBadge = (s) => {
      if (s === "ok") return '<span class="tag ok" data-layout="legacy-11">● OK</span>';
      if (s === "warning") return '<span class="tag bad" data-layout="legacy-11">⚠️ Atenție</span>';
      if (s === "error") return '<span class="tag bad" data-layout="legacy-11">❌ Eroare</span>';
      return '<span class="tag mut">○ Never checked</span>';
    };

    v.innerHTML = `
      <div class="row" data-layout="legacy-0">
        <h2>Checklist Securitate (${items.length})</h2>
        <div class="row">
          <button class="b p" id="cl-open-add">+ Adaugă servere</button>
          ${items.length ? '<button class="b" id="cl-run-all">Verifică toate</button>' : ""}
          ${items.length ? '<button class="b d" id="cl-clear-all">Golește checklist</button>' : ""}
        </div>
      </div>

      <div class="card" data-layout="legacy-12">
        <b>Prompt pentru AI (Claude / ChatGPT / Agent):</b>
        <p class="mut" data-layout="legacy-13">
          AI-ul are acces la uneltele <code>get_security_checklist</code> și <code>run_security_check</code>.
          Când îi spui: <i>«fă un security check»</i>, el citește această listă și inspectează fiecare server (loguri auth.log / journalctl, login-uri eșuate, sesiuni active, porturi deschise ss, servicii picate systemd și disc).
        </p>
        <div class="row">
          <input id="ai-prompt-input" readonly value="Fă un security check pe serverele din checklist și verifică logurile de autentificare, tentativele eșuate, porturile deschise și serviciile." data-layout="legacy-4">
          <button class="b p" id="ai-prompt-copy">Copiază prompt</button>
        </div>
      </div>

      <div id="cl-form-container"></div>

      ${items.length ? "" : '<p class="mut">Checklist-ul este gol. Adaugă servere pentru a fi incluse în verificarea de securitate.</p>'}

      ${items.map((it) => {
        const h = it.host || {};
        return `
          <div class="card" id="cl-card-${esc(it.hostId)}">
            <div class="row" data-layout="legacy-14">
              <div data-layout="legacy-4">
                <div class="row" data-layout="legacy-15">
                  ${dot(h)}
                  <b>${esc(h.name)}</b>
                  ${h.online === false ? '<span class="tag bad">offline</span>' : ""}
                  <span class="mut">${esc(h.user)}@${esc(h.hostname)}:${esc(h.port)}</span>
                  <span class="tag">${esc(h.mode)}</span>
                  ${h.group ? `<span class="tag">${esc(h.group)}</span>` : ""}
                  ${statusBadge(it.lastStatus)}
                </div>

                ${it.lastSummary ? `<div data-layout="legacy-16"><b>Rezultat:</b> <span class="${it.lastStatus === 'warning' ? 'bad' : 'ok'}">${esc(it.lastSummary)}</span></div>` : ""}

                <div class="row mut" data-layout="legacy-17">
                  <span>Adăugat: ${esc(it.addedAt.replace("T", " ").slice(0, 16))}</span>
                  <span>Ultima verificare: ${it.lastChecked ? esc(it.lastChecked.replace("T", " ").slice(0, 19)) : "Niciodată"}</span>
                </div>

                ${it.notes ? `<div data-layout="legacy-18"><b>Notițe:</b> <span class="mut">${esc(it.notes)}</span></div>` : ""}
              </div>

              <div class="row" data-layout="legacy-15">
                <button class="b p" data-cl-check="${esc(it.hostId)}">Verifică acum</button>
                <button class="b" data-cl-note="${esc(it.hostId)}">Notițe</button>
                <button class="b d" data-cl-remove="${esc(it.hostId)}">Elimină</button>
              </div>
            </div>

            <pre class="hidden" id="cl-out-${esc(it.hostId)}" data-layout="legacy-19"></pre>
          </div>
        `;
      }).join("")}
    `;

    document.getElementById("ai-prompt-copy").onclick = () => {
      const inp = document.getElementById("ai-prompt-input");
      inp.select();
      navigator.clipboard.writeText(inp.value);
      const b = document.getElementById("ai-prompt-copy");
      b.textContent = "Copiat!";
      setTimeout(() => (b.textContent = "Copiază prompt"), 2000);
    };

    const drawAddForm = () => {
      const container = document.getElementById("cl-form-container");
      if (!availableHosts.length) {
        container.innerHTML = '<div class="card"><p class="mut">Toate hosturile configurate se află deja în checklist.</p><button class="b" id="cl-close-form">Închide</button></div>';
        document.getElementById("cl-close-form").onclick = () => (container.innerHTML = "");
        return;
      }
      container.innerHTML = `
        <div class="card">
          <h3>Adaugă servere în Checklist</h3>
          <p class="mut">Bifează serverele pe care dorești să le incluzi în checklist:</p>
          <div data-layout="legacy-20">
            ${availableHosts.map((h) => `
              <label data-layout="legacy-21">
                <input type="checkbox" class="cl-add-chk" value="${esc(h.id)}" data-layout="legacy-3">
                <b>${esc(h.name)}</b> <span class="mut">(${esc(h.user)}@${esc(h.hostname)})</span> <span class="tag">${esc(h.mode)}</span>
              </label>
            `).join("")}
          </div>
          <label>Notițe / Instrucțiuni specifice pentru AI (opțional):</label>
          <input id="cl-new-notes" placeholder="ex: verifică loguri nginx și auth.log">
          <p data-layout="legacy-22">
            <button class="b p" id="cl-submit-add">Adaugă în Checklist</button>
            <button class="b" id="cl-cancel-add">Anulează</button>
          </p>
        </div>
      `;
      document.getElementById("cl-cancel-add").onclick = () => (container.innerHTML = "");
      document.getElementById("cl-submit-add").onclick = act(async () => {
        const selectedIds = [...container.querySelectorAll(".cl-add-chk:checked")].map((c) => c.value);
        if (!selectedIds.length) throw new Error("Selectează cel puțin un server");
        const notes = val("cl-new-notes");
        await api("POST", "/api/checklist", { hostIds: selectedIds, notes: notes || undefined });
        await views.checklist();
        void updateBadges();
      });
    };

    document.getElementById("cl-open-add").onclick = () => drawAddForm();

    v.querySelectorAll("[data-cl-note]").forEach((b) => (b.onclick = act(async () => {
      const it = items.find((x) => x.hostId === b.dataset.clNote);
      const note = prompt("Notițe pentru acest server (instrucțiuni particulare pentru verificare):", it?.notes || "");
      if (note !== null) {
        await api("PUT", `/api/checklist/${b.dataset.clNote}`, { notes: note });
        await views.checklist();
      }
    })));

    v.querySelectorAll("[data-cl-remove]").forEach((b) => (b.onclick = act(async () => {
      if (await confirmAction("Elimini serverul din checklist?")) {
        const id = b.dataset.clRemove;
        await api("DELETE", `/api/checklist/${id}`);
        const card = document.getElementById("cl-card-" + id);
        if (card) {
          card.classList.add("fade-out");
          setTimeout(async () => {
            await views.checklist();
            void updateBadges();
          }, 200);
        } else {
          await views.checklist();
          void updateBadges();
        }
      }
    })));

    const runCheckOn = async (hostId) => {
      const out = document.getElementById("cl-out-" + hostId);
      if (out) {
        out.classList.remove("hidden");
        out.textContent = "⏳ Se execută verificarea de securitate (sistem, auth, ssh logs, porturi, servicii, resurse)...";
      }
      try {
        const res = await api("POST", `/api/checklist/${hostId}/check`, {});
        if (out) out.textContent = res.report;
        return res;
      } catch (e) {
        if (out) out.textContent = "Eroare: " + e.message;
        throw e;
      }
    };

    v.querySelectorAll("[data-cl-check]").forEach((b) => (b.onclick = act(async () => {
      b.disabled = true;
      try {
        await runCheckOn(b.dataset.clCheck);
      } finally {
        b.disabled = false;
      }
    })));

    const clClear = document.getElementById("cl-clear-all");
    if (clClear) {
      clClear.onclick = act(async () => {
        if (await confirmAction("Sigur vrei să golești întreg checklist-ul?")) {
          await api("POST", "/api/checklist/clear", {});
          await views.checklist();
          void updateBadges();
        }
      });
    }

    const clRunAll = document.getElementById("cl-run-all");
    if (clRunAll) {
      clRunAll.onclick = act(async () => {
        clRunAll.disabled = true;
        clRunAll.textContent = "Se verifică...";
        try {
          for (const it of items) {
            await runCheckOn(it.hostId).catch(() => {});
          }
          void updateBadges();
        } finally {
          clRunAll.disabled = false;
          clRunAll.textContent = "Verifică toate";
        }
      });
    }
  },

  async k8s() {
    const cl = await api("GET", "/api/clusters");
    const v = document.getElementById("view");
    v.innerHTML = `<div class="row" data-layout="legacy-0"><h2>Kubernetes</h2><button class="b p" id="new">+ Cluster nou</button></div>
      <p class="mut">Încarci fișierul kubeconfig (YAML); se stochează criptat în vault. AI-ul folosește uneltele <code>list_clusters</code> și <code>kubectl</code>. Același mod de siguranță ca la hosturi; în <b>read-only</b> nu poate citi Secrets, nu poate face watch/follow și rulează doar get/describe/logs/top/events etc.</p>
      <div id="form"></div>
      ${cl.length ? "" : '<p class="mut">Niciun cluster.</p>'}
      ${cl.map((c) => `<div class="card"><div class="row" data-layout="legacy-0"><div>
        <b>${esc(c.name)}</b> <span class="tag">${esc(c.mode)}</span> ${c.group ? `<span class="tag">${esc(c.group)}</span>` : ""}
        ${c.info ? `<div class="mut" data-layout="legacy-5">context: <b>${esc(c.context || c.info.currentContext || "?")}</b>${c.namespace ? ` · namespace: <b>${esc(c.namespace)}</b>` : ""} · ${esc(c.info.servers.join(", "))}</div>
        ${c.info.execCommands.length ? `<div data-layout="legacy-5" class="bad">rulează local pentru autentificare: ${esc(c.info.execCommands.join(", "))}</div>` : ""}` : '<b class="bad">kubeconfig ilizibil</b>'}</div>
        <div class="row"><button class="b" data-test="${esc(c.id)}">Test</button><button class="b" data-edit="${esc(c.id)}">Editează</button><button class="b d" data-del="${esc(c.id)}">Șterge</button></div></div>
        <pre class="hidden" id="out-${esc(c.id)}"></pre></div>`).join("")}`;
    const form = (c = {}) => {
      const f = document.getElementById("form");
      const ctxs = c.info?.contexts || [];
      f.innerHTML = `<div class="card"><div class="grid">
        <div><label>Nume</label><input id="c-name" value="${esc(c.name)}"></div>
        <div><label>Fișier kubeconfig ${c.id ? "(gol = neschimbat)" : ""}</label><input id="c-file" type="file"></div>
        <div><label>Context (gol = current-context)</label><input id="c-ctx" value="${esc(c.context)}" list="c-ctxs"><datalist id="c-ctxs">${ctxs.map((x) => `<option value="${esc(x)}">`).join("")}</datalist></div>
        <div><label>Namespace implicit (opțional)</label><input id="c-ns" value="${esc(c.namespace)}"></div>
        <div><label>Mod siguranță</label><select id="c-mode"><option value="approval">approval - aprobi fiecare comandă</option><option value="read-only">read-only - doar citire, fără Secrets</option><option value="free">free - AI-ul rulează orice</option></select></div>
        <div><label>Grup</label><input id="c-group" value="${esc(c.group)}"></div></div>
        <p><button class="b p" id="c-save">Salvează</button> <button class="b" id="c-cancel">Anulează</button></p></div>`;
      document.getElementById("c-mode").value = c.mode || "approval";
      const file = document.getElementById("c-file");
      file.onchange = () => { const n = document.getElementById("c-name"); if (!n.value && file.files[0]) n.value = file.files[0].name.replace(/\.(ya?ml|conf|config)$/i, ""); };
      document.getElementById("c-cancel").onclick = () => (f.innerHTML = "");
      document.getElementById("c-save").onclick = act(async () => {
        const body = { name: val("c-name"), context: val("c-ctx"), namespace: val("c-ns"), mode: val("c-mode"), group: val("c-group"), kubeconfig: file.files[0] ? await file.files[0].text() : undefined };
        if (body.mode === "free" && c.mode !== "free" && !await confirmAction("Mod FREE: AI-ul poate rula orice kubectl (inclusiv delete) fără aprobare. Continui?")) return;
        await api(c.id ? "PUT" : "POST", c.id ? "/api/clusters/" + c.id : "/api/clusters", body);
        render();
      });
    };
    document.getElementById("new").onclick = () => form();
    v.querySelectorAll("[data-edit]").forEach((b) => (b.onclick = () => form(cl.find((c) => c.id === b.dataset.edit))));
    v.querySelectorAll("[data-del]").forEach((b) => (b.onclick = act(async () => { if (await confirmAction("Ștergi clusterul?")) { await api("DELETE", "/api/clusters/" + b.dataset.del); render(); } })));
    v.querySelectorAll("[data-test]").forEach((b) => (b.onclick = act(async () => {
      const o = document.getElementById("out-" + b.dataset.test); o.classList.remove("hidden"); o.textContent = "se conectează...";
      try { o.textContent = (await api("POST", `/api/clusters/${b.dataset.test}/test`, {})).output; } catch (e) { o.textContent = "Eroare: " + e.message; }
    })));
  },

  async keys() {
    const keys = await api("GET", "/api/keys");
    document.getElementById("view").innerHTML = `<h2>Chei SSH</h2>
      ${keys.map((k) => `<div class="card"><div class="row" data-layout="legacy-0"><div><b>${esc(k.name)}</b> ${k.hasPassphrase ? '<span class="tag">passphrase</span>' : ""} ${k.valid ? "" : '<b class="bad">INVALID: conține doar cheia publică sau cheie ilizibilă. Șterge-o și adaug-o pe cea privată.</b>'}
        <pre>${esc(k.publicKey)}</pre></div><button class="b d" data-del="${esc(k.id)}">Șterge</button></div></div>`).join("") || '<p class="mut">Nicio cheie.</p>'}
      <div class="card"><h3>Adaugă cheie privată</h3>
        <label>Nume</label><input id="k-name"><label>Cheie privată (OpenSSH / PEM)</label><textarea id="k-priv"></textarea>
        <label>Passphrase (dacă are)</label><input id="k-pass" type="password">
        <p><button class="b p" id="k-add">Adaugă</button> <button class="b" id="k-gen">Generează ed25519 nouă</button></p>
        <p class="mut">Cheia privată nu mai poate fi citită înapoi din interfață; se stochează doar criptat.</p></div>`;
    document.getElementById("k-add").onclick = act(async () => { await api("POST", "/api/keys", { name: val("k-name"), privateKey: val("k-priv"), passphrase: val("k-pass") }); render(); });
    document.getElementById("k-gen").onclick = act(async () => { await api("POST", "/api/keys/generate", { name: val("k-name") || "generated" }); render(); });
    document.querySelectorAll("[data-del]").forEach((b) => (b.onclick = act(async () => { if (await confirmAction("Ștergi cheia?")) { await api("DELETE", "/api/keys/" + b.dataset.del); render(); } })));
  },

  async import() {
    const v = document.getElementById("view");
    const admin = identityUser?.role === 'administrator';
    v.innerHTML = `<h2>Import</h2>
      ${admin ? '<div class="card"><h3>Din ~/.ssh/config de pe server</h3><label>Cale (gol = ~/.ssh/config)</label><input id="i-path"><p><button class="b p" id="i-scan">Scanează</button></p></div>' : ''}
      <div class="card"><h3>Din Termius (CSV)</h3>
        <p class="mut">Termius nu exportă cheile private: după import, atașează cheile din tab-ul Chei și editează hosturile. Dacă ai parole în CSV, ele sunt criptate în vault.</p>
        <input type="file" id="i-file" accept=".csv,text/csv"></div>
      ${admin ? '<div class="card"><h3>Din aplicația Termius de pe server (automat)</h3><div id="tl"><span class="mut">se verifică...</span></div></div>' : ''}
      <div id="preview"></div>`;
    const preview = (hosts) => {
      const p = document.getElementById("preview");
      p.innerHTML = `<div class="card"><h3>Previzualizare (${hosts.length})</h3>
        <table><tr><th></th><th>Nume</th><th>Adresă</th><th>User</th><th>Cheie</th><th>Passphrase cheie</th></tr>
        ${hosts.map((h, i) => `<tr><td><input type="checkbox" data-layout="legacy-3" data-i="${i}" checked></td><td>${esc(h.name)}</td>
          <td>${esc(h.hostname)}:${esc(h.port)}</td><td>${esc(h.user)}</td>
          <td>${h.identityFile ? (h.keyAvailable === false ? `<span class="bad">lipsă</span> ` : "") + esc(h.identityFile) : h.password ? "parolă" : "-"}</td>
          <td>${h.keyAvailable ? `<input type="password" data-pp="${i}" placeholder="dacă e protejată">` : ""}</td></tr>
          ${h.note ? `<tr><td></td><td colspan="5" class="mut">${esc(h.note)}</td></tr>` : ""}`).join("")}</table>
        <p class="mut">Hosturile importate pornesc în modul <b>approval</b>.</p>
        <p><button class="b p" id="i-commit">Importă selecția</button></p></div>`;
      document.getElementById("i-commit").onclick = act(async () => {
        const sel = [...p.querySelectorAll("[data-i]")].filter((c) => c.checked).map((c) => {
          const i = +c.dataset.i; return { ...hosts[i], keyPassphrase: p.querySelector(`[data-pp="${i}"]`)?.value || undefined };
        });
        const r = await api("POST", "/api/import/commit", { hosts: sel });
        notify(`Importate: ${r.added}` + (r.skipped.length ? `\nSărite (nume existent): ${r.skipped.join(", ")}` : ""));
        tab = "hosts"; render();
      });
    };
    if (admin) document.getElementById("i-scan").onclick = act(async () => preview(await api("POST", "/api/import/sshconfig", { path: val("i-path") || undefined })));
    document.getElementById("i-file").onchange = act(async (e) => preview(await api("POST", "/api/import/termius", { text: await e.target.files[0].text() })));
    // ---- Termius desktop (local, automat) ----
    const tl = document.getElementById("tl");
    const tlDraw = async () => {
      const st = await api("GET", "/api/import/termius-local/status");
      if (!st.supported) return (tl.innerHTML = '<p class="mut">Disponibil doar pe Windows.</p>');
      if (!st.termiusFound) return (tl.innerHTML = '<p class="mut">Aplicația Termius desktop nu a fost găsită pe acest PC (datele ei sunt în %APPDATA%/Termius).</p>');
      tl.innerHTML = st.helperReady
        ? '<button class="b p" id="tl-scan">Scanează Termius</button> <span class="mut">Citește local, offline, hosturile, parolele și cheile. Nu trimite nimic nicăieri.</span>'
        : '<p class="mut">Componenta pentru import nu este instalată. Instalările se gestionează din administrarea instanței.</p><a class="button" href="/identity/admin">Administrare instanță →</a>';
      const scan = document.getElementById("tl-scan");
      if (scan) scan.onclick = act(async () => { scan.disabled = true; scan.textContent = "se citește..."; try { tlPreview(await api("POST", "/api/import/termius-local/scan", {})); } finally { scan.disabled = false; scan.textContent = "Scanează Termius"; } });
    };
    const tlPreview = (r) => {
      const p = document.getElementById("preview");
      const rows = r.hosts;
      const authLabel = (h) => (h.auth === "key" ? "cheie: " + esc(h.keyLabel || "") : h.auth === "password" ? "parolă" : '<span class="bad">fără credențiale</span>');
      p.innerHTML = `<div class="card"><h3>Termius: ${rows.length} hosturi, ${r.stats.keys} chei, ${r.stats.groups} grupuri</h3>
        <div class="row"><input id="tl-filter" placeholder="Caută..." data-layout="legacy-23">
          <button class="b" id="tl-all">Selectează tot</button><button class="b" id="tl-none">Nimic</button>
          <label data-layout="legacy-2">Mod siguranță: <select id="tl-mode" data-layout="legacy-3"><option value="approval">approval</option><option value="read-only">read-only</option><option value="free">free</option></select></label></div>
        <table id="tl-table"><tr><th></th><th>Grup</th><th>Nume</th><th>Adresă</th><th>User</th><th>Autentificare</th></tr>
        ${rows.map((h) => `<tr data-q="${esc((h.group + " " + h.name + " " + h.address + " " + h.user).toLowerCase())}"><td><input type="checkbox" data-layout="legacy-3" data-id="${esc(h.id)}" ${h.exists ? "" : "checked"}></td>
          <td>${esc(h.group || "")}</td><td>${esc(h.name)}${h.exists ? ' <span class="tag">există deja</span>' : ""}</td><td>${esc(h.address)}:${esc(h.port)}</td><td>${esc(h.user)}</td><td>${authLabel(h)}</td></tr>`).join("")}</table>
        <p class="mut">Cheile folosite de hosturile selectate se copiază criptat în vault. Hosturile pornesc în modul ales mai sus (recomandat: approval).</p>
        <p><button class="b p" id="tl-commit">Importă selecția</button></p></div>`;
      const visible = () => [...p.querySelectorAll("#tl-table tr[data-q]")].filter((tr) => !tr.hidden);
      document.getElementById("tl-filter").oninput = (e) => { const q = e.target.value.toLowerCase(); p.querySelectorAll("#tl-table tr[data-q]").forEach((tr) => (tr.hidden = !tr.dataset.q.includes(q))); };
      document.getElementById("tl-all").onclick = () => visible().forEach((tr) => (tr.querySelector("input").checked = true));
      document.getElementById("tl-none").onclick = () => visible().forEach((tr) => (tr.querySelector("input").checked = false));
      document.getElementById("tl-commit").onclick = act(async () => {
        const ids = [...p.querySelectorAll("[data-id]")].filter((c) => c.checked).map((c) => +c.dataset.id);
        if (!ids.length) throw new Error("nu ai selectat nimic");
        const out = await api("POST", "/api/import/termius-local/commit", { session: r.session, ids, mode: val("tl-mode") });
        notify(`Importate: ${out.added} hosturi, ${out.keysAdded} chei.` + (out.skipped.length ? `\nSărite (${out.skipped.length}): ${out.skipped.slice(0, 15).join(", ")}` : ""));
        tab = "hosts"; render();
      });
    };
    if (admin) await tlDraw();
  },

  async clients() {
    const view = document.getElementById("view");
    const sequence = navSeq;
    const data = await api("GET", "/api/clients");
    if (sequence !== navSeq || !view.isConnected) return;
    view.innerHTML = `<div class="card"><label for="client-id">Client și metodă de conectare</label><select id="client-id">${data.clients.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('')}</select><div id="client-setup"></div></div>`;
    const setupPanel = view.querySelector('#client-setup');
    let nodePath, bridgePath;
    const show = () => {
      const setup = data.clients.find(c => c.id === val('client-id'));
      setupPanel.innerHTML = `<p>${esc(setup.instructions)}</p>${setup.localPaths ? `<div class="grid">
        <label>Calea către Node.js pe acest calculator<input id="client-node" value="${esc(nodePath ?? setup.localPaths.node)}" placeholder="node.exe sau calea completă"></label>
        <label>Calea către dist/mcp/stdio.js pe acest calculator<input id="client-bridge" value="${esc(bridgePath ?? setup.localPaths.bridge)}" placeholder="Calea completă către bridge"></label>
      </div>` : ''}<div id="client-config-blocks"></div>`;
      const renderBlocks = () => {
        const node = setupPanel.querySelector('#client-node')?.value.trim();
        const bridge = setupPanel.querySelector('#client-bridge')?.value.trim();
        let blocks = setup.blocks;
        if (setup.localPaths) {
          nodePath = node;
          bridgePath = bridge;
          blocks = node && bridge ? [{
            title: "claude_desktop_config.json",
            content: JSON.stringify({ mcpServers: { ssh: { command: node, args: [bridge], env: { MCP_SSH_URL: setup.endpoint } } } }, null, 2),
          }] : [];
        }
        const target = setupPanel.querySelector('#client-config-blocks');
        target.innerHTML = blocks.map((block, index) => `<section><div class="row"><strong>${esc(block.title)}</strong><button type="button" class="b" data-client-copy="${index}" aria-label="Copiază ${esc(block.title)}">Copiază</button></div><pre>${esc(block.content)}</pre></section>`).join('');
        target.querySelectorAll('[data-client-copy]').forEach(button => {
          button.onclick = act(async () => { await navigator.clipboard.writeText(blocks[Number(button.dataset.clientCopy)].content); notify('Configurație copiată.'); });
        });
      };
      setupPanel.querySelectorAll('input').forEach(input => { input.oninput = renderBlocks; });
      renderBlocks();
    };
    view.querySelector('#client-id').onchange = show;
    show();
  },

  async approvals() {
    const a = await api("GET", "/api/approvals");
    lastApprovals = JSON.stringify(a.map((x) => x.id));
    document.getElementById("view").innerHTML = `<h2>Aprobări în așteptare</h2>${a.length ? "" : '<p class="mut">Nimic de aprobat.</p>'}
      ${a.map((x) => `<div class="card"><div><b>${esc(x.host)}</b> <span class="mut">cerut de ${esc(x.userId || x.client)}</span><p class="form-note">Client: ${esc(x.clientId || x.client)} · ${esc(new Date(x.created).toLocaleString('ro-RO'))}</p></div><pre>${esc(x.command)}</pre>
        <button class="b p" data-ok="${esc(x.id)}">Aprobă</button> <button class="b d" data-no="${esc(x.id)}">Respinge</button></div>`).join("")}`;
    const decide = (id, d) => act(async () => {
      const request = a.find(x => x.id === id);
      if (d === 'approve' && !await confirmAction(`Destinație: ${request.host}\nSolicitant: ${request.userId || request.client}\n\n${request.command}`, 'Permiți execuția acestei comenzi?')) return;
      await api("POST", `/api/approvals/${encodeURIComponent(id)}/${d}`, {}); await views.approvals();
    });
    document.querySelectorAll("[data-ok]").forEach((b) => (b.onclick = decide(b.dataset.ok, "approve")));
    document.querySelectorAll("[data-no]").forEach((b) => (b.onclick = decide(b.dataset.no, "deny")));
  },

  async audit() {
    const query = new URLSearchParams({ ...auditFilters, page: String(auditPage), limit: '50' });
    for (const field of ['from', 'to']) if (auditFilters[field]) query.set(field, new Date(auditFilters[field]).toISOString());
    const pendingForm = document.getElementById('audit-filters'); if (pendingForm) pendingForm.inert = true;
    const [result, vaults] = await Promise.all([api('GET', '/api/audit/commands?' + query), supportsMultiVault ? api('GET', '/api/vaults') : Promise.resolve({ vaults: [] })]).finally(() => { if (pendingForm) pendingForm.inert = false; });
    const names = Object.fromEntries(vaults.vaults.map(v => [v.id, v.name]));
    const select = (id, label, options) => `<div><label for="af-${id}">${label}</label><select id="af-${id}" name="${id}"><option value="">Toate</option>${options.map(o => { const [value, name] = Array.isArray(o) ? o : [o,o]; return `<option value="${esc(value)}" ${auditFilters[id] === value ? 'selected' : ''}>${esc(name)}</option>`; }).join('')}</select></div>`;
    const outcome = r => r.outcome.startsWith('blocked') ? 'Blocat' : r.outcome === 'denied' ? 'Refuzat' : r.outcome === 'timeout' ? 'Timeout' : r.outcome === 'ok' && (r.exitCode == null || r.exitCode === 0) ? 'Reușit' : 'Eroare';
    document.getElementById('view').innerHTML = `<div class="card"><div class="section-title"><h2>Comenzi executate de AI</h2><span class="tag">${result.total} înregistrări</span></div><p class="mut">Comenzi SSH și Kubernetes, inclusiv verificări de securitate și cereri blocate sau refuzate. Sunt afișate doar comenzile contului tău, de la cele mai recente.</p>
      <form id="audit-filters"><div class="audit-filters">
      ${select('host','Server / cluster',result.facets.hosts)}${select('vaultId','Vault',vaults.vaults.map(v => [v.id,v.name]))}${select('client','Client AI',result.facets.clients.map(id => [id,result.clientNames?.[id] || id]))}${select('group','Grup servere',result.facets.groups)}
      ${select('resourceType','Tip resursă',[['host','SSH'],['cluster','Kubernetes']])}${select('outcome','Rezultat',[['ok','Reușit'],['error','Eroare'],['blocked','Blocat'],['denied','Refuzat'],['timeout','Timeout']])}${select('source','Sursă',[['ai','AI'],['operator','Operator']])}${select('mode','Politică',['read-only','approval','free'])}
      <label for="af-from">De la<input id="af-from" name="from" type="datetime-local" value="${esc(auditFilters.from || '')}"></label><label for="af-to">Până la<input id="af-to" name="to" type="datetime-local" value="${esc(auditFilters.to || '')}"></label><label for="af-search">Caută în comenzi<input id="af-search" name="search" type="search" value="${esc(auditFilters.search || '')}" placeholder="Ex. systemctl, kubectl…"></label>
      </div><div class="row"><button class="p" type="submit">Aplică filtrele</button><button type="button" id="audit-reset">Resetează</button><button type="button" id="audit-refresh">Reîncarcă</button></div></form></div>
      <div class="card audit-results"><div class="table-scroll"><table><thead><tr><th>Data / vault</th><th>Client / unealtă</th><th>Server</th><th>Comandă</th><th>Rezultat</th><th>Durată</th></tr></thead><tbody>${result.rows.map(r => `<tr><td>${esc(new Date(r.ts).toLocaleString('ro-RO'))}<br><span class="mut">${esc(names[r.vaultId] || 'Istoric anterior')}</span></td><td>${esc(result.clientNames?.[r.clientId || r.client] || r.clientId || r.client)}<br><span class="mut">${esc(r.action)} · ${r.source === 'operator' ? 'Operator' : 'AI'}</span></td><td>${esc(r.host)}<br><span class="tag">${esc(r.mode || '—')}</span>${r.group ? `<span class="mut"> ${esc(r.group)}</span>` : ''}</td><td><pre class="audit-command">${esc(r.command)}</pre></td><td class="${outcome(r) === 'Reușit' ? 'ok' : 'bad'}">${esc(outcome(r))}${r.exitCode != null ? `<br>exit ${esc(r.exitCode)}` : ''}<br><small>${esc(r.outcome)}</small>${r.executed === false ? '<br><small>Nu a fost executată</small>' : ''}</td><td>${r.ms != null ? esc(r.ms) + ' ms' : '—'}</td></tr>`).join('') || '<tr><td colspan="6"><div class="empty-state">Nicio comandă pentru filtrele alese.</div></td></tr>'}</tbody></table></div>
      <div class="row audit-pagination"><button id="audit-prev" ${result.page <= 1 ? 'disabled' : ''}>← Înapoi</button><span>Pagina ${result.page} din ${Math.max(1,result.pages)}</span><button id="audit-next" ${result.page >= result.pages ? 'disabled' : ''}>Înainte →</button></div></div>`;
    document.getElementById('audit-filters').onsubmit = act(async event => { auditFilters = Object.fromEntries([...new FormData(event.currentTarget)].filter(([,v]) => v)); auditPage = 1; await views.audit(); });
    document.getElementById('audit-reset').onclick = act(async () => { auditFilters = { source: 'ai' }; auditPage = 1; await views.audit(); });
    document.getElementById('audit-refresh').onclick = act(() => views.audit());
    document.getElementById('audit-prev').onclick = act(async () => { auditPage--; await views.audit(); });
    document.getElementById('audit-next').onclick = act(async () => { auditPage++; await views.audit(); });
  },

  async settings() {
    const s = await api("GET", "/api/settings");
    const storage = await api("GET", "/api/storage");
    const hosts = await api('GET', '/api/hosts');
    const automatic = await api('GET', '/api/automation-vault');
    const selected = new Set(automatic.map(h => h.id));
    document.getElementById("view").innerHTML = `<h2>Setări</h2><div class="card"><div class="grid">
      <div><label for="s-lock">Blocare după inactivitate (minute)</label><input id="s-lock" type="number" min="0" max="1440" step="1" value="${esc(s.autoLockMinutes)}"><p class="mut">Doar pentru acest vault. Implicit: 10 minute. 0 dezactivează blocarea. Utilizarea interfeței și apelurile MCP resetează timpul; verificările automate de stare nu îl resetează.</p></div>
      <div><label>Limită output (bytes)</label><input id="s-out" type="number" value="${esc(s.maxOutputBytes)}"></div>
      <div><label>Timeout aprobare (secunde)</label><input id="s-ap" type="number" value="${esc(s.approvalTimeoutSec)}"></div></div>
      <p><button class="b p" id="s-save">Salvează</button></p></div>
      <div class="card"><h3>Vault separat pentru automatizare MCP</h3><p>Alege doar routerele pentru verificarea automată. AI-ul autentificat în contul tău poate executa orice comandă pe aceste hosturi, fără aprobare, inclusiv când vaultul principal este blocat. Copiile credențialelor rămân criptate; cheia de deblocare este disponibilă serverului pentru repornirea nesupravegheată. Actualizează selecția după schimbarea credențialelor.</p>
      <div>${hosts.map(h => `<label><input type="checkbox" class="automation-host" value="${esc(h.id)}" ${selected.has(h.id) ? 'checked' : ''}> ${esc(h.name)} (${esc(h.hostname)})</label>`).join('') || '<p>Adaugă mai întâi un host în vaultul principal.</p>'}</div><p><button class="b p" id="automation-save">Activează / actualizează</button> <button class="b d" id="automation-revoke">Revocă accesul automat</button></p></div>
      <div class="card"><h3>Date locale</h3><p>Folderul bazei de date: <code>${esc(storage.dataDir)}</code></p>
      <p class="mut">Vault-ul criptat, istoricul și componentele locale se păstrează aici. Folosește același folder când reinstalezi aplicația. După repornire, deblochează vault-ul cu parola master.</p></div>
      <div class="card"><h3>Parola master</h3><button class="b" id="p-save" type="button">Schimbă parola master</button></div>`;
    document.getElementById("s-save").onclick = act(async () => { await api("PUT", "/api/settings", { autoLockMinutes: val("s-lock"), maxOutputBytes: val("s-out"), approvalTimeoutSec: val("s-ap") }); notify("Salvat"); });
    document.getElementById('automation-save').onclick = act(async () => { const hostIds = [...document.querySelectorAll('.automation-host:checked')].map(x => x.value); if (!hostIds.length) throw new Error('Selectează cel puțin un host.'); if (!await confirmAction('Permiți AI-ului acces SSH fără restricții la hosturile selectate?')) return; await api('PUT', '/api/automation-vault', { hostIds }); await views.settings(); notify('Vaultul de automatizare a fost actualizat.'); });
    document.getElementById('automation-revoke').onclick = act(async () => { if (!await confirmAction('Revoci accesul automat la toate hosturile?')) return; await api('DELETE', '/api/automation-vault'); await views.settings(); notify('Accesul automat a fost revocat.'); });
    document.getElementById("p-save").onclick = () => vaultForm('Schimbă parola master',
      masterInput('old', 'Parola master actuală') + masterInput('new', 'Parolă master nouă', true),
      'Salvează parola', async (fields, dialog) => {
        await api('POST', '/api/password', { old: fields.get('old'), new: fields.get('new') });
        dialog.close(); notify('Parola master a fost schimbată.');
      });
  },
};

render();
