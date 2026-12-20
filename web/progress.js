"use strict";
(() => {
  function start(container, label = 'Operatie in curs') {
    const status = document.createElement('div');
    status.className = 'operation-progress';
    status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
    const text = document.createElement('span'); text.textContent = label + ': se proceseaza...';
    const bar = document.createElement('progress'); bar.setAttribute('aria-label', label);
    status.append(text, bar); container.append(status);
    return () => status.remove();
  }
  window.OperationProgress = { start };
  const pending = new Map();
  document.addEventListener('submit', event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || event.defaultPrevented || form.method.toLowerCase() !== 'post') return;
    if (pending.has(form)) { event.preventDefault(); return; }
    const finish = start(form, event.submitter?.textContent.trim() || 'Trimitere formular');
    form.setAttribute('aria-busy', 'true');
    // Preserve submitter name/value in the POST payload.
    const buttons = [...form.querySelectorAll('button, input[type=submit]')];
    buttons.forEach(button => button.setAttribute('aria-disabled', 'true'));
    pending.set(form, () => { finish(); form.removeAttribute('aria-busy'); buttons.forEach(button => button.removeAttribute('aria-disabled')); });
  });
  window.addEventListener('pageshow', () => { pending.forEach(finish => finish()); pending.clear(); });

  const instance = document.querySelector('[data-instance-admin]');
  if (!instance) return;
  const theme = instance.querySelector('[data-instance-theme]');
  const setTheme = light => {
    document.documentElement.dataset.theme = light ? 'light' : 'dark';
    theme.textContent = light ? 'Temă întunecată' : 'Temă luminoasă';
  };
  try { setTheme(localStorage.getItem('mcp-theme') === 'light'); } catch { setTheme(false); }
  theme.hidden = false;
  theme.addEventListener('click', () => {
    const light = document.documentElement.dataset.theme !== 'light';
    setTheme(light);
    try { localStorage.setItem('mcp-theme', light ? 'light' : 'dark'); } catch {}
  });

  instance.querySelectorAll('[data-instance-copy]').forEach(row => {
    const input = row.querySelector('input'), button = row.querySelector('button');
    let reset;
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(input.value);
        button.textContent = 'Copiat';
      } catch {
        input.focus();
        input.select();
        button.textContent = 'Selectat';
      }
      clearTimeout(reset);
      reset = setTimeout(() => { button.textContent = 'Copiază'; }, 1800);
    });
  });

  instance.querySelectorAll('[data-instance-credential]').forEach(select => {
    const label = select.form.querySelector('[data-instance-credential-email]');
    const email = label.querySelector('input');
    const sync = () => {
      const needsEmail = select.value === 'global';
      label.hidden = !needsEmail;
      email.disabled = !needsEmail;
      email.required = needsEmail;
    };
    select.addEventListener('change', sync);
    sync();
  });

  const statusUrl = instance.dataset.refreshUrl;
  if (!statusUrl) return;
  let edited = false;
  const markEdited = event => {
    if (event.target.matches('form input:not([readonly]), form select, form textarea')) edited = true;
  };
  instance.addEventListener('input', markEdited);
  instance.addEventListener('change', markEdited);
  const message = instance.querySelector('[data-instance-notice]');
  const announce = text => { message.textContent = text; message.hidden = false; };
  async function checkStatus() {
    try {
      if (!document.hidden && !pending.size) {
        const response = await fetch(statusUrl, { cache: 'no-store', credentials: 'same-origin', signal: AbortSignal.timeout(3500) });
        if (response.status === 401 || response.status === 403) {
          announce('Sesiunea nu mai permite actualizarea stării. Reîncarcă pagina pentru autentificare.');
          return;
        }
        if (response.ok && (await response.json()).version !== instance.dataset.refreshKey) {
          if (!edited) { location.reload(); return; }
          announce('Starea instanței s-a modificat. Reîncarcă pagina după ce salvezi formularul.');
          return;
        }
      }
    } catch { /* Retry a temporary connection failure. */ }
    setTimeout(checkStatus, 4500);
  }
  setTimeout(checkStatus, 4500);
})();
