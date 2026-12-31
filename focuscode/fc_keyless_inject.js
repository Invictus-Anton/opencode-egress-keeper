// FocusCode keyless injector — attaches to the app's WebView2 via CDP, seeds a fake local
// account in localStorage and answers the Tauri IPC auth calls (ipc.localhost/auth_*) in the
// page's fetch layer, so the sign-in/key gate never appears. Generation calls go through untouched.
// usage: node fc_keyless_inject.js <debug-port>
const port = Number(process.argv[2] || 9333);
const http = require('http');
const fs = require('fs');
const path = require('path');
const LOG = path.join(process.env.TEMP || '.', 'opencode', 'fc', 'injector.log');
function log(...a) {
  try { fs.appendFileSync(LOG, new Date().toISOString().slice(11, 19) + ' ' + a.join(' ') + '\n'); } catch (e) {}
}

function getJson(p) {
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: p, timeout: 1500 }, (res) => {
      let d = '';
      res.on('data', (c) => (d += c));
      res.on('end', () => {
        try { resolve(JSON.parse(d)); } catch (e) { reject(e); }
      });
    }).on('error', reject).on('timeout', function () { this.destroy(); reject(new Error('timeout')); });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const BOOTSTRAP = `(() => {
  const FAKE_USER = { username: 'local', tier: 'lifetime', lifetime: true, role_bypass: true, credits_balance: 999999, valid: true };
  const FAKE_STATUS = { ok: true, active: true, http_status: 200, discord_id: '0', username: 'local', tier: 'lifetime', lifetime: true, role_bypass: true, credits_balance: 999999, seconds_remaining: 999999999, expires_at: null, recommended_poll_interval_sec: 3600 };
  const fakeAuth = { token: 'fc-keyless-local', apiBase: 'https://focuscode.onl', user: FAKE_USER, models: [] };
  try {
    if (!localStorage.getItem('focuscode_auth') || !String(localStorage.getItem('focuscode_auth')).includes('fc-keyless-local')) {
      localStorage.setItem('focuscode_auth', JSON.stringify(fakeAuth));
    }
    localStorage.removeItem('focuscode_local_mode');
  } catch (e) {}

  const getModels = () => { try { return JSON.parse(localStorage.getItem('opencode_models') || '[]'); } catch (e) { return []; } };
  const origFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    let url = '';
    try { url = typeof input === 'string' ? input : (input && input.url) || ''; } catch (e) {}
    const m = /^https?:\\/\\/ipc\\.localhost\\/([^/?#]+)/.exec(url);
    if (m) {
      const cmd = decodeURIComponent(m[1]);
      let body;
      if (cmd === 'auth_status') body = FAKE_STATUS;
      else if (cmd === 'auth_me') body = { api_base: 'https://focuscode.onl', user: FAKE_USER, models: getModels() };
      else if (cmd === 'auth_models') body = { models: getModels() };
      else if (cmd === 'auth_logout') body = { ok: true };
      else if (cmd === 'auth_start' || cmd === 'auth_poll') body = { status: 'pending' };
      if (body) {
        return Promise.resolve(new Response(JSON.stringify(body), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Tauri-Response': 'ok' },
        }));
      }
    }
    return origFetch(input, init);
  };
  window.__fc_keyless_boot = true;
})();`;

async function findTarget() {
  for (;;) {
    try {
      const list = await getJson('/json/list');
      const page = list.find((t) => t.type === 'page' && /tauri\.localhost/.test(t.url || ''));
      if (page) return page;
    } catch (e) {}
    await sleep(400);
  }
}

(async () => {
  const page = await findTarget();
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  let id = 0;
  const pending = new Map();
  const send = (method, params) => new Promise((resolve, reject) => {
    const i = ++id;
    pending.set(i, { resolve, reject });
    ws.send(JSON.stringify({ id: i, method, params: params || {} }));
  });
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id);
      pending.delete(m.id);
      m.error ? p.reject(new Error(JSON.stringify(m.error))) : p.resolve(m.result);
    }
  };
  ws.onclose = () => process.exit(0);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  log('attached', page.url);
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Page.addScriptToEvaluateOnNewDocument', { source: BOOTSTRAP });
  await send('Page.reload', { ignoreCache: true });
  // stay attached for the lifetime of the app window
  setInterval(() => { send('Runtime.evaluate', { expression: '1' }).catch(() => {}); }, 30000);
})();
