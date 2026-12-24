// A small driver for headless Microsoft Edge over the DevTools protocol, for the demo recorders and
// the page checks in tests/. No dependencies (Node 22+). Every Edge it starts is headless and hidden, with a profile folder
// of its own, and is stopped by its own process handle.
import { spawn } from 'node:child_process';
import fs from 'node:fs';

export const sleep = ms => new Promise(r => setTimeout(r, ms));

// On Linux and macOS: Chrome or Chromium, which are the same browser underneath.
export const EDGE = ['C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge',
  ...['Google Chrome', 'Chromium', 'Microsoft Edge'].map(a => `/Applications/${a}.app/Contents/MacOS/${a}`)].find(p => fs.existsSync(p));
/** macOS: Chrome looks for its own password in the Keychain at every start. With the home folder of a
 *  test there is no Keychain, and macOS would ask for one in a window. */
export const NO_KEYCHAIN = process.platform === 'darwin' ? ['--use-mock-keychain'] : [];
/** What to say when there is none. */
export const NO_BROWSER = process.platform === 'win32' ? 'Microsoft Edge was not found' : 'neither Chrome nor Chromium was found';

/**
 * Starts headless Edge and connects to its first page.
 * width/height: the page's size in CSS pixels; scale: device pixels per CSS pixel.
 */
export async function launch({ debugPort, profile, width, height, scale = 1, edge = EDGE }) {
  if (!edge) throw new Error(NO_BROWSER);
  // The scale is given twice: the one set below counts for single pictures, recorded frames have this one.
  const proc = spawn(edge, ['--headless=new', `--remote-debugging-port=${debugPort}`, `--user-data-dir=${profile}`, `--force-device-scale-factor=${scale}`,
    `--window-size=${Math.round(width * scale)},${Math.round(height * scale)}`, '--hide-scrollbars', '--mute-audio', '--no-first-run',
    '--disable-extensions', '--disable-sync', '--no-default-browser-check', '--disable-features=Translate,msEdgeShopping', ...NO_KEYCHAIN, 'about:blank'],
  { stdio: 'ignore', windowsHide: true });
  let wsUrl;
  for (let i = 0; i < 80 && !wsUrl; i++) {
    await sleep(250);
    try { wsUrl = (await (await fetch(`http://127.0.0.1:${debugPort}/json/list`)).json()).find(t => t.type === 'page')?.webSocketDebuggerUrl; } catch { /* not up yet */ }
  }
  if (!wsUrl) { proc.kill(); throw new Error('the browser did not start'); }
  const ws = new WebSocket(wsUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let nextId = 1;
  const pending = new Map();
  const handlers = new Map();
  const errors = [];
  ws.onmessage = m => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg.result || { error: msg.error }); pending.delete(msg.id); return; }
    if (msg.method === 'Runtime.exceptionThrown') errors.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
    for (const h of handlers.get(msg.method) || []) h(msg.params);
  };
  const send = (method, params = {}) => new Promise(r => { const id = nextId++; pending.set(id, r); ws.send(JSON.stringify({ id, method, params })); });
  const js = async expr => {
    const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
    if (r?.exceptionDetails) throw new Error(`page script failed: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
    return r?.result?.value;
  };
  const on = (method, h) => { if (!handlers.has(method)) handlers.set(method, []); handlers.get(method).push(h); };
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
  const close = async () => {
    try { await Promise.race([send('Browser.close'), sleep(2000)]); } catch { /* gone */ }
    try { ws.close(); } catch { /* gone */ }
    await sleep(300);
    if (proc.exitCode === null) proc.kill();
  };
  return { proc, send, js, on, close, errors, width, height, scale };
}

/** Waits until `expr` is truthy in the page. */
export async function until(page, expr, what, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { if (await page.js(expr)) return true; } catch { /* page navigating */ }
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${what}`);
}

// The user name as a segment of a path: after a \ or / (C:\Users\<name>\..., or a shortened
// ...\<name>\.ssh), and not part of a longer name.
const segment = user => String.raw`([\\/]+)` + user.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + String.raw`(?![A-Za-z0-9_.-])`;

/**
 * A page script for Page.addScriptToEvaluateOnNewDocument: where the page shows a path in the
 * Windows user's own folder (C:\Users\<name>\..., also shortened to ...\<name>\...), the user
 * name reads "you". The demo video is public; this is the only change the recorders make to what
 * a page shows.
 */
export function maskScript(user) {
  if (!user) return '';
  const source = segment(user);
  return `(() => {
  const rx = new RegExp(${JSON.stringify(source)}, 'gi');
  // The page lets a long path break after each \\ (a <wbr>), which cuts it into pieces: the \\ before
  // the name is then the end of the piece before.
  const before = t => { let p = t.previousSibling; while (p && p.nodeName === 'WBR') p = p.previousSibling; return p && p.nodeType === 3 ? p.nodeValue.slice(-1) : ''; };
  const fixText = t => { const v = t.nodeValue, b = before(t), w = (b + v).replace(rx, '$1you').slice(b.length); if (w !== v) t.nodeValue = w; };
  const fix = n => {
    if (n.nodeType === 3) return fixText(n);
    if (n.nodeType !== 1) return;
    const it = document.createTreeWalker(n, NodeFilter.SHOW_TEXT);
    for (let t; (t = it.nextNode());) fixText(t);
  };
  new MutationObserver(ms => { for (const m of ms) { if (m.type === 'characterData') fix(m.target); else m.addedNodes.forEach(fix); } })
    .observe(document, { subtree: true, childList: true, characterData: true });
})();`;
}

/** The same replacement for text the recorders show themselves. */
export function maskText(text, user) {
  if (!user) return text;
  return String(text).replace(new RegExp(segment(user), 'gi'), '$1you');
}

/**
 * A page expression for the privacy check: null while the user name does not show anywhere on the
 * page (its text, form fields and dialogs), else the words around it, with the name left out.
 */
export function leakProbe(user) {
  if (!user) return 'null';
  const rx = String.raw`(^|[^A-Za-z0-9_.-])` + user.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + String.raw`(?![A-Za-z0-9_.-])`;
  return `(() => {
  const rx = new RegExp(${JSON.stringify(rx)}, 'i');
  const texts = [document.body ? document.body.innerText : '', ...[...document.querySelectorAll('input, textarea, select')].map(e => e.value || '')];
  for (const t of texts) { const m = rx.exec(t); if (m) return t.slice(Math.max(0, m.index - 40), m.index + m[0].length + 40).replace(new RegExp(${JSON.stringify(rx)}, 'gi'), '$1<user>'); }
  return null;
})()`;
}

// A drawn mouse pointer: the clicks themselves are real mouse events at that spot.
export const POINTER = `(() => {
  const make = () => {
    if (window.__ptr || !document.body) return;
    const p = document.createElement('div');
    p.setAttribute('popover', 'manual');
    p.style.cssText = 'position:fixed;inset:auto;left:0;top:0;margin:0;padding:0;border:0;background:transparent;overflow:visible;pointer-events:none;width:34px;height:34px;transform:translate(640px,520px);transition:transform 0ms;z-index:2147483647';
    p.innerHTML = '<svg width="30" height="34" viewBox="0 0 30 34"><path d="M3 2 L3 27 L9.5 21 L14 31 L18.5 29 L14 19.5 L23 19.5 Z" fill="#fff" stroke="#111" stroke-width="2" stroke-linejoin="round"/></svg>';
    const ring = document.createElement('div');
    ring.style.cssText = 'position:absolute;left:-17px;top:-17px;width:34px;height:34px;border-radius:50%;border:3px solid #f5c542;opacity:0;transform:scale(.4)';
    p.prepend(ring);
    document.body.append(p);
    p.showPopover();
    window.__ptr = { p, ring, x: 640, y: 520 };
  };
  window.__front = () => { make(); const q = window.__ptr; if (!q) return; try { q.p.hidePopover(); q.p.showPopover(); } catch (_) {} };
  window.__move = (x, y, ms) => { window.__front(); const q = window.__ptr; q.p.style.transition = 'transform ' + ms + 'ms cubic-bezier(.3,.7,.3,1)'; q.p.style.transform = 'translate(' + x + 'px,' + y + 'px)'; q.x = x; q.y = y; };
  window.__ring = () => { const r = window.__ptr.ring; r.animate([{ opacity: .95, transform: 'scale(.4)' }, { opacity: 0, transform: 'scale(1.6)' }], { duration: 550, easing: 'ease-out' }); };
  document.addEventListener('DOMContentLoaded', make);
})();`;
