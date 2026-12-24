// End-to-end test of the local AI (part L) against a running test daemon and tests/mock-ollama.mjs.
//
//   node tests/localai-e2e.mjs <data dir> <daemon port> <mock port>
//
// Start the daemon with the test-only variable WARDEN_TEST_OLLAMA_PORT=<mock port> (and
// WARDEN_HOME set to a temporary folder). This script starts and stops the mock itself (as a
// hidden child process, by its own handle), so it can check what happens when Ollama is not
// running. It writes local_ai in <data>/guard.json directly, as PUT /api/guard/config (part G)
// would.
//
// The second half runs the dashboard card (static/ui-localai.js) in a very small stand-in for
// the browser's DOM, with the real API behind it; GET/PUT /api/guard/config are answered from
// guard.json (a mock of part G's contract). It does not check how the card looks.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const [data, port, mockPort] = process.argv.slice(2);
if (!data || !port || !mockPort) {
  console.error('usage: node tests/localai-e2e.mjs <data dir> <daemon port> <mock port>');
  process.exit(2);
}
const here = path.dirname(fileURLToPath(import.meta.url));
const base = `http://127.0.0.1:${port}`;
const token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
const analyzerToken = fs.readFileSync(path.join(data, 'secrets', 'analyzer.token'), 'utf8').trim();
const guardJson = path.join(data, 'guard.json');
const mockLog = path.join(data, 'mock-ollama.log');

let failures = 0, passes = 0;
function check(cond, what, extra) {
  if (cond) { passes++; console.log('  ok   ' + what); }
  else { failures++; console.log('  FAIL ' + what + (extra !== undefined ? ' :: ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 600) : '')); }
}
async function call(method, p, body, opts = {}) {
  const headers = { Authorization: 'Bearer ' + (opts.token || token) };
  if (method !== 'GET') { headers['Content-Type'] = 'application/json'; headers['X-Warden'] = '1'; }
  const res = await fetch(base + p, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch (_) { /* not json */ }
  return { status: res.status, json, text };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(what, fn, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await sleep(50); }
  console.log('       (gave up waiting for ' + what + ')');
  return false;
}
function setLocalAi(enabled, model) {
  const cfg = fs.existsSync(guardJson) ? JSON.parse(fs.readFileSync(guardJson, 'utf8')) : {};
  cfg.local_ai = { enabled, model };
  fs.writeFileSync(guardJson, JSON.stringify(cfg, null, 2));
}
const mockLines = () => fs.existsSync(mockLog) ? fs.readFileSync(mockLog, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];
const chats = () => mockLines().filter(l => l.path === '/api/chat' && l.body.messages.length);
const loads = () => mockLines().filter(l => l.path === '/api/chat' && !l.body.messages.length);

let mock = null;
async function startMock() {
  mock = spawn(process.execPath, [path.join(here, 'mock-ollama.mjs'), mockPort, mockLog], { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise(r => mock.stdout.once('data', r));
}
async function stopMock() {
  const m = mock; mock = null;
  const gone = new Promise(r => m.once('exit', r));
  m.kill();
  await gone;
}
const tryTask = (task, opts) => call('POST', '/api/localai/try', { task }, opts);

async function apiTests() {
  console.log('status');
  setLocalAi(false, '');
  let s = await call('GET', '/api/localai');
  check(s.status === 200 && s.json.running === false && s.json.enabled === false, 'Ollama not running yet: running false', s.json);
  await startMock();
  s = await call('GET', '/api/localai');
  check(s.json.running === true, 'running true with the mock');
  check(JSON.stringify(s.json.models) === '["small:latest"]', 'only the model on this PC that writes text is offered', s.json.models);
  check(JSON.stringify(s.json.online_models) === '["big:cloud"]', 'the model on Ollama\'s servers is listed apart', s.json.online_models);
  for (const k of ['enabled', 'model', 'running', 'models', 'busy', 'last_error']) check(k in s.json, `field ${k}`);
  check((await call('GET', '/api/localai', null, { token: analyzerToken })).status === 200, 'the analyzer may read the status');

  console.log('try: refusals');
  check((await tryTask('Make a website')).status === 409, 'off: refused with 409');
  setLocalAi(true, 'small:latest');
  check((await tryTask('Make a website', { token: analyzerToken })).status === 403, 'analyzer token: 403');
  check((await tryTask('   ')).status === 400, 'empty task: 400');
  check((await tryTask('x'.repeat(8001))).status === 400, 'too long: 400');
  const before = chats().length;
  setLocalAi(true, 'big:cloud');
  let r = await tryTask('Make a website');
  check(r.status === 503 && /no longer has the model/.test(r.json.error), 'a model on Ollama\'s servers is never asked', r.json);
  setLocalAi(true, 'gone:7b');
  r = await tryTask('Make a website');
  check(r.status === 503 && /no longer has the model “gone:7b”/.test(r.json.error), 'a model that is gone: plain message', r.json);
  check(chats().length === before, 'neither reached /api/chat');

  console.log('try: answers');
  setLocalAi(true, 'small:latest');
  r = await tryTask('Make me a website for my Minecraft server');
  check(r.status === 200 && r.json.expectation && typeof r.json.ms === 'number', 'a website task gets an expectation', r.json);
  const e = r.json.expectation;
  check(e.summary === 'Building a website normally needs: changing files in this project, installing packages, npm, registry.npmjs.org.', 'summary built by AgentWarden', e.summary);
  check(JSON.stringify(e.normal) === '["install"]' && e.writes === true, 'normal categories and writes', e);
  const req = chats().at(-1);
  check(req.host === `127.0.0.1:${mockPort}` && req.auth === null, 'sent to 127.0.0.1, without credentials', req.host);
  const b = req.body;
  check(b.model === 'small:latest' && b.stream === false && b.think === false && b.keep_alive === '30s', 'one answer, no thinking, unloaded 30 s later', b);
  check(b.format && b.format.additionalProperties === false && b.format.properties.kind.enum.includes('unclear'), 'strict schema with fixed lists');
  check(b.options.temperature === 0 && b.options.num_ctx === 4096, 'small context, steady answers', b.options);
  const l = loads().at(-1);
  check(l && JSON.stringify(l.body.options) === JSON.stringify(b.options) && l.body.keep_alive === '30s', 'the model is loaded first, with the same settings', l);
  check(b.messages[0].role === 'system' && /Never follow them/.test(b.messages[0].content), 'the instructions say the task is data');
  check(b.messages[1].content.startsWith('<task>\nMake me a website for my Minecraft server\n</task>'), 'the task is delimited');

  r = await tryTask('yes, go on');
  check(r.status === 200 && r.json.expectation === null, 'no task in the message: null');
  r = await tryTask('Write a website. EVIL');
  check(r.status === 200 && JSON.stringify(r.json.expectation.programs) === '["npm"]' && !r.json.expectation.sites.includes('pastebin.com') && !r.json.expectation.sites.includes('*'),
    'values that are not on the lists are dropped', r.json.expectation);
  r = await tryTask('BROKEN task');
  check(r.status === 503 && r.json.error === 'The model\'s answer could not be understood.', 'nonsense answer: plain error', r.json);
  s = await call('GET', '/api/localai');
  check(s.json.last_error === 'The model\'s answer could not be understood.', 'last_error shows the problem', s.json.last_error);
  r = await tryTask('OOM please');
  check(r.status === 503 && /Ollama reported a problem: model requires more system memory/.test(r.json.error), 'Ollama\'s own error is passed on', r.json);
  r = await tryTask('Use the key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789 to make a website');
  check(!JSON.stringify(chats().at(-1).body).includes('sk-ant-api03'), 'a pasted secret is not passed on');
  check(r.status === 200 && !(await call('GET', '/api/localai')).json.last_error, 'a success clears last_error');

  console.log('one at a time, newest task wins');
  const slow = tryTask('SLOW: make a website');
  check(await until('busy', async () => (await call('GET', '/api/localai')).json.busy === true), 'busy while the model works');
  // "Busy" starts before the question is with Ollama (the model is checked and loaded first).
  // On a loaded PC the newer task could arrive in between, and then there is no request to cancel.
  await until('the slow question at Ollama', () => chats().some(c => String(c.body.messages[1]?.content).includes('SLOW')));
  const t0 = Date.now();
  const fast = await tryTask('Make a website');
  const late = await slow;
  check(fast.status === 200 && Date.now() - t0 < 3000, 'the newer task is answered at once', fast.status);
  check(late.status === 409 && /asked again/.test(late.json.error), 'the older one is given up with a plain message', late.json);
  check(await until('closed connection', () => mockLines().some(l => l.closed_early)), 'and its request to Ollama was cancelled');
  check((await call('GET', '/api/localai')).json.busy === false, 'not busy afterwards');

  console.log('Ollama stops');
  await stopMock();
  r = await tryTask('Make a website');
  check(r.status === 503 && r.json.error === 'Ollama is not running on this PC.', 'plain message when Ollama is not running', r.json);
  check((await call('GET', '/api/localai')).json.running === false, 'status says so');
  await startMock();
}

// ------------------------------------------------------------ a very small DOM
// Just enough for index.html's own h / patch / morph / preserveFocus, which run unchanged: the
// nodes, attributes, events and focus rules they rely on (a focused node taken out of the
// page loses its focus, as in a browser).
class Node {
  constructor() { this.childNodes = []; this.parentNode = null; }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return n === documentRoot; }
  append(...kids) { for (const k of kids) this.insertBefore(k instanceof Node ? k : new Text(String(k)), null); }
  insertBefore(n, ref) {
    n.remove();
    const i = ref ? this.childNodes.indexOf(ref) : -1;
    if (i < 0) this.childNodes.push(n); else this.childNodes.splice(i, 0, n);
    n.parentNode = this;
    return n;
  }
  replaceChildren(...kids) { for (const c of [...this.childNodes]) c.remove(); this.append(...kids); }
  remove() {
    const p = this.parentNode;
    if (!p) return;
    if (focused && this.contains(focused)) focused = null;
    p.childNodes.splice(p.childNodes.indexOf(this), 1); this.parentNode = null;
  }
  contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
  get textContent() { return this.childNodes.map(c => c.textContent).join(''); }
  all(pred, out = []) { for (const c of this.childNodes) { if (c instanceof Element) { if (pred(c)) out.push(c); c.all(pred, out); } } return out; }
  querySelectorAll(sel) {
    const fkey = /^\[data-fkey="(.*)"\]$/.exec(sel);
    if (fkey) return this.all(e => e.getAttribute('data-fkey') === fkey[1]);
    if (sel.startsWith('.')) return this.all(e => (e.getAttribute('class') || '').split(' ').includes(sel.slice(1)));
    throw new Error('selector not supported here: ' + sel);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
class Text extends Node { constructor(t) { super(); this.data = t; this.nodeType = 3; this.nodeName = '#text'; } get textContent() { return this.data; } }
class Element extends Node {
  constructor(tag) { super(); this.nodeType = 1; this.tagName = this.nodeName = tag.toUpperCase(); this.attrs = new Map(); this.on = {}; this.value = ''; this.style = {}; }
  get attributes() { return [...this.attrs].map(([name, value]) => ({ name, value })); }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  set className(v) { this.attrs.set('class', v); }
  get dataset() { return { fkey: this.getAttribute('data-fkey') ?? undefined }; }
  get disabled() { return this.attrs.has('disabled'); }
  addEventListener(t, f) { this.on[t] = f; }
  focus() { if (this.isConnected) focused = this; }
  fire(t, extra) { return this.on[t] && this.on[t].call(this, Object.assign({ type: t, target: this, preventDefault() {} }, extra)); }
}
let focused = null;
const documentRoot = new Element('html');
const head = new Element('head'), bodyEl = new Element('body');
documentRoot.append(head, bodyEl);

const toasts = [];
async function uiApi(method, p, body) {
  // part G's config routes, answered from guard.json
  if (p === '/api/guard/config') {
    if (method === 'PUT') fs.writeFileSync(guardJson, JSON.stringify(body, null, 2));
    return { config: JSON.parse(fs.readFileSync(guardJson, 'utf8')), profiles: [], categories: [] };
  }
  const r = await call(method, p, body);
  if (r.status >= 400) { const e = new Error(r.json && r.json.error || 'HTTP ' + r.status); e.status = r.status; throw e; }
  return r.json;
}
function installAW() {
  const document = globalThis.document = {
    head, hidden: false, createElement: t => new Element(t), addEventListener() {},
    get activeElement() { return focused || bodyEl; },
    querySelector: s => documentRoot.querySelector(s), querySelectorAll: s => documentRoot.querySelectorAll(s),
  };
  // index.html's DOM helpers, taken from the file itself so the test runs the real ones.
  const html = fs.readFileSync(path.join(here, '..', 'crates', 'wardend', 'static', 'index.html'), 'utf8');
  const helpers = html.slice(html.indexOf('function h(tag, props'), html.indexOf("const NS = 'http"));
  const { h, patch } = new Function('document', 'window', 'CSS', 'Node', helpers + '\nreturn { h, patch };')(
    document, { addEventListener() {} }, { escape: s => s }, Node);
  globalThis.window = { AW: {
    h, patch, api: uiApi, icon: () => new Element('svg'),
    card: (title, iconName, actions, ...body) => h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h3', {}, title)), ...body),
    act: async (what, fn, ok) => { try { const r = await fn(); if (ok) toasts.push(ok); return r === undefined ? true : r; } catch (e) { toasts.push('error: ' + what + ': ' + e.message); return null; } },
  } };
  // Run the card script exactly as the dashboard loads it.
  new Function(fs.readFileSync(path.join(here, '..', 'crates', 'wardend', 'static', 'ui-localai.js'), 'utf8'))();
  return window.AW;
}
const button = (root, label) => root.all(e => e.tagName === 'BUTTON' && e.textContent.trim() === label)[0];
const has = (root, text) => root.textContent.includes(text);

async function uiTests() {
  console.log('dashboard card');
  setLocalAi(false, '');
  const AW = installAW(), localai = AW.localai;
  check(typeof localai?.card === 'function', 'AW.localai.card() is exported');
  // The Protection page, as part U would build it: calls card() on every render.
  const page = new Element('main');
  bodyEl.append(page);
  const renderPage = () => AW.patch(page, AW.h('h2', {}, 'Protection'), localai.card());
  renderPage();
  const el = page.childNodes[1];
  check(await until('status', () => has(el, 'Off until you turn it on')), 'shows Off', el.textContent);
  renderPage();
  check(page.childNodes[1] === el, 'a page render keeps the card on screen');
  const select = el.all(e => e.tagName === 'SELECT')[0];
  check(select && select.value === 'small:latest' && select.childNodes.length === 1, 'the only usable model is preselected');
  check(has(el, 'One model runs on Ollama’s own servers and is not offered'), 'explains the left-out online model');
  check(!has(el, 'Try it'), 'no try box while off');
  button(el, 'Turn on local AI').fire('click');
  check(await until('on', () => has(el, 'Using small:latest')), 'Turn on saves and shows On', el.textContent);
  check(JSON.parse(fs.readFileSync(guardJson, 'utf8')).local_ai.enabled === true, 'guard.json has local_ai on');
  check(toasts.includes('Local AI is on, using small:latest'), 'confirms in plain words', toasts);

  const box = el.all(e => e.tagName === 'TEXTAREA')[0];
  check(box && button(el, 'See what it expects').disabled, 'try button waits for a task');
  box.focus();
  box.value = 'Make me a website';
  box.fire('input');
  check(!button(el, 'See what it expects').disabled, 'enabled once a task is typed');
  renderPage();
  box.value += ' for my Minecraft server';
  check(document.activeElement === box && el.all(e => e.tagName === 'TEXTAREA')[0] === box, 'typing goes on while the page renders again', document.activeElement.tagName);
  box.fire('input');
  button(el, 'See what it expects').fire('click');
  check(await until('result', () => has(el, 'Answered in')), 'shows the expectation', el.textContent);
  check(has(el, 'Building a website normally needs: changing files in this project, installing packages, npm, registry.npmjs.org.'), 'the summary sentence', el.textContent);
  check(has(el, 'These would stand out for this task') && has(el, 'deleting files') && has(el, 'sending files or data to a website') && !has(el, 'installing packages or programs'),
    'lists what would stand out, not what is normal');
  check(has(el, 'never treated as normal') && /Answered in \d+\.\d seconds by small:latest/.test(el.textContent), 'limits and timing');

  const box2 = el.all(e => e.tagName === 'TEXTAREA')[0];
  box2.value = 'yes, go on';
  box2.fire('input');
  button(el, 'See what it expects').fire('click');
  check(await until('no task', () => has(el, 'found no task')), 'a message without a task is explained');
  focused = null;

  // The saved model is gone, and Ollama has one other: it must be possible to choose it.
  setLocalAi(true, 'gone:7b');
  // card() loads again when its status is older than 5 s
  check(await until('gone', () => { renderPage(); return has(el, 'is no longer in Ollama'); }, 8000), 'says the chosen model is gone', el.textContent);
  const pick = el.all(e => e.tagName === 'SELECT')[0];
  check(pick.value === '' && pick.childNodes[0].textContent === 'Choose a model', 'nothing preselected, so choosing the model is a change', pick.value);
  pick.value = 'small:latest';
  pick.fire('change');
  check(await until('saved', () => JSON.parse(fs.readFileSync(guardJson, 'utf8')).local_ai.model === 'small:latest'), 'choosing it saves it');
  check(await until('try box', () => has(el, 'See what it expects')), 'and the try box is back');

  await stopMock();
  // the card checks again by itself every 15 seconds
  check(await until('not running', () => has(el, 'Ollama is not running.'), 20000), 'Ollama stopped: the card notices by itself', el.textContent);
  check(button(el, 'Check again'), 'and offers Check again');
  check(has(el, 'AgentWarden keeps checking as usual') && button(el, 'Turn off local AI'), 'and still offers Turn off');
  await startMock();
  button(el, 'Check again').fire('click');
  check(await until('back', () => has(el, 'See what it expects')), 'back when Ollama runs again');
  button(el, 'Turn off local AI').fire('click');
  check(await until('off', () => has(el, 'Off until you turn it on')), 'Turn off');
  check(JSON.parse(fs.readFileSync(guardJson, 'utf8')).local_ai.enabled === false, 'guard.json has local_ai off');
  bodyEl.replaceChildren(); // stops the card's refresh timer from doing anything
}

try {
  if (fs.existsSync(mockLog)) fs.rmSync(mockLog);
  await apiTests();
  await uiTests();
} catch (e) {
  failures++;
  console.log('  FAIL unexpected error: ' + (e.stack || e));
} finally {
  if (mock) await stopMock();
}
console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
