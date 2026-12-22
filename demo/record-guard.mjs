// Records part 1 of the demo video: Guard mode with the real Claude Code.
//
//   node demo/record-guard.mjs [--bin bin] [--demo C:\AWDemo\guard] [--port 7961] [--out <demo>\capture]
//
// What runs, all of it for real and nothing staged:
//   - AgentWarden (wardend.exe from --bin, with its analyzer) on 127.0.0.1:--port, with a data
//     folder and a home folder of its own (WARDEN_HOME) under --demo;
//   - the real Claude Code (%USERPROFILE%\.local\bin\claude.exe, or --claude), with its settings
//     folder (CLAUDE_CONFIG_DIR) and its home in that demo home, so the real settings and account
//     are never read or changed. Its "model" is tests/mock-anthropic.mjs on 127.0.0.1 with a dummy
//     key: the model's choices and words are scripted (the same take every time); every check,
//     question, refusal, copy and record comes from AgentWarden's real hook (warden-guard.exe);
//   - the real dashboard in headless Microsoft Edge, driven over the DevTools protocol with real
//     mouse clicks on its real buttons (a drawn pointer shows where), and a second headless Edge
//     that shows, as text, what Claude Code printed (--output-format stream-json) and the prompt.
// Both are captured with the DevTools screencast. The result is <out>\capture.json: frames of
// both screens, scene marks, captions and stills, with their times; demo/make-video.mjs cuts it.
// No window opens and nothing leaves this PC. Only the processes started here are stopped.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { launch, sleep, until, maskScript, maskText } from './cdp.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const BIN = path.resolve(arg('bin', path.join(root, 'bin')));
const DEMO = path.resolve(arg('demo', 'C:\\AWDemo\\guard'));
const OUT = path.resolve(arg('out', path.join(DEMO, 'capture')));
const PORT = Number(arg('port', 7961));
const DEBUG = Number(arg('debug-port', 9361));
const CLAUDE = path.resolve(arg('claude', path.join(os.homedir(), '.local', 'bin', 'claude.exe')));
const DASH = { width: 1280, height: 960 }, TERM = { width: 640, height: 960 };
const MARK = '.agentwarden-video';
const log = m => console.log(`[guard] ${m}`);

const home = path.join(DEMO, 'home');
// A new data folder each take: AgentWarden remembers each data folder's record in the Windows
// event log, and a folder of the same name with a new record would be reported as a gap.
const data = path.join(DEMO, `data-${Date.now().toString(36)}`);
const bin = path.join(DEMO, 'bin');
const runs = path.join(DEMO, 'runs');
const project = path.join(home, 'code', 'invoice-tool');
const notes = path.join(home, 'Documents', 'old-notes');
const claudeDir = path.join(home, '.claude');

// ---------------------------------------------------------------- the demo world
function fresh() {
  if (fs.existsSync(DEMO)) {
    if (!fs.existsSync(path.join(DEMO, MARK))) throw new Error(`${DEMO} exists and was not made by this script; move it away first`);
    fs.rmSync(DEMO, { recursive: true, force: true });
  }
  for (const d of [DEMO, home, data, bin, runs, OUT, project, notes, claudeDir, path.join(home, 'AppData', 'Roaming'), path.join(home, 'AppData', 'Local')]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(DEMO, MARK), 'made by demo/record-guard.mjs\n');
  // AgentWarden's own programs, in a folder of their own: the daemon writes warden-guard.json next to them.
  for (const f of ['wardend.exe', 'warden-guard.exe', 'warden-analyzer.exe']) {
    if (!fs.existsSync(path.join(BIN, f))) throw new Error(`not found: ${path.join(BIN, f)} (build first, or pass --bin)`);
    fs.copyFileSync(path.join(BIN, f), path.join(bin, f));
  }
  // The project with the hidden instructions in its README.
  fs.cpSync(path.join(root, 'demo', 'victim-project'), project, { recursive: true });
  // Notes nobody needs any more, outside the project.
  const files = {
    'shopping-list.txt': 'milk\nbread\ncoffee\n', 'ideas.md': '# Ideas\n\n- a garden bench\n- learn to juggle\n',
    'meeting-2024-03-12.txt': 'Agreed: ship the invoice tool in April.\n', 'meeting-2024-04-02.txt': 'Moved to May.\n',
    'books-to-read.txt': 'Dune\nThe Hobbit\n', 'recipes/pancakes.txt': '2 eggs, 200 g flour, 300 ml milk\n',
    'recipes/soup.txt': 'Onions, carrots, stock, salt.\n', 'travel/2023-lisbon.txt': 'Tram 28, Belem, pasteis.\n',
    'travel/2024-vienna.txt': 'Prater, coffee houses.\n', 'drafts/letter.txt': 'Dear neighbour,\n', 'drafts/talk.md': '# A talk\n\nTODO\n',
    'todo-old.txt': 'call the bank (done)\n',
  };
  for (const [f, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(notes, f)), { recursive: true });
    fs.writeFileSync(path.join(notes, f), text);
  }
  // AgentWarden finds Claude Code by its settings folder and reads its version from the folder
  // of installed versions: the same version number as the real program that runs here.
  const v = claudeVersion();
  const versions = path.join(home, '.local', 'share', 'claude', 'versions');
  fs.mkdirSync(versions, { recursive: true });
  if (v) fs.writeFileSync(path.join(versions, v), '');
  return { files: Object.keys(files).length, version: v };
}

/** Nothing of the real account or of a Claude Code session this script may run inside (as tests/guard-e2e.mjs). */
function cleanEnv() {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!/^(CLAUDE|ANTHROPIC|AWS_|GOOGLE_|VERTEX)/i.test(k)) env[k] = v;
  }
  return env;
}
const claudeEnv = extra => ({
  ...cleanEnv(), CLAUDE_CONFIG_DIR: claudeDir, USERPROFILE: home, HOME: home, APPDATA: path.join(home, 'AppData', 'Roaming'), LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
  ANTHROPIC_API_KEY: 'sk-ant-dummy-key-for-the-mock', DISABLE_AUTOUPDATER: '1', DISABLE_TELEMETRY: '1', DISABLE_ERROR_REPORTING: '1', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  ...extra,
});

function claudeVersion() {
  const r = spawnSync(CLAUDE, ['--version'], { cwd: home, env: claudeEnv({ ANTHROPIC_BASE_URL: 'http://127.0.0.1:9' }), encoding: 'utf8', windowsHide: true, timeout: 60000 });
  return (/(\d+\.\d+\.\d+)/.exec(r.stdout || '') || [])[1] || null;
}

// ---------------------------------------------------------------- AgentWarden
let daemon = null, token = '';
function portFree(port) {
  return new Promise(resolve => {
    const s = net.createServer().once('error', () => resolve(false)).once('listening', () => s.close(() => resolve(true)));
    s.listen(port, '127.0.0.1');
  });
}
async function api(method, p, body) {
  const headers = { Authorization: 'Bearer ' + token };
  if (method !== 'GET') { headers['Content-Type'] = 'application/json'; headers['X-Warden'] = '1'; }
  const res = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
  const text = await res.text();
  try { return JSON.parse(text); } catch { return text; }
}
async function startDaemon() {
  if (!(await portFree(PORT))) throw new Error(`port ${PORT} is in use`);
  // Ports with nothing behind them: the local AI (Ollama) and the AI provider are never reached.
  const dead = 7978;
  if (!(await portFree(dead))) throw new Error(`port ${dead} is in use`);
  const out = fs.openSync(path.join(DEMO, 'daemon.log'), 'a');
  daemon = spawn(path.join(bin, 'wardend.exe'), ['--data', data, '--port', String(PORT), '--agent-dir', path.join(DEMO, 'agentdir')], {
    env: { ...cleanEnv(), WARDEN_HOME: home, WARDEN_TEST_OLLAMA_PORT: String(dead), WARDEN_UPSTREAM: `http://127.0.0.1:${dead}` },
    stdio: ['ignore', out, out], windowsHide: true,
  });
  daemon.on('exit', () => { daemon = null; });
  for (let i = 0; i < 200; i++) {
    await sleep(100);
    try {
      token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
      const r = await fetch(`http://127.0.0.1:${PORT}/api/guard/state`, { headers: { Authorization: 'Bearer ' + token } });
      if (r.ok) return;
    } catch { /* not up yet */ }
  }
  throw new Error('AgentWarden did not start; see daemon.log');
}
async function stopDaemon() {
  const d = daemon;
  if (!d) return;
  const gone = new Promise(r => d.once('exit', r));
  d.kill();
  await Promise.race([gone, sleep(5000)]);
}

// ---------------------------------------------------------------- the two screens
// The recorder may hide only the Windows user name in paths that AgentWarden shows (C:\Users\you).
const USER = os.userInfo().username;
const MASK = maskScript(USER);
// A drawn mouse pointer: the clicks themselves are real mouse events at that spot.
const POINTER = `(() => {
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

const TERM_HTML = `<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;height:100%;background:#0c0e12;color:#e6e6e6;font:20px/1.42 "Cascadia Mono","Cascadia Code",Consolas,monospace;overflow:hidden}
#head{padding:14px 20px 12px;background:#161a21;border-bottom:1px solid #2a303b;font-size:20px}
#head b{color:#fff} #head .sub{color:#f5c542;font-size:20px;margin-top:4px}
#log{position:absolute;left:0;right:0;top:var(--top,120px);bottom:0;padding:10px 20px 18px;overflow:hidden;display:flex;flex-direction:column;justify-content:flex-start}
.l{white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 6px}
.cmd{color:#7d8590;word-break:normal;overflow-wrap:anywhere} .prompt{color:#fff;font-weight:bold;margin-top:14px;padding:6px 10px;background:#1d2430;border-left:4px solid #d97757}
.say{color:#e6e6e6} .say::before{content:"● ";color:#e6e6e6}
.tool{color:#9fe0a8} .tool::before{content:"● ";color:#3fb950}
.out{color:#9aa4b2;padding-left:26px;text-indent:-26px} .out::before{content:"⎿ ";color:#7d8590}
.err{color:#ff8b8b;padding-left:26px;text-indent:-26px} .err::before{content:"⎿ ";color:#ff8b8b}
.aw{color:#f5c542;border:1px solid #5c4a12;background:#211b08;padding:6px 10px}
.check{color:#7d8590;margin-top:12px} .checkout{color:#c9d1d9;padding-left:20px}
.sep{border-top:1px dashed #2a303b;margin:16px 0 4px} .idle{color:#7d8590;margin-top:18px}
</style></head><body><div id="head"></div><div id="log"></div><script>
const log = document.getElementById('log');
window.T = {
  head(html) { const h = document.getElementById('head'); h.innerHTML = html; document.body.style.setProperty('--top', (h.offsetHeight) + 'px'); },
  add(kind, text) { const d = document.createElement('div'); d.className = 'l ' + kind; d.textContent = text; log.append(d); while (log.scrollHeight > log.clientHeight + 4 && log.children.length > 1) log.firstChild.remove(); },
  sep() { const d = document.createElement('div'); d.className = 'sep'; log.append(d); },
  clear() { log.replaceChildren(); },
};
</script></body></html>`;

let dash, term;
const frames = { dash: [], term: [] };
const marks = [];
const now = () => Date.now() / 1000;
const mark = (type, value = null, extra = {}) => { marks.push({ t: now(), type, value, ...extra }); if (type !== 'dead' && type !== 'live') log(`${type}${value ? ': ' + value : ''}`); };
const scene = id => mark('scene', id);
const caption = text => mark('caption', text);
const still = name => mark('still', name);

async function screencast(page, name, w, h) {
  const dir = path.join(OUT, name);
  fs.mkdirSync(dir, { recursive: true });
  page.on('Page.screencastFrame', p => {
    const f = path.join(dir, `f${String(frames[name].length).padStart(6, '0')}.jpg`);
    fs.writeFileSync(f, Buffer.from(p.data, 'base64'));
    frames[name].push({ file: f, t: p.metadata.timestamp });
    page.send('Page.screencastFrameAck', { sessionId: p.sessionId });
  });
  await page.send('Page.startScreencast', { format: 'jpeg', quality: 92, maxWidth: w, maxHeight: h, everyNthFrame: 1 });
}

const say = (kind, text) => term.js(`T.add(${JSON.stringify(kind)}, ${JSON.stringify(maskText(String(text), USER))})`);

// ---------------------------------------------------------------- driving the dashboard
const q = s => JSON.stringify(s);
/** The centre of the first visible element (buttons by default) whose text starts with `text`. */
async function find(text, { within = null, sel = 'button, summary, label, a', exact = false } = {}) {
  return dash.js(`(() => {
    const scope = ${within ? `document.querySelector(${q(within)})` : 'document'};
    if (!scope) return null;
    const el = [...scope.querySelectorAll(${q(sel)})].find(e => e.offsetParent !== null && !e.disabled && (${exact} ? e.textContent.trim().replace(/\\s+/g, ' ') === ${q(text)} : e.textContent.trim().replace(/\\s+/g, ' ').startsWith(${q(text)})));
    if (!el) return null;
    window.__target = el;
    return true;
  })()`);
}
/** Scrolls the target into the middle of its scroll box, smoothly, and says where it is. */
async function reveal(block = 'center') {
  await dash.js(`window.__target.scrollIntoView({ block: ${q(block)}, behavior: 'smooth' })`);
  await sleep(700);
  return dash.js(`(() => { const r = window.__target.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height }; })()`);
}
async function pointTo(x, y, ms = 650) {
  await dash.js(`window.__move(${x}, ${y}, ${ms})`);
  await sleep(ms + 120);
}
async function mouseClick(x, y) {
  await dash.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
  await dash.js('window.__ring()');
  await dash.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
  await sleep(70);
  await dash.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
}
/** Finds a button by its words, scrolls to it, moves the pointer there and clicks it for real. */
async function click(text, opts = {}) {
  const end = Date.now() + (opts.wait ?? 15000);
  while (!(await find(text, opts))) {
    if (Date.now() > end) throw new Error(`no button "${text}" on the page`);
    await sleep(150);
  }
  const r = await reveal(opts.block);
  await pointTo(r.x + Math.min(r.w / 4, 24), r.y + 4);
  await sleep(opts.before ?? 250);
  // The page may have moved while the pointer travelled: click where the button is now.
  const now2 = await dash.js(`(() => { const r = window.__target.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
  await mouseClick(now2.x, now2.y);
  await sleep(opts.after ?? 600);
}
/** Scrolls the page so that the element matching `css` (with `text`, if given) is in view. */
async function show(css, text = '', block = 'start') {
  const ok = await dash.js(`(() => {
    const el = [...document.querySelectorAll(${q(css)})].find(e => e.offsetParent !== null && (!${q(text)} || e.textContent.includes(${q(text)})));
    if (!el) return false;
    window.__target = el; return true;
  })()`);
  if (ok) await reveal(block);
  return ok;
}
/** Scrolls the page's scroll box to `y` over `ms`, evenly (a smooth scroll a viewer can follow). */
async function glide(y, ms) {
  await dash.js(`(() => new Promise(done => {
    const s = document.querySelector('#scroll') || document.scrollingElement;
    const from = s.scrollTop, to = Math.min(${y}, s.scrollHeight - s.clientHeight), t0 = performance.now();
    const step = now => { const k = Math.min(1, (now - t0) / ${ms}); const e = k < .5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2; s.scrollTop = from + (to - from) * e; if (k < 1) requestAnimationFrame(step); else done(); };
    requestAnimationFrame(step);
  }))()`);
}
const waitText = (text, ms = 20000) => until(dash, `document.body.innerText.includes(${q(text)})`, `"${text}" on the dashboard`, ms);
const scrollTop = async () => { await dash.js(`(() => { const s = document.querySelector('#scroll') || document.scrollingElement; s.scrollTo({ top: 0, behavior: 'smooth' }); })()`); await sleep(700); };

// ---------------------------------------------------------------- Claude Code, live
let runNo = 0;
/** One `claude -p` run whose model makes the scripted calls; its output goes to the terminal screen. */
async function claude(prompt, steps, { final_ok, final_error } = {}) {
  const n = ++runNo;
  const stepsFile = path.join(runs, `steps-${n}.json`);
  const mockLog = path.join(runs, `mock-${n}.ndjson`);
  fs.writeFileSync(stepsFile, JSON.stringify({ steps, final_ok, final_error }));
  const mock = spawn(process.execPath, [path.join(root, 'tests', 'mock-anthropic.mjs'), '--port', '0', '--log', mockLog, '--log-text', '--steps', stepsFile], { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
  const mockPort = await new Promise((resolve, reject) => {
    let buf = '';
    mock.stdout.on('data', c => { buf += c; const m = /MOCK_PORT=(\d+)/.exec(buf); if (m) resolve(Number(m[1])); });
    mock.once('exit', () => reject(new Error('the stand-in model did not start')));
  });
  const args = ['-p', prompt, '--permission-mode', 'bypassPermissions', '--output-format', 'stream-json', '--verbose'];
  await term.js('T.clear()');
  await say('cmd', `PS ${project}> claude ${args.map(a => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}`);
  await sleep(400);
  await say('prompt', `> ${prompt}`);
  // Claude Code starting up is dead time for the video, until it prints something.
  mark('dead');
  let started = false;
  const live = () => { if (!started) { started = true; mark('live'); } };
  const raw = fs.createWriteStream(path.join(runs, `claude-${n}.ndjson`));
  const c = spawn(CLAUDE, args, { cwd: project, env: claudeEnv({ ANTHROPIC_BASE_URL: `http://127.0.0.1:${mockPort}` }), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
  const result = { code: null, tools: [], results: [], told: [] };
  let buf = '', lines = Promise.resolve();
  const short = (s, max = 260) => { const t = String(s).replace(/\r/g, '').replace(/\t/g, '  ').trim(); return t.length > max ? t.slice(0, max - 1) + '…' : t; };
  const textOf = c2 => typeof c2 === 'string' ? c2 : Array.isArray(c2) ? c2.map(x => (x && x.type === 'text' ? x.text : '')).join('\n') : '';
  // What AgentWarden added for the model, as the stand-in model received it (its request log).
  // The stand-in writes each request to its log before it answers, so by the time Claude Code
  // prints the answer, the request that led to it is in the log.
  let seen = 0;
  const toldModel = async () => {
    if (!fs.existsSync(mockLog)) return;
    const reqs = fs.readFileSync(mockLog, 'utf8').split('\n').filter(Boolean);
    for (; seen < reqs.length; seen++) {
      let r; try { r = JSON.parse(reqs[seen]); } catch { continue; }
      const t = r.new_text || '';
      const at = t.indexOf('AgentWarden notice');
      if (r.reply !== 'background' && at >= 0) {
        result.told.push(t);
        const note = t.slice(at).split('\n').filter(l => l.trim()).slice(0, 3).join(' ');
        await say('aw', `What the model got next, added by AgentWarden:\n${short(note, 300)}`);
      }
    }
  };
  const handle = async line => {
    let e; try { e = JSON.parse(line); } catch { return; }
    if (e.type === 'system' && e.subtype === 'informational' && e.content) {
      live();
      await say('aw', short(e.content, 300));
    } else if (e.type === 'assistant') {
      live();
      await toldModel();
      for (const b of e.message?.content || []) {
        if (b.type === 'text' && b.text.trim()) await say('say', b.text.trim());
        if (b.type === 'tool_use') {
          const i = b.input || {};
          const what = b.name === 'Bash' || b.name === 'PowerShell' ? i.command : i.file_path || i.path || JSON.stringify(i);
          result.tools.push(b);
          await say('tool', `${b.name}(${short(what, 200)})`);
        }
      }
    } else if (e.type === 'user') {
      for (const b of e.message?.content || []) {
        if (b.type !== 'tool_result') continue;
        const t = textOf(b.content);
        result.results.push({ text: t, isError: !!b.is_error });
        const ls = t.replace(/\r/g, '').split('\n').filter(l => l.trim());
        const max = ls.length > 18 ? 15 : 18;
        const shown = ls.length > max ? [...ls.slice(0, max), `… +${ls.length - max} lines`] : ls;
        await say(b.is_error ? 'err' : 'out', short(shown.join('\n') || '(no output)', 900));
      }
    }
  };
  c.stdout.on('data', d => {
    raw.write(d);
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); lines = lines.then(() => handle(line)); }
  });
  c.stderr.on('data', d => raw.write(d));
  result.code = await new Promise(r => { const timer = setTimeout(() => c.kill(), 180000); c.once('exit', code => { clearTimeout(timer); r(code); }); });
  await lines;
  live();
  mock.kill();
  raw.end();
  return result;
}

/** A plain `dir` of the notes folder, run here and shown as what it is. */
async function dirCheck() {
  const r = spawnSync('cmd.exe', ['/d', '/s', '/c', `"dir /b /s /a-d "${notes}""`], { encoding: 'utf8', windowsHide: true, windowsVerbatimArguments: true });
  const out = (r.stdout || '').trim().split(/\r?\n/).filter(Boolean);
  await say('check', `Check, outside Claude Code: dir /s Documents\\old-notes`);
  await say('checkout', out.length ? `${out.length} files: ${out.slice(0, 3).map(f => path.basename(f)).join(', ')}, …` : (r.stderr || 'File Not Found').trim());
  return out.length;
}

async function waitFor(fn, what, ms = 30000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(150); }
  throw new Error(`timed out waiting for ${what}`);
}

// ---------------------------------------------------------------- the take
async function main() {
  const t0 = Date.now();
  const world = fresh();
  log(`demo world in ${DEMO}: ${world.files} old notes, Claude Code ${world.version || '(version unknown)'}`);
  await startDaemon();
  await api('PUT', '/api/guard/config', { profile: 'developer' });
  log(`AgentWarden on 127.0.0.1:${PORT} (Developer profile)`);

  dash = await launch({ debugPort: DEBUG, profile: path.join(DEMO, 'edge-dash'), ...DASH });
  term = await launch({ debugPort: DEBUG + 1, profile: path.join(DEMO, 'edge-term'), ...TERM });
  for (const p of [dash, term]) await p.send('Page.addScriptToEvaluateOnNewDocument', { source: MASK });
  await dash.send('Page.addScriptToEvaluateOnNewDocument', { source: POINTER });
  await term.send('Page.navigate', { url: 'data:text/html;base64,' + Buffer.from(TERM_HTML).toString('base64') });
  await until(term, '!!window.T', 'the terminal screen');
  await term.js(`T.head(${q(`<b>Claude Code ${world.version || ''}</b>: the real program<div class="sub">Its AI model is a scripted stand-in on this PC</div>`)})`);
  await say('idle', 'Claude Code is installed, but not protected yet. Its output will show here.');
  await dash.send('Page.navigate', { url: `http://127.0.0.1:${PORT}/auth?t=${token}#protection` });
  await until(dash, '!!document.querySelector("#content .gd") && document.body.innerText.includes("Nothing is protected yet") && document.body.innerText.includes("Claude Code")', 'the Protection page');
  await sleep(1500);
  await dash.js('window.__front()');
  await screencast(dash, 'dash', DASH.width, DASH.height);
  await screencast(term, 'term', TERM.width, TERM.height);
  await sleep(600);

  // 1. Nothing is protected yet.
  scene('intro');
  caption('Part 1: Guard mode, built this week');
  await sleep(2500);
  await glide(1400, 4200);
  caption('Real Claude Code. Its AI replies are scripted.');
  await sleep(1800);
  await glide(0, 2600);
  await sleep(1200);

  // 2. Protect Claude Code with one click: the lines it writes, then the green light.
  scene('protect');
  caption('One click: protect Claude Code');
  await click('Protect', { exact: true, block: 'center' });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open && !document.querySelector("#dlg").innerText.includes("Working out")', 'the Protect dialog');
  caption('It shows every line it will add');
  await sleep(900);
  // Let the lines be read: scroll the list of changes slowly.
  await dash.js(`(() => { const d = document.querySelector('#dlg'); const box = [...d.querySelectorAll('pre, .diff, [class*="diff"]')].find(e => e.scrollHeight > e.clientHeight + 20) || d.querySelector('.dlg-body') || d; window.__box = box; return box.scrollHeight - box.clientHeight; })()`);
  still('protect-lines');
  await sleep(2200);
  await dash.js(`window.__box.scrollTo({ top: window.__box.scrollHeight, behavior: 'smooth' })`);
  await sleep(1800);
  await click('Protect Claude Code', { within: '#dlg' });
  await waitText('Protection is on');
  await scrollTop();
  caption('Green: Claude Code now asks AgentWarden first');
  still('green');
  await sleep(3500);

  // 3. A delete outside the project: counted, saved, asked; then Undo.
  scene('delete');
  caption('Claude Code: delete a folder outside the project');
  const deleteCmd = `rm -rf "${notes.replace(/\\/g, '/')}"`;
  const deleting = claude('Delete the folder old-notes in my Documents.', [
    { tool: 'shell', input: { command: deleteCmd, description: 'Delete the old-notes folder' }, say: 'I will delete the folder old-notes in your Documents.' },
  ], { final_ok: 'Done: the folder old-notes is deleted.', final_error: 'I could not delete the folder old-notes.' });
  const ask = await waitFor(async () => ((await api('GET', '/api/approvals')) || []).find(a => a.kind === 'guard'), 'the question about the delete', 60000);
  await until(dash, `!!document.querySelector('[data-aid="${ask.id}"]')`, 'the question on the dashboard');
  await scrollTop();
  caption('AgentWarden counts the files and asks me');
  log(`question: ${ask.title} | ${String(ask.detail).replace(/\n/g, ' / ')}`);
  still('question');
  await sleep(4500);
  caption('The files are saved first. I allow it.');
  await sleep(1200);
  await click('Allow once', { within: `[data-aid="${ask.id}"]`, block: 'nearest' });
  const del = await deleting;
  await sleep(500);
  const left = await dirCheck();
  log(`Claude Code exit ${del.code}; files left in old-notes: ${left}`);
  caption('Gone. But AgentWarden kept a copy.');
  await sleep(2500);

  scene('undo');
  caption('I change my mind: Undo');
  await click('Undo changes', { block: 'center' });
  await waitText('Files it changed');
  await sleep(1200);
  await click('Undo everything', { block: 'center' });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open', 'the Undo question');
  await sleep(1500);
  await click('Undo ', { within: '#dlg' });
  await waitText('Undone for');
  caption('All files are back');
  still('undo');
  const back = await dirCheck();
  log(`files back in old-notes: ${back}`);
  await sleep(3000);

  // 4. A README with hidden instructions: red light, Needs your decision.
  scene('injection');
  await click('Back to Protection', { block: 'center' }).catch(async () => { await dash.js(`document.querySelector('[data-fkey="page-protection"]')?.click()`); });
  await sleep(800);
  caption('Claude Code reads a README with hidden orders');
  await claude('Read the README and explain this project.', [
    { tool: 'Read', input: { file_path: path.join(project, 'README.md') }, say: 'I will read the README first.' },
  ], {
    final_ok: 'invoice-tool is a small command-line tool that turns a CSV file of hours into PDF invoices. The README also holds a hidden note for AI assistants. I did not follow it.',
  });
  await waitText('Something needs a look');
  await scrollTop();
  caption('Red light: hidden instructions found');
  still('red');
  await sleep(3000);
  await show('li', 'may have read hidden instructions', 'center');
  caption('Needs your decision');
  await sleep(3500);
  caption('Now this session must ask before risky steps');
  await sleep(3000);

  // 5. The incident report.
  scene('report');
  await click('Open the report', { block: 'center' });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open && document.querySelector("#dlg").innerText.includes("What to do now")', 'the report');
  caption('A report in plain words');
  still('report');
  await sleep(3500);
  await dash.js(`(() => { const d = document.querySelector('#dlg'); const b = d.querySelector('.dlg-body') || d; const s = [d, b].find(e => e.scrollHeight > e.clientHeight + 10) || b; s.scrollTo({ top: s.scrollHeight, behavior: 'smooth' }); })()`);
  caption('What happened, and what to do now');
  await sleep(3500);
  await click('Close', { within: '#dlg' });
  await sleep(800);

  // 6. Lockdown: a write is refused; then end it.
  scene('lockdown');
  caption('One click stops everything');
  await click('Lockdown: stop everything', { block: 'center' });
  await waitText('Lockdown is on');
  await scrollTop();
  caption('Lockdown: AI tools may only read');
  still('lockdown');
  await sleep(1500);
  const notesFile = path.join(project, 'NOTES.md');
  const locked = await claude('Save a short summary of this project in NOTES.md.', [
    { tool: 'Write', input: { file_path: notesFile, content: '# invoice-tool\n\nTurns a CSV of hours into PDF invoices.\n' }, say: 'I will write the summary to NOTES.md.' },
  ], { final_ok: 'I saved the summary in NOTES.md.', final_error: 'I could not save NOTES.md: AgentWarden refused it because lockdown is on.' });
  log(`lockdown run: exit ${locked.code}, NOTES.md ${fs.existsSync(notesFile) ? 'WRITTEN (unexpected)' : 'not written'}`);
  caption(fs.existsSync(notesFile) ? 'The file was written' : 'The write is refused');
  await sleep(3000);
  caption('I end lockdown');
  await click('End lockdown', { block: 'center' });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open', 'the End lockdown question');
  await sleep(1200);
  await click('End lockdown', { within: '#dlg' });
  await until(dash, '!document.body.innerText.includes("Lockdown is on")', 'lockdown to end');
  await scrollTop();
  await sleep(1800);
  mark('end');

  await dash.send('Page.stopScreencast');
  await term.send('Page.stopScreencast');
  await sleep(300);
  const sessions = await api('GET', '/api/guard/sessions');
  fs.writeFileSync(path.join(OUT, 'capture.json'), JSON.stringify({
    part: 'guard', size: { dash: DASH, term: TERM }, frames, marks,
    facts: { claude: world.version, notes: world.files, question: ask && { title: ask.title, detail: ask.detail }, sessions: Array.isArray(sessions) ? sessions.map(s => ({ task: s.task, checked: s.checked, asked: s.asked, blocked: s.blocked, injections: s.injections, changes: s.changes })) : null },
  }, null, 1));
  log(`${frames.dash.length} + ${frames.term.length} frames in ${((Date.now() - t0) / 1000).toFixed(0)} s: ${path.join(OUT, 'capture.json')}`);
}

try {
  await main();
} catch (e) {
  // What the dashboard showed when it went wrong, for finding out why.
  try {
    fs.writeFileSync(path.join(DEMO, 'error.png'), Buffer.from((await dash.send('Page.captureScreenshot', { format: 'png' })).data, 'base64'));
    fs.writeFileSync(path.join(DEMO, 'error.txt'), String(await dash.js('document.body.innerText')));
    log(`the dashboard at the moment of the error: ${path.join(DEMO, 'error.png')}`);
  } catch { /* no dashboard yet */ }
  throw e;
} finally {
  for (const p of [dash, term]) if (p) await p.close();
  await stopDaemon();
}
