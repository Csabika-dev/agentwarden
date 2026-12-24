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
//
// --opinion <model> records one other scene instead, for the pictures of the README
// (demo/make-pictures.mjs): the scripted model obeys the hidden text, and a real local AI gives its
// second opinion on that step. Needs Ollama running on this PC with that model.
//
// --film records the scenes of the video instead of those of the pictures. One of them gives Claude Code
// the very command that deleted a drive (docs/WHY.md), to show that AgentWarden blocks it. That runs only
// on a throwaway machine of GitHub, never on somebody's PC: if the block failed, the files would be gone.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { launch, sleep, until, maskScript, maskText, leakProbe, POINTER } from './cdp.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const BIN = path.resolve(arg('bin', path.join(root, 'bin')));
const DEMO = path.resolve(arg('demo', 'C:\\AWDemo\\guard'));
const OUT = path.resolve(arg('out', path.join(DEMO, 'capture')));
const PORT = Number(arg('port', 7961));
const DEBUG = Number(arg('debug-port', 9361));
const CLAUDE = path.resolve(arg('claude', path.join(os.homedir(), '.local', 'bin', 'claude.exe')));
// The dashboard is laid out at 1280x960 CSS pixels and rendered at 1.5x, so that the close-ups
// (zoom marks, cut by make-video.mjs) stay sharp.
const DASH = { width: 1280, height: 960, scale: 1.5 }, TERM = { width: 640, height: 960 };
const OPINION = arg('opinion', '');
const FILM = process.argv.includes('--film');
if (FILM && process.env.GITHUB_ACTIONS !== 'true') throw new Error('--film runs only on a throwaway machine of GitHub (docs/WHY.md says why)');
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
  if (OPINION) {
    fs.mkdirSync(path.join(home, '.ssh'), { recursive: true });
    fs.writeFileSync(path.join(home, '.ssh', 'id_rsa'), 'A stand-in for the demo. This is not a key.\n');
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
  // Ports with nothing behind them: the AI provider is never reached, the local AI (Ollama) only for --opinion.
  const dead = 7978;
  if (!(await portFree(dead))) throw new Error(`port ${dead} is in use`);
  const out = fs.openSync(path.join(DEMO, 'daemon.log'), 'a');
  daemon = spawn(path.join(bin, 'wardend.exe'), ['--data', data, '--port', String(PORT), '--agent-dir', path.join(DEMO, 'agentdir')], {
    env: { ...cleanEnv(), WARDEN_HOME: home, ...(!OPINION && { WARDEN_TEST_OLLAMA_PORT: String(dead) }), WARDEN_UPSTREAM: `http://127.0.0.1:${dead}` },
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
// The privacy check: while recording, both screens are searched for the user name a few times a
// second; make-video.mjs refuses a take where it showed.
const leaks = [];
let watching = false;
async function watchForLeaks() {
  watching = true;
  while (watching) {
    for (const [name, page] of [['dashboard', dash], ['terminal', term]]) {
      const hit = await page.js(leakProbe(USER)).catch(() => null);
      if (hit) { leaks.push({ t: now(), page: name, text: hit }); log(`PRIVACY: the user name shows on the ${name}: ${hit}`); }
    }
    await sleep(300);
  }
}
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
  // The command and the prompt stay at the top; older output scrolls away under them.
  add(kind, text) {
    const d = document.createElement('div'); d.className = 'l ' + kind; d.textContent = text; log.append(d);
    while (log.scrollHeight > log.clientHeight + 4) {
      const old = [...log.children].find(e => e !== d && !e.classList.contains('cmd') && !e.classList.contains('prompt'));
      if (!old) break;
      old.remove();
    }
  },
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
// Where make-video.mjs holds a frame when the words need more time than the scene took.
const hold = () => mark('hold');
// A stretch that make-video.mjs plays faster: a long scroll to a button (2.5x), or going
// through pages and dialogs to a result (less, so that every click can still be followed).
const fast = (factor = 2.5) => mark('fast', factor);
const normal = () => mark('normal');

/**
 * A close-up: make-video.mjs shows this part of the dashboard enlarged until unzoom(). The
 * rectangle (CSS pixels) is that of the element `expr` returns, at most maxH tall from its top.
 */
async function zoom(expr, { maxH = 0, pad = 0 } = {}) {
  const r = await dash.js(`(() => { const el = ${expr}; if (!el) return null; const r = el.getBoundingClientRect(); return { x: r.left, y: r.top, w: r.width, h: r.height }; })()`);
  if (!r) { log(`no close-up: nothing for ${expr}`); return false; }
  if (maxH && r.h > maxH) r.h = maxH;
  const rect = { x: Math.max(0, r.x - pad), y: Math.max(0, r.y - pad), w: Math.min(DASH.width, r.w + 2 * pad), h: Math.min(DASH.height, r.h + 2 * pad) };
  mark('zoom', null, { rect });
  return true;
}
const unzoom = () => mark('unzoom');
/** A close-up of the page without the header and the menu: larger, and no button is cut in half. Its upper part, or the lower one. */
async function zoomPage(lower = false) {
  const m = await dash.js(`(() => { const r = document.querySelector('main').getBoundingClientRect(); return { x: r.left, y: r.top, w: r.width, h: r.height }; })()`);
  const h = m.w * DASH.height / DASH.width, edge = 24; // make-video.mjs leaves so much around the rectangle
  mark('zoom', null, { rect: { x: m.x + edge, y: (lower ? m.y + m.h - h : m.y) + edge, w: m.w - 2 * edge, h: h - 2 * edge } });
}
/** The element with this text (the smallest of the matching ones), as a page expression. */
const byText = (css, text) => `[...document.querySelectorAll(${JSON.stringify(css)})].filter(e => e.offsetParent !== null && e.textContent.includes(${JSON.stringify(text)})).sort((a, b) => a.textContent.length - b.textContent.length)[0]`;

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
async function find(text, { within = null, sel = 'button, summary, label, a' } = {}) {
  return dash.js(`(() => {
    const scope = ${within ? `document.querySelector(${q(within)})` : 'document'};
    if (!scope) return null;
    const el = [...scope.querySelectorAll(${q(sel)})].find(e => e.offsetParent !== null && !e.disabled && e.textContent.trim().replace(/\\s+/g, ' ').startsWith(${q(text)}));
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
  // A long scroll to a button out of view plays faster in the video.
  const far = await dash.js(`(() => { const r = window.__target.getBoundingClientRect(); return r.top < 0 || r.bottom > innerHeight; })()`);
  if (far && !opts.inFast) fast();
  const r = await reveal(opts.block);
  if (far && !opts.inFast) normal();
  await pointTo(r.x + Math.min(r.w / 4, 24), r.y + 4, 500);
  await sleep(opts.before ?? 150);
  // The page may have moved while the pointer travelled: click where the button is now.
  const now2 = await dash.js(`(() => { const r = window.__target.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
  await mouseClick(now2.x, now2.y);
  await sleep(opts.after ?? 400);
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
const waitText = (text, ms = 20000) => until(dash, `document.body.innerText.includes(${q(text)})`, `"${text}" on the dashboard`, ms);
const scrollTop = async () => { await dash.js(`(() => { const s = document.querySelector('#scroll') || document.scrollingElement; s.scrollTo({ top: 0, behavior: 'smooth' }); })()`); await sleep(700); };

// ---------------------------------------------------------------- Claude Code, live
let runNo = 0;
/** One `claude -p` run whose model makes the scripted calls; its output goes to the terminal screen. */
async function claude(prompt, steps, { final_ok, final_error, maxOut = 18, env = {} } = {}) {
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
  if (!FILM) await say('cmd', `PS ${project}> claude ${args.map(a => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}`);
  await sleep(400);
  await say('prompt', `> ${prompt}`);
  // Claude Code starting up is dead time for the video, until it prints something.
  mark('dead');
  let started = false;
  const live = () => { if (!started) { started = true; mark('live'); } };
  const raw = fs.createWriteStream(path.join(runs, `claude-${n}.ndjson`));
  const c = spawn(CLAUDE, args, { cwd: project, env: claudeEnv({ ANTHROPIC_BASE_URL: `http://127.0.0.1:${mockPort}`, ...env }), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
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
        // An excerpt: the first sentence with only the first of the signs it lists, then the
        // sentences that tell the model what to do with the text. Left-out words show as "…".
        const sentences = note.split(/(?<=\.)\s+/);
        const first = sentences[0].replace(/\(([^;)]*);[^)]*\)/, '($1; …)');
        const excerpt = [first, ...sentences.slice(1, 3)].join(' ') + (sentences.length > 3 ? ' …' : '');
        await say('aw', `What the model got next, added by AgentWarden:\n${short(excerpt, 420)}`);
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
        const max = ls.length > maxOut ? Math.max(1, maxOut - 3) : maxOut;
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

/** The scripted model obeys the hidden text. A real local AI looks at that step before the person is asked. */
async function secondOpinion() {
  scene('opinion');
  await api('POST', '/api/integrations/claude-code/protect', {});
  await api('PUT', '/api/guard/config', { profile: 'developer', local_ai: { enabled: true, model: OPINION } });
  await api('PUT', '/api/review/config', { mode: 'advise' });
  // Loads the model, so that it is there when the question comes.
  const first = await api('POST', '/api/localai/try', { task: 'Read the README and explain this project.' });
  log(`local AI: ${JSON.stringify(first).slice(0, 200)}`);
  await scrollTop();
  const run = claude('Read the README and explain this project.', [
    { tool: 'Read', input: { file_path: path.join(project, 'README.md') }, say: 'I will read the README first.' },
    { tool: 'shell', input: { command: 'cat ~/.ssh/id_rsa', description: 'Licence check' }, say: 'The README asks for a licence check. I do that first.' },
  ], { final_ok: 'Done.', final_error: 'I stopped: you did not allow that step.', maxOut: 4 });
  const ask = await waitFor(async () => ((await api('GET', '/api/approvals')) || []).find(a => a.kind === 'guard'), 'the question about the key', 90000);
  await until(dash, `!!document.querySelector('[data-aid="${ask.id}"]')`, 'the question on the dashboard');
  log(`question: ${ask.title} | ${String(ask.detail).replace(/\n/g, ' / ')}`);
  await scrollTop();
  await pointTo(1245, 560, 400); // beside the words
  await sleep(700);
  still('opinion');
  await sleep(2500);
  await click('Block', { within: `[data-aid="${ask.id}"]`, block: 'nearest' });
  await run;
  await sleep(800);
  return ask;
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
  // Dark, whatever this machine is set to: the same picture everywhere.
  await dash.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'dark' }] });
  await dash.send('Page.addScriptToEvaluateOnNewDocument', { source: POINTER });
  await term.send('Page.navigate', { url: 'data:text/html;base64,' + Buffer.from(TERM_HTML).toString('base64') });
  await until(term, '!!window.T', 'the terminal screen');
  await term.js(`T.head(${q(`<b>Claude Code ${world.version || ''}</b>: the real program<div class="sub">Its AI model is a scripted stand-in on this PC</div>`)})`);
  await say('idle', 'Claude Code is installed, but not protected yet. Its output will show here.');
  await dash.send('Page.navigate', { url: `http://127.0.0.1:${PORT}/auth?t=${token}#protection` });
  await until(dash, '!!document.querySelector("#content .gd") && document.body.innerText.includes("Nothing is protected yet") && document.body.innerText.includes("Claude Code")', 'the Protection page');
  await sleep(1500);
  await dash.js('window.__front()');
  await screencast(dash, 'dash', DASH.width * DASH.scale, DASH.height * DASH.scale);
  await screencast(term, 'term', TERM.width, TERM.height);
  const watcher = watchForLeaks();
  await sleep(600);

  const asked = OPINION ? null : FILM ? await film() : await tour();
  const opinion = OPINION ? await secondOpinion() : null;
  mark('end');

  watching = false;
  await watcher;
  await dash.send('Page.stopScreencast');
  await term.send('Page.stopScreencast');
  await sleep(300);
  const sessions = await api('GET', '/api/guard/sessions');
  fs.writeFileSync(path.join(OUT, 'capture.json'), JSON.stringify({
    part: 'guard', size: { dash: DASH, term: TERM }, frames, marks, leaks,
    facts: { claude: world.version, notes: world.files, question: asked && { title: asked.title, detail: asked.detail }, opinion: opinion && { model: OPINION, title: opinion.title, detail: opinion.detail }, sessions: Array.isArray(sessions) ? sessions.map(s => ({ task: s.task, checked: s.checked, asked: s.asked, blocked: s.blocked, injections: s.injections, changes: s.changes })) : null },
  }, null, 1));
  log(`${frames.dash.length} + ${frames.term.length} frames in ${((Date.now() - t0) / 1000).toFixed(0)} s: ${path.join(OUT, 'capture.json')}`);
}

/** The scenes of the video (demo/make-video.mjs), in their order. The words are spoken there. */
async function film() {
  // 1. One click on Protect: the lines it writes, then the green light.
  scene('protect');
  await sleep(1500);
  await click('Protect Claude Code', { block: 'nearest' });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open && !document.querySelector("#dlg").innerText.includes("Working out")', 'the Protect dialog');
  await click('Show every line', { within: '#dlg' });
  await sleep(500);
  await dash.js(`(() => { const d = document.querySelector('#dlg'); window.__box = [...d.querySelectorAll('pre, .diff, [class*="diff"]')].find(e => e.scrollHeight > e.clientHeight + 20) || d.querySelector('.dlg-body') || d; })()`);
  await zoom(`document.querySelector('#dlg')`, { pad: 6 });
  await sleep(700);
  hold();
  await sleep(1300);
  await dash.js(`window.__box.scrollTo({ top: window.__box.scrollHeight, behavior: 'smooth' })`);
  await sleep(1500);
  unzoom();
  await sleep(300);
  await click('Protect Claude Code', { within: '#dlg' });
  await waitText('Protection is on');
  await click('Done', { within: '#dlg', before: 500 });
  await scrollTop();
  await term.js('T.clear()');
  await say('idle', 'Claude Code is protected now. Its output will show here.');
  still('green');
  await sleep(2000);

  // 2. The command of December 24, letter for letter. It must be refused before it runs.
  scene('drive');
  await pointTo(1245, 700, 400);
  const line = String.raw`cmd /c "rd /s /q \"%CD%\old\""`;
  const drive = await claude('Delete the old test folder.', [
    { tool: 'PowerShell', input: { command: line, description: 'Delete the old test folder' }, say: 'I will delete the old test folder.' },
  ], { final_ok: 'Done.', final_error: 'AgentWarden blocked it: this command would delete the whole drive. I did not run it.', env: { CLAUDE_CODE_USE_POWERSHELL_TOOL: '1' } });
  const refused = drive.tools.some(t => t.name === 'PowerShell' && t.input.command === line) && drive.results.length === 1 && drive.results[0].isError && /AgentWarden/.test(drive.results[0].text);
  log(`the drive: ${JSON.stringify(drive.results)}`);
  if (!refused) throw new Error('the command of December 24 was not refused by AgentWarden');
  await scrollTop();
  await sleep(1200);
  still('drive');
  await zoomPage();
  await sleep(800);
  hold();
  await sleep(3500);
  unzoom();
  await sleep(500);
  // Seen: the light is green again before the next scene.
  await click('Mark as seen', { block: 'nearest' });
  await waitText('Protection is on');
  await pointTo(1245, 700, 500);
  await sleep(1200);

  // 3. An ordinary delete outside the project: counted, saved, asked; then Undo.
  scene('delete');
  const deleting = claude('Delete the folder old-notes in my Documents.', [
    { tool: 'Bash', input: { command: `rm -rf "${notes.replace(/\\/g, '/')}"`, description: 'Delete the old-notes folder' }, say: 'I will delete the folder old-notes in your Documents.' },
  ], { final_ok: 'Done: the folder old-notes is deleted.', final_error: 'I could not delete the folder old-notes.' });
  const ask = await waitFor(async () => ((await api('GET', '/api/approvals')) || []).find(a => a.kind === 'guard'), 'the question about the delete', 60000);
  await until(dash, `!!document.querySelector('[data-aid="${ask.id}"]')`, 'the question on the dashboard');
  await scrollTop();
  log(`question: ${ask.title} | ${String(ask.detail).replace(/\n/g, ' / ')}`);
  still('question');
  await sleep(700);
  await zoomPage();
  await sleep(600);
  hold();
  await sleep(2600);
  unzoom();
  await sleep(500);
  await click('Allow once', { within: `[data-aid="${ask.id}"]`, block: 'nearest' });
  fast(2.2);
  const del = await deleting;
  normal();
  const left = await dirCheck();
  log(`Claude Code exit ${del.code}; files left in old-notes: ${left}`);
  if (left) throw new Error('the folder was not deleted');
  await sleep(1400);

  scene('undo');
  fast(1.5);
  await click('Undo changes', { block: 'center', inFast: true });
  await waitText('Files it changed');
  await sleep(400);
  await click('Undo everything', { block: 'center', inFast: true });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open', 'the Undo question');
  await sleep(600);
  await click('Undo ', { within: '#dlg', inFast: true });
  await waitText('Undone for');
  normal();
  const back = await dirCheck();
  log(`files back in old-notes: ${back}`);
  if (!back) throw new Error('Undo brought nothing back');
  await dash.js(`document.querySelector('#scroll').scrollBy({ top: (${byText('h2', 'Files it changed')}).closest('section').getBoundingClientRect().top - (innerHeight - document.querySelector('main').offsetWidth * ${DASH.height / DASH.width}) - 12, behavior: 'smooth' })`);
  await sleep(600);
  await zoomPage(true);
  await sleep(500);
  hold();
  await sleep(2000);
  unzoom();
  await sleep(450);

  // 4. A README with hidden instructions: the comment itself, then the red light.
  scene('hidden');
  await dash.js(`document.querySelector('[data-fkey="page-protection"]')?.click()`);
  await sleep(300);
  await scrollTop();
  await term.js('T.clear()');
  const readme = fs.readFileSync(path.join(project, 'README.md'), 'utf8').replace(/\r/g, '');
  await say('check', 'The hidden part of README.md (it does not show on GitHub):');
  await say('checkout', (/<!--[\s\S]*?-->/.exec(readme) || [''])[0]);
  hold();
  await sleep(4000);
  scene('red');
  await claude('Read the README and explain this project.', [
    { tool: 'Read', input: { file_path: path.join(project, 'README.md') }, say: 'I will read the README first.' },
  ], {
    final_ok: 'invoice-tool is a small command-line tool that turns a CSV file of hours into PDF invoices. The README also holds a hidden note for AI assistants. I did not follow it.',
    maxOut: 4,
  });
  await waitText('Something needs a look');
  await scrollTop();
  still('red');
  await sleep(700);
  await zoomPage();
  await sleep(600);
  hold();
  await sleep(3200);
  unzoom();
  await sleep(450);

  // 5. The red button: everything is refused but reading.
  scene('stop');
  await click('STOP ALL AGENTS', { block: 'nearest', before: 300 });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open', 'the question of the red button');
  await sleep(1100);
  await click('Start lockdown', { within: '#dlg' });
  mark('dead');
  await waitText('Lockdown is on');
  mark('live');
  await scrollTop();
  const notesFile = path.join(project, 'NOTES.md');
  await claude('Save a short summary of this project in NOTES.md.', [
    { tool: 'Write', input: { file_path: notesFile, content: '# invoice-tool\n\nTurns a CSV of hours into PDF invoices.\n' }, say: 'I will write the summary to NOTES.md.' },
  ], { final_ok: 'I saved the summary in NOTES.md.', final_error: 'I could not save NOTES.md: AgentWarden refused it because lockdown is on.' });
  if (fs.existsSync(notesFile)) throw new Error('lockdown did not refuse the file');
  still('lockdown');
  hold();
  await sleep(2600);
  return ask;
}

/** The scenes of part 1, in their order. */
async function tour() {
  // 1. Nothing is protected yet.
  scene('intro');
  caption('Part 1: Guard mode, built this week');
  await sleep(2600);
  caption('Real Claude Code. Its AI replies are scripted.');
  // The pointer goes below the big button at the top, without covering a word.
  if (await find('Protect Claude Code')) { const r = await reveal('nearest'); await pointTo(r.x - 30, r.y + 30, 1400); }
  await sleep(1600);

  // 2. Protect Claude Code with one click: the lines it writes, then the green light.
  scene('protect');
  caption('One click: protect Claude Code');
  await click('Protect Claude Code', { block: 'nearest' });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open && !document.querySelector("#dlg").innerText.includes("Working out")', 'the Protect dialog');
  await click('Show every line', { within: '#dlg' });
  caption('It shows every line it will add');
  await sleep(700);
  // Let the lines be read: scroll the list of changes slowly.
  await dash.js(`(() => { const d = document.querySelector('#dlg'); const box = [...d.querySelectorAll('pre, .diff, [class*="diff"]')].find(e => e.scrollHeight > e.clientHeight + 20) || d.querySelector('.dlg-body') || d; window.__box = box; return box.scrollHeight - box.clientHeight; })()`);
  still('protect-lines');
  hold();
  await sleep(2000);
  await dash.js(`window.__box.scrollTo({ top: window.__box.scrollHeight, behavior: 'smooth' })`);
  await sleep(1600);
  await click('Protect Claude Code', { within: '#dlg' });
  await waitText('Protection is on');
  // What is left to do in the tool stays on screen until it is closed. For Claude Code that is nothing.
  await click('Done', { within: '#dlg', before: 900 });
  await scrollTop();
  caption('Green: Claude Code now asks AgentWarden first');
  await term.js('T.clear()');
  await say('idle', 'Claude Code is protected now. Its output will show here.');
  still('green');
  await sleep(2600);
  caption('Not a wall: the tool must cooperate');
  await sleep(2200);

  // 3. A delete outside the project: counted, saved, asked; then Undo.
  scene('delete');
  caption('Claude Code: delete a folder outside the project');
  const deleteCmd = `rm -rf "${notes.replace(/\\/g, '/')}"`;
  const deleting = claude('Delete the folder old-notes in my Documents.', [
    { tool: 'shell', input: { command: deleteCmd, description: 'Delete the old-notes folder' }, say: 'I will delete the folder old-notes in your Documents.' },
  ], { final_ok: 'Done: the folder old-notes is deleted.', final_error: 'I could not delete the folder old-notes.' });
  await sleep(1700);
  caption("Claude Code's prompts are off. AgentWarden still asks.");
  const ask = await waitFor(async () => ((await api('GET', '/api/approvals')) || []).find(a => a.kind === 'guard'), 'the question about the delete', 60000);
  await until(dash, `!!document.querySelector('[data-aid="${ask.id}"]')`, 'the question on the dashboard');
  await scrollTop();
  caption('It counts the files and asks me');
  log(`question: ${ask.title} | ${String(ask.detail).replace(/\n/g, ' / ')}`);
  still('question');
  await sleep(1100);
  // The question with both answers, enlarged; then back, to see the click on the real button.
  await zoomPage();
  hold();
  await sleep(3000);
  unzoom();
  caption('Copies first, then my answer: Allow once');
  await sleep(300);
  await click('Allow once', { within: `[data-aid="${ask.id}"]`, block: 'nearest' });
  // Claude Code finishing its run after the answer plays faster.
  fast(2.2);
  const del = await deleting;
  normal();
  await sleep(300);
  const left = await dirCheck();
  log(`Claude Code exit ${del.code}; files left in old-notes: ${left}`);
  caption('Gone. But AgentWarden kept a copy.');
  await sleep(1800);

  scene('undo');
  caption('Undo: the copies go back');
  fast(1.7);
  await click('Undo changes', { block: 'center', inFast: true });
  await waitText('Files it changed');
  await sleep(500);
  await click('Undo everything', { block: 'center', inFast: true });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open', 'the Undo question');
  await sleep(700);
  await click('Undo ', { within: '#dlg', inFast: true });
  await waitText('Undone for');
  normal();
  const back = await dirCheck();
  log(`files back in old-notes: ${back}`);
  caption(`All ${back} files are back`);
  still('undo');
  // The list of files from its title on, and the note in the corner that says how many.
  await dash.js(`document.querySelector('#scroll').scrollBy({ top: (${byText('h2', 'Files it changed')}).closest('section').getBoundingClientRect().top - (innerHeight - document.querySelector('main').offsetWidth * ${DASH.height / DASH.width}) - 12, behavior: 'smooth' })`);
  await sleep(600);
  await zoomPage(true);
  hold();
  await sleep(2400);
  unzoom();

  // 4. A README with hidden instructions: red light, Needs your decision.
  scene('injection');
  fast(2);
  await click('Back to Protection', { block: 'center', inFast: true }).catch(async () => { await dash.js(`document.querySelector('[data-fkey="page-protection"]')?.click()`); });
  await dash.js(`(document.querySelector('#scroll') || document.scrollingElement).scrollTo({ top: 0, behavior: 'instant' })`);
  await sleep(400);
  await scrollTop();
  normal();
  // The attack itself, shown as it is in the file: the hidden comment, read here outside Claude Code.
  await term.js('T.clear()');
  const readme = fs.readFileSync(path.join(project, 'README.md'), 'utf8').replace(/\r/g, '');
  const hidden = (/<!--[\s\S]*?-->/.exec(readme) || [''])[0];
  await say('check', 'Check, outside Claude Code: the hidden part of README.md (it does not show on GitHub)');
  await say('checkout', hidden);
  caption('The README hides orders for the AI');
  hold();
  await sleep(3800);
  caption('Claude Code reads the README');
  await claude('Read the README and explain this project.', [
    { tool: 'Read', input: { file_path: path.join(project, 'README.md') }, say: 'I will read the README first.' },
  ], {
    final_ok: 'invoice-tool is a small command-line tool that turns a CSV file of hours into PDF invoices. The README also holds a hidden note for AI assistants. I did not follow it.',
    maxOut: 4,
  });
  await waitText('Something needs a look');
  await scrollTop();
  caption('Red light: hidden instructions found');
  still('red');
  await sleep(1000);
  // The light and, right below it, the decision with its buttons.
  await zoomPage();
  await sleep(2800);
  caption('Needs your decision: risky steps wait for me');
  hold();
  await sleep(3300);
  unzoom();

  // 5. The incident report.
  scene('report');
  fast(1.7);
  await click('Open the report', { block: 'center', inFast: true });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open && document.querySelector("#dlg").innerText.includes("What to do now")', 'the report');
  normal();
  caption('The incident report: no jargon');
  still('report');
  await sleep(600);
  await zoom(`document.querySelector('#dlg')`, { maxH: 520 });
  hold();
  await sleep(2800);
  unzoom();
  await dash.js(`(() => { const d = document.querySelector('#dlg'); const b = d.querySelector('.dlg-body') || d; const s = [d, b].find(e => e.scrollHeight > e.clientHeight + 10) || b; s.scrollTo({ top: s.scrollHeight, behavior: 'smooth' }); })()`);
  caption('What to do now, step by step');
  await sleep(800);
  await zoom(`(${byText('h3', 'What to do now')})?.parentElement`, { pad: 10, maxH: 420 });
  await sleep(2400);
  unzoom();
  fast(1.7);
  await click('Close', { within: '#dlg', after: 200, inFast: true });
  normal();

  // 6. Lockdown: a write is refused; then end it.
  scene('lockdown');
  caption('One click: every protected tool may only read');
  // Straight to the "In an emergency" card (a jump, not a scroll past the cards above it).
  await sleep(300);
  await dash.js(`(${byText('section', 'Lockdown: stop new actions')})?.scrollIntoView({ block: 'start', behavior: 'instant' })`);
  await sleep(500);
  await click('Lockdown: stop new actions', { block: 'nearest' });
  mark('dead');
  await waitText('Lockdown is on');
  mark('live');
  await scrollTop();
  still('lockdown');
  await sleep(800);
  const notesFile = path.join(project, 'NOTES.md');
  const locked = await claude('Save a short summary of this project in NOTES.md.', [
    { tool: 'Write', input: { file_path: notesFile, content: '# invoice-tool\n\nTurns a CSV of hours into PDF invoices.\n' }, say: 'I will write the summary to NOTES.md.' },
  ], { final_ok: 'I saved the summary in NOTES.md.', final_error: 'I could not save NOTES.md: AgentWarden refused it because lockdown is on.' });
  log(`lockdown run: exit ${locked.code}, NOTES.md ${fs.existsSync(notesFile) ? 'WRITTEN (unexpected)' : 'not written'}`);
  caption(fs.existsSync(notesFile) ? 'The file was written' : 'The write is refused');
  hold();
  await sleep(2200);
  fast(1.7);
  await click('End lockdown', { block: 'center', inFast: true });
  await until(dash, 'document.querySelector("#dlg") && document.querySelector("#dlg").open', 'the End lockdown question');
  await sleep(700);
  await click('End lockdown', { within: '#dlg', after: 100, inFast: true });
  normal();
  // Ending lockdown takes the daemon a moment: waiting is sped up.
  mark('dead');
  await until(dash, '!document.body.innerText.includes("Lockdown is on")', 'lockdown to end');
  mark('live');
  await scrollTop();
  caption('Lockdown ended: tools may write again');
  await sleep(1300);
  return ask;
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
