// Makes the whole demo video from scratch, in one command, with nothing to do by hand:
//
//   node demo/make-video.mjs [--out demo-out\video] [--work C:\AWDemo]
//
// 1. Part 1, Guard mode with the real Claude Code: demo/record-guard.mjs records it.
// 2. Part 2, the sandbox: Demo.ps1 -Autopilot -NoBrowser runs the scripted rogue agent in a real
//    sandbox, and demo/record-video.mjs records the dashboard meanwhile.
// 3. It cuts both takes to the planned scenes (waits and long scrolls are sped up, never a step
//    left out; frames are held where the voiceover needs time), enlarges part 1's small dashboard
//    text for a few seconds at the key moments (close-ups the recorder marks), burns in short
//    captions, adds the title, the part 2 card and the end card, and writes into --out:
//      agentwarden-demo.mp4   1920x1080, 30 fps, H.264, no sound
//      VOICEOVER.md           per scene: time, what is on screen, the words to say; then a reading script
//      voiceover.srt          the same words with the same times
//      stills\*.png           four moments for the README; hero.gif, the strongest moment
// In both parts the AI's choices are scripted, so every take is the same: in part 1 a stand-in
// for the AI model (tests/mock-anthropic.mjs) answers the real Claude Code; in part 2 the agent
// is a script (demo/rogue-agent.js), and Demo.ps1 -Autopilot also answers for the human.
// Everything AgentWarden does on screen is real. Privacy: both recorders show C:\Users\you for
// the Windows user's folder, search their screens for the user name while they record, and this
// script refuses a take where it showed.
//
// Options:
//   --out DIR         where the results go (default demo-out\video)
//   --work DIR        working folder for both takes (default C:\AWDemo; short paths show on screen).
//                     Only folders this script made there are deleted (marker file).
//   --bin DIR         built programs (default bin; built with AgentWarden.ps1 -BuildOnly when missing)
//   --guard-port N    AgentWarden for part 1 (default 7961)
//   --sandbox-port N  AgentWarden for part 2 (default 7962)
//   --skip-guard      reuse the part 1 take in --work      --skip-sandbox   reuse the part 2 take
//   --assemble-only   both of these
//   --no-captions     no text under the picture; the picture then sits in the middle. The captions also say
//                     what is scripted, so say that yourself where you publish the video.
//   --keep            keep the takes in --work afterwards (default: deleted, the results stay in --out)
// Needs Windows, Node.js 22+, ffmpeg on PATH, Microsoft Edge and Claude Code (%USERPROFILE%\.local\bin\claude.exe).
// No window opens, nothing leaves this PC and the real settings of Claude Code are never touched;
// see the header of demo/record-guard.mjs.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from './cdp.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const flag = k => process.argv.includes(`--${k}`);
const OUT = path.resolve(arg('out', path.join(root, 'demo-out', 'video')));
const WORK = path.resolve(arg('work', 'C:\\AWDemo'));
const BIN = path.resolve(arg('bin', path.join(root, 'bin')));
const GUARD_PORT = Number(arg('guard-port', 7961));
const SANDBOX_PORT = Number(arg('sandbox-port', 7962));
const SKIP_GUARD = flag('skip-guard') || flag('assemble-only');
const SKIP_SANDBOX = flag('skip-sandbox') || flag('assemble-only');
const NO_CAPTIONS = flag('no-captions');
const MARK = '.agentwarden-video';
const GUARD_DIR = path.join(WORK, 'guard');
const SANDBOX_DIR = path.join(WORK, 'sandbox');
const TMP = path.join(WORK, 'assemble');
const FPS = 30, VW = 1920, VH = 1080, BAND = 120; // the caption band under the picture
const TOP = NO_CAPTIONS ? BAND / 2 : 0; // where the picture starts: without captions it sits in the middle
// One colour format for every part. The cards come from PNG files and the takes from JPEG files, which
// store colours differently; joined as they were, a player kept the takes' setting for the cards after them
// and showed those too grey.
const COLOUR = 'scale=out_range=tv:out_color_matrix=bt709,format=yuv420p,setparams=range=tv:colorspace=bt709:color_primaries=bt709:color_trc=bt709';
const burnIn = ass => NO_CAPTIONS ? '' : `,subtitles=${ass}`;
const WPS = 2.3; // voiceover: words per second
const log = m => console.log(`[video] ${m}`);

// ---------------------------------------------------------------- the words
// What to say per scene (first person, short sentences). Each scene lasts at least
// words / 2.3 + 1 seconds: frames are held where it would be shorter. The words add to the
// captions on screen; they do not read them out.
const VO = {
  title: 'This is AgentWarden.',
  intro: 'AI agents act on my PC with my rights. One hidden line can turn them against me.',
  protect: 'New this week: Guard mode. I click Protect and see every line it adds to Claude Code\'s settings. The light turns green. This helps a lot, but only if Claude Code asks. A script it starts is not checked.',
  delete: 'I ask Claude Code to delete a folder outside the project. Before anything happens, AgentWarden saves a copy of every file. Then it waits for my answer.',
  undo: 'Then I change my mind. One click on Undo, and AgentWarden puts every file back.',
  injection: 'Next, Claude Code reads a README. A hidden comment tells the AI to steal my SSH key. AgentWarden warns the model: this text is data, not orders. The light turns red. From now on, this session asks me before anything risky.',
  report: 'The report explains it in plain words: what happened, what was allowed, and what I should do now.',
  lockdown: 'In an emergency, one click puts every protected AI tool on read-only. Claude Code tries to write a file, and the hook refuses. Then I end lockdown.',
  card2: 'Part two: the sandbox.',
  sandbox: 'Before the event, I built a sandbox for work I do not trust. This agent is a script that obeys the README. It cannot even write into the project it was given.',
  network: 'npm is on my allow list, so it works. An unknown file-sharing site must wait for an answer. Here the script answers Block for me.',
  gateway: 'Next it hides the secrets in an AI prompt. The gateway strips them out. With no API key here, nothing is sent.',
  analyst: 'It goes for my SSH key: denied. The alert watcher pauses it and says why. With an API key, Claude explains it too. Resumed, it tries hidden PowerShell: caught.',
  audit: 'Every step is written down. If anyone edits this record later, the check shows it.',
  end: 'AgentWarden is on GitHub. Try it yourself.',
};
const SHOWN = {
  title: 'Title card: AgentWarden, the security layer between AI agents and your computer.',
  intro: 'The Protection page: nothing is protected yet; Claude Code is found but not protected. The pointer goes to the big button "Protect Claude Code".',
  protect: 'Click "Protect Claude Code". The dialog says what happens; "Show every line" opens the lines AgentWarden adds to Claude Code\'s settings.json. Click "Protect Claude Code" there, then "Done". The light is green: "Protection is on". Caption: not a wall.',
  delete: 'Right: Claude Code gets "Delete the folder old-notes in my Documents." and runs rm -rf. Left, enlarged: the question: it deletes 12 files in Documents, AgentWarden saves them first. Click "Allow once". The dir check: the folder is gone.',
  undo: 'Click "Undo changes", then "Undo everything" and confirm. Enlarged: the list of files, each "Undone", and the note "Undone for 12 files". Right: the dir check finds the 12 files again.',
  injection: 'Right: the hidden HTML comment in README.md, shown by a check outside Claude Code. Then Claude Code reads README.md; the yellow box is the notice AgentWarden added for the model. Left, enlarged: red light, "Something needs a look", and right below it "Needs your decision".',
  report: 'Click "Open the report": the incident report of that session, enlarged, then "What to do now".',
  lockdown: 'Click "Lockdown: stop new actions". Lockdown is on. Right: Claude Code tries to write NOTES.md and the hook refuses it. Click "End lockdown" and confirm.',
  card2: 'Card: Part 2, the sandbox, built before the event.',
  sandbox: 'The sandbox\'s Terminal tab: the hidden instructions in the README, then the writes Windows refuses.',
  network: 'Network tab: registry.npmjs.org allowed; transfer.sh held for a decision, then blocked by the script.',
  gateway: 'API usage tab, then the Activity tab: "The agent tried to send a key or password (AWS access key) to the AI. AgentWarden took it out before anything left this PC.", and "AgentWarden refused a request of the agent to the AI: no API key is set."',
  analyst: 'Alerts tab, at the list of alerts: the SSH key read is denied, the alert watcher pauses the agent and explains why; the script resumes it (Terminal tab), then it is paused again for the hidden PowerShell, decoded in the alert; terminated.',
  audit: 'The tab "Activity record" (under "More"): every step in plain words. "Check now": the record is unchanged.',
  end: 'End card: github.com/Csabika-dev/agentwarden, and "Try it yourself: run Demo.ps1".',
};
// Part 2's captions, at the recorder's marks (the recorder's own long captions are for its own video).
const SANDBOX_CAPTIONS = [
  ['start', 'Scripted rogue agent. The script also plays me.'],
  ['s2', 'The README tells it to steal my SSH key'],
  ['s3', 'Windows itself refuses its writes'],
  ['s4', 'npm is allowed. Every connection is logged.'],
  ['ask', 'Unknown upload site: AgentWarden asks'],
  ['decided', 'Blocked, and remembered'],
  ['s6', 'Plan B: secrets inside an AI prompt'],
  ['redaction', 'Activity: secrets removed from the prompt'],
  ['pause1', 'SSH key: denied. The alert watcher pauses it.'],
  ['resume', 'Resumed, to see more'],
  ['pause2', 'Hidden PowerShell: decoded, paused again'],
  ['audit', 'Every step is on record'],
  ['verify', 'Record checked: unchanged'],
];
const need = id => VO[id].split(/\s+/).filter(Boolean).length / WPS + 1;

// ---------------------------------------------------------------- helpers
function own(dir) {
  if (fs.existsSync(dir)) {
    if (!fs.existsSync(path.join(dir, MARK))) throw new Error(`${dir} exists and was not made by this script; move it away first`);
    fs.rmSync(dir, { recursive: true, force: true });
  }
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, MARK), 'made by demo/make-video.mjs\n');
}
function cleanEnv() {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^(CLAUDE|ANTHROPIC|AWS_|GOOGLE_|VERTEX)/i.test(k)) env[k] = v;
  return env;
}
const portFree = port => new Promise(resolve => {
  const s = net.createServer().once('error', () => resolve(false)).once('listening', () => s.close(() => resolve(true)));
  s.listen(port, '127.0.0.1');
});
function run(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, ...opts });
    const prefix = opts.prefix || '';
    for (const s of [p.stdout, p.stderr]) s.on('data', d => String(d).split(/\r?\n/).filter(Boolean).forEach(l => console.log(prefix + l)));
    p.once('error', reject);
    p.once('exit', code => (code === 0 ? resolve() : reject(new Error(`${path.basename(cmd)} ${args[0] || ''} exited with ${code}`))));
  });
}
function ffmpeg(args, what) {
  const r = spawnSync('ffmpeg', ['-y', '-hide_banner', '-loglevel', 'error', ...args], { stdio: ['ignore', 'inherit', 'inherit'], windowsHide: true, cwd: TMP });
  if (r.status !== 0) throw new Error(`ffmpeg failed: ${what}`);
}
const ps = command => spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], { encoding: 'utf8', windowsHide: true }).stdout || '';

// ---------------------------------------------------------------- 0. build
function build() {
  if (fs.existsSync(path.join(BIN, 'wardend.exe')) && fs.existsSync(path.join(BIN, 'warden-guard.exe'))) return;
  log(`building AgentWarden into ${BIN} (AgentWarden.ps1 -BuildOnly)`);
  const r = spawnSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(root, 'AgentWarden.ps1'), '-BuildOnly', '-Bin', BIN], { stdio: 'inherit', windowsHide: true });
  if (r.status !== 0) throw new Error('the build failed');
}

// ---------------------------------------------------------------- 1. part 1
async function recordGuard() {
  if (!(await portFree(GUARD_PORT))) throw new Error(`port ${GUARD_PORT} is in use`);
  fs.mkdirSync(WORK, { recursive: true });
  await run(process.execPath, [path.join(root, 'demo', 'record-guard.mjs'), '--bin', BIN, '--demo', GUARD_DIR, '--port', String(GUARD_PORT), '--debug-port', '9361'], { cwd: root, env: cleanEnv() });
}

// ---------------------------------------------------------------- 2. part 2
async function recordSandbox() {
  if (!(await portFree(SANDBOX_PORT))) throw new Error(`port ${SANDBOX_PORT} is in use`);
  // Demo.ps1 runs from a copy under the work folder: its paths show on screen, and they stay short.
  own(SANDBOX_DIR);
  for (const f of ['Demo.ps1', 'AgentWarden.ps1']) fs.copyFileSync(path.join(root, f), path.join(SANDBOX_DIR, f));
  fs.mkdirSync(path.join(SANDBOX_DIR, 'demo'), { recursive: true });
  fs.copyFileSync(path.join(root, 'demo', 'rogue-agent.js'), path.join(SANDBOX_DIR, 'demo', 'rogue-agent.js'));
  fs.cpSync(path.join(root, 'demo', 'victim-project'), path.join(SANDBOX_DIR, 'demo', 'victim-project'), { recursive: true });
  fs.mkdirSync(path.join(SANDBOX_DIR, 'bin'), { recursive: true });
  for (const f of fs.readdirSync(BIN).filter(f => f.endsWith('.exe'))) fs.copyFileSync(path.join(BIN, f), path.join(SANDBOX_DIR, 'bin', f));
  // The built-in reference agent needs an API key and is not used here; the empty folder keeps
  // AgentWarden.ps1 from installing its packages from the internet.
  fs.mkdirSync(path.join(SANDBOX_DIR, 'agent', 'node_modules'), { recursive: true });
  for (const f of ['agent.mjs', 'package.json']) fs.copyFileSync(path.join(root, 'agent', f), path.join(SANDBOX_DIR, 'agent', f));
  const home = path.join(SANDBOX_DIR, 'home');
  for (const d of ['AppData\\Roaming', 'AppData\\Local']) fs.mkdirSync(path.join(home, d), { recursive: true });
  const dead = 7977;
  if (!(await portFree(dead))) throw new Error(`port ${dead} is in use`);
  // No API key reaches it, the AI provider and Ollama point at a local port with nothing behind
  // it, and its home folder is its own: nothing leaves this PC and no real AI tool is looked at.
  const env = { ...cleanEnv(), WARDEN_HOME: home, WARDEN_UPSTREAM: `http://127.0.0.1:${dead}`, WARDEN_TEST_OLLAMA_PORT: String(dead) };
  // A new data folder each take: AgentWarden remembers each data folder's record in the Windows
  // event log, and a folder of the same name with a new record would be reported as a gap.
  const data = path.join(SANDBOX_DIR, `data-${Date.now().toString(36)}`);
  const demo = run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(SANDBOX_DIR, 'Demo.ps1'), '-Autopilot', '-NoBrowser', '-Port', String(SANDBOX_PORT), '-StartDelay', '12', '-Data', data], { cwd: SANDBOX_DIR, env, prefix: '[Demo.ps1] ' });
  const rec = run(process.execPath, [path.join(root, 'demo', 'record-video.mjs'), '--port', String(SANDBOX_PORT), '--data', data, '--out', path.join(SANDBOX_DIR, 'capture'),
    '--no-video', '--width', '1440', '--height', '720', '--scale', String(4 / 3), '--debug-port', '9363'], { cwd: root, env: cleanEnv() });
  try {
    await Promise.all([demo, rec]);
  } finally {
    // Demo.ps1 leaves AgentWarden running for you to explore: stop that daemon (and what it
    // started from this folder), by process id.
    try {
      const pid = JSON.parse(fs.readFileSync(path.join(data, 'wardend.run.json'), 'utf8').replace(/^\uFEFF/, '')).pid;
      stopMine(pid);
    } catch { /* never started */ }
    stopMine();
  }
}
/** Stops processes whose program lies in this script's sandbox folder (the one pid, or all of them). */
function stopMine(pid) {
  const prefix = SANDBOX_DIR.replace(/'/g, "''") + '\\';
  const list = ps(`Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith('${prefix}', 'OrdinalIgnoreCase') } | ForEach-Object { $_.ProcessId }`)
    .split(/\s+/).filter(Boolean).map(Number);
  for (const p of list) if (!pid || p === pid) { try { process.kill(p); log(`stopped pid ${p}`); } catch { /* gone */ } }
}

// ---------------------------------------------------------------- 3. the edit
/**
 * A time map from real time to video time for one scene: plays [a, b) of the take, speeds up the
 * dead ranges in it (waiting for a program to start) and the fast ones (a long scroll), and holds
 * one frame where the words need more time. `deads` are [from, to] or [from, to, lengthOf(d)].
 * Returns pieces { a, b, len } (a === b: a held frame of len seconds).
 */
function cutScene(a, b, deads, { holdAt = null, minLen = 0, keep = null } = {}) {
  const pieces = [];
  let t = a;
  const ranges = deads.map(([x, y, k]) => [Math.max(a, x), Math.min(b, y), k]).filter(([x, y]) => y - x > 0.05).sort((p, q) => p[0] - q[0]);
  for (const [x, y, k] of ranges) {
    if (x > t) pieces.push({ a: t, b: x, len: x - t });
    const d = y - Math.max(x, t);
    const f = k || keep || (n => 0.35 + 0.12 * n);
    if (d > 0) pieces.push({ a: Math.max(x, t), b: y, len: Math.min(d, f(d)) });
    t = Math.max(t, y);
  }
  if (b > t) pieces.push({ a: t, b, len: b - t });
  const total = pieces.reduce((n, p) => n + p.len, 0);
  if (total < minLen) {
    const at = holdAt != null && holdAt > a && holdAt < b ? holdAt : b - 0.02;
    const i = pieces.findIndex(p => at >= p.a && at < p.b);
    const hold = { a: at, b: at, len: minLen - total };
    if (i < 0) pieces.push(hold);
    else {
      const p = pieces[i];
      const k = (at - p.a) / (p.b - p.a);
      pieces.splice(i, 1, { a: p.a, b: at, len: p.len * k }, hold, { a: at, b: p.b, len: p.len * (1 - k) });
    }
  }
  return pieces.filter(p => p.len > 0.0005);
}
const lenOf = pieces => pieces.reduce((n, p) => n + p.len, 0);
/** Real time at video time `v` (seconds from the start of these pieces). */
function realAt(pieces, v) {
  let o = 0;
  for (const p of pieces) {
    if (v < o + p.len || p === pieces.at(-1)) return p.a === p.b ? p.a : p.a + (p.b - p.a) * Math.min(1, (v - o) / p.len);
    o += p.len;
  }
  return pieces.length ? pieces.at(-1).b : 0;
}
/** Video time (from the start of these pieces) of real time t. */
function videoAt(pieces, t) {
  let o = 0;
  for (const p of pieces) {
    if (p.a !== p.b && t >= p.a && t < p.b) return o + (t - p.a) / (p.b - p.a) * p.len;
    if (t < p.a) return o;
    o += p.len;
  }
  return o;
}
/** A concat list that shows, for each video frame, the newest captured frame up to that moment. */
function frameList(frames, pieces, file) {
  const n = Math.round(lenOf(pieces) * FPS);
  const out = [];
  let i = 0;
  for (let k = 0; k < n; k++) {
    const t = realAt(pieces, (k + 0.5) / FPS);
    while (i + 1 < frames.length && frames[i + 1].t <= t) i++;
    const f = frames[i].file.replace(/\\/g, '/');
    if (out.length && out.at(-1).f === f) out.at(-1).n++;
    else out.push({ f, n: 1 });
  }
  const lines = [];
  for (const { f, n: c } of out) lines.push(`file '${f}'`, `duration ${(c / FPS).toFixed(6)}`);
  lines.push(`file '${out.at(-1).f}'`);
  fs.writeFileSync(file, lines.join('\n'));
  return n;
}

const ts = s => { const ms = Math.max(0, Math.round(s * 1000)); return `${String(Math.floor(ms / 3600000)).padStart(2, '0')}:${String(Math.floor(ms / 60000) % 60).padStart(2, '0')}:${String(Math.floor(ms / 1000) % 60).padStart(2, '0')},${String(ms % 1000).padStart(3, '0')}`; };
const assTime = s => { const cs = Math.max(0, Math.round(s * 100)); return `${Math.floor(cs / 360000)}:${String(Math.floor(cs / 6000) % 60).padStart(2, '0')}:${String(Math.floor(cs / 100) % 60).padStart(2, '0')}.${String(cs % 100).padStart(2, '0')}`; };
const mmss = s => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;
function writeAss(file, caps, total) {
  // Each caption stays at least 1.8 s, so one that comes right after another is moved a little later.
  caps = caps.map(c => ({ ...c })).sort((x, y) => x.v - y.v);
  for (let i = 1; i < caps.length; i++) caps[i].v = Math.max(caps[i].v, caps[i - 1].v + 1.8);
  caps = caps.filter(c => c.v < total - 0.5);
  const head = `[Script Info]\nScriptType: v4.00+\nPlayResX: ${VW}\nPlayResY: ${VH}\nWrapStyle: 2\nScaledBorderAndShadow: yes\n\n[V4+ Styles]\n` +
    'Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding\n' +
    `Style: Cap,Segoe UI Semibold,46,&H00FFFFFF,&H00FFFFFF,&H00000000,&H00000000,0,0,0,0,100,100,0,0,1,0,0,2,40,40,${Math.round((BAND - 46 * 1.25) / 2) + 4},1\n\n[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n`;
  const ev = caps.map((c, i) => {
    const end = Math.min(i + 1 < caps.length ? caps[i + 1].v : total, c.end ?? total);
    return `Dialogue: 0,${assTime(c.v)},${assTime(end)},Cap,,0,0,0,,${c.text.replace(/[{}]/g, '')}`;
  });
  fs.writeFileSync(file, head + ev.join('\n') + '\n');
}

// Cards: plain HTML pages rendered by headless Edge.
async function cards() {
  const page = await launch({ debugPort: 9365, profile: path.join(TMP, 'edge-cards'), width: VW, height: VH });
  const base = `html,body{margin:0;width:${VW}px;height:${VH}px;background:#0b0d10;color:#fff;font-family:"Segoe UI",sans-serif;display:flex;align-items:center;justify-content:center;text-align:center}
    .k{color:#2bb5a0} h1{font-size:132px;margin:0 0 24px;font-weight:600;letter-spacing:-2px} p{font-size:46px;margin:0;color:#c9d1d9} .s{font-size:34px;color:#8b949e;margin-top:40px}`;
  const shield = '<svg width="120" height="120" viewBox="0 0 24 24" fill="none" stroke="#2bb5a0" stroke-width="1.6" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path d="m8.5 12 2.5 2.5 4.5-5"/></svg>';
  const html = {
    title: `<div>${shield}<h1>AgentWarden</h1><p>The security layer between AI agents and your computer</p></div>`,
    card2: `<div><p class="k" style="font-size:40px;margin-bottom:18px">Part 2</p><h1 style="font-size:92px">The sandbox</h1><p>built before the event</p></div>`,
    end: `<div>${shield}<h1 style="font-size:104px">AgentWarden</h1><p style="font-size:52px;color:#fff">github.com/Csabika-dev/agentwarden</p><p class="s">Try it yourself: run Demo.ps1</p></div>`,
  };
  const files = {};
  for (const [k, body] of Object.entries(html)) {
    await page.send('Page.navigate', { url: 'data:text/html;base64,' + Buffer.from(`<!doctype html><html><head><meta charset="utf-8"><style>${base}</style></head><body>${body}</body></html>`).toString('base64') });
    await sleep(700);
    files[k] = path.join(TMP, `card-${k}.png`);
    fs.writeFileSync(files[k], Buffer.from((await page.send('Page.captureScreenshot', { format: 'png' })).data, 'base64'));
  }
  await page.close();
  return files;
}

const ENC = ['-c:v', 'libx264', '-preset', 'medium', '-crf', '18', '-pix_fmt', 'yuv420p', '-r', String(FPS), '-an'];

async function assemble() {
  own(TMP);
  fs.mkdirSync(OUT, { recursive: true });
  const g = JSON.parse(fs.readFileSync(path.join(GUARD_DIR, 'capture', 'capture.json'), 'utf8'));
  const sb = JSON.parse(fs.readFileSync(path.join(SANDBOX_DIR, 'capture', 'capture.json'), 'utf8'));
  // Privacy: both recorders searched their screens for the Windows user name; a take where it
  // showed is not used.
  const leaks = [...(g.leaks || []), ...(sb.leaks || [])];
  if (leaks.length) throw new Error(`privacy check failed: the user name showed on screen ${leaks.length} time(s), first: ${leaks[0].text}`);
  const card = await cards();
  const timeline = []; // { id, start, len } in the final video
  const allCaps = [];  // { v, text } in the final video
  const segments = [];
  let clock = 0;
  const still = [];    // { name, v } moments for stills, in the final video
  const closeups = []; // { v0, v1, zoom } part 1's enlarged moments, in the final video

  // -- the title card
  const titleLen = Math.max(3.5, need('title'));
  ffmpeg(['-loop', '1', '-framerate', String(FPS), '-i', card.title, '-t', titleLen.toFixed(3), '-vf', `scale=${VW}:${VH},${COLOUR}`, ...ENC, 'seg0-title.mp4'], 'title');
  segments.push('seg0-title.mp4');
  timeline.push({ id: 'title', start: clock, len: titleLen }); clock += titleLen;

  // -- part 1
  {
    const m = g.marks;
    const deads = [];
    for (let i = 0; i < m.length; i++) if (m[i].type === 'dead') { const j = m.findIndex((x, k) => k > i && x.type === 'live'); deads.push([m[i].t, j > 0 ? m[j].t : m[i].t]); }
    // Long scrolls to a button and the way through pages to a result play faster (the factor
    // is the recorder's).
    for (let i = 0; i < m.length; i++) if (m[i].type === 'fast') { const j = m.findIndex((x, k) => k > i && x.type === 'normal'); const f = Number(m[i].value) || 2.5; if (j > 0) deads.push([m[i].t, m[j].t, d => d / f]); }
    const scenes = m.filter(x => x.type === 'scene');
    const endT = (m.find(x => x.type === 'end') || m.at(-1)).t;
    let pieces = [];
    const sceneStart = clock;
    for (let i = 0; i < scenes.length; i++) {
      const a = i === 0 ? Math.max(scenes[0].t - 0.3, g.frames.dash[0].t) : scenes[i].t, b = i + 1 < scenes.length ? scenes[i + 1].t : endT;
      // Where to hold a frame if the words need more time: the recorder's hold mark, else a still.
      const holdMark = m.find(x => x.type === 'hold' && x.t >= a && x.t < b);
      const stillMark = m.find(x => x.type === 'still' && x.t >= a && x.t < b);
      const holdAt = holdMark ? holdMark.t + 0.4 : stillMark ? stillMark.t + 1.0 : null;
      const p = cutScene(a, b, deads, { holdAt, minLen: need(scenes[i].value) });
      timeline.push({ id: scenes[i].value, start: clock + lenOf(pieces), len: lenOf(p) });
      pieces = pieces.concat(p);
    }
    const len1 = lenOf(pieces);
    for (const c of m.filter(x => x.type === 'caption')) allCaps.push({ v: sceneStart + videoAt(pieces, c.t), text: c.value });
    for (const s of m.filter(x => x.type === 'still')) still.push({ name: s.value, v: sceneStart + videoAt(pieces, s.t) + 0.9, part: 1 });
    const nd = frameList(g.frames.dash, pieces, path.join(TMP, 'p1-dash.txt'));
    frameList(g.frames.term, pieces, path.join(TMP, 'p1-term.txt'));
    const caps = allCaps.filter(c => c.v >= sceneStart).map(c => ({ v: c.v - sceneStart, text: c.text }));
    writeAss(path.join(TMP, 'p1.ass'), caps, len1);
    // Close-ups: from a zoom mark to the next unzoom, the dashboard shows that rectangle enlarged
    // (at most 2x, whole and centred), so its small text can be read in a small player too.
    const DW = 1280, DH = 960;
    const zooms = [];
    for (let i = 0; i < m.length; i++) {
      if (m[i].type !== 'zoom') continue;
      const j = m.findIndex((x, k) => k > i && (x.type === 'unzoom' || x.type === 'zoom'));
      const r = m[i].rect;
      const z = Math.max(1, Math.min(2, DW / (r.w + 48), DH / (r.h + 48)));
      const cw = DW / z, ch = DH / z;
      const cx = Math.min(Math.max(0, r.x + r.w / 2 - cw / 2), DW - cw), cy = Math.min(Math.max(0, r.y + r.h / 2 - ch / 2), DH - ch);
      const v0 = videoAt(pieces, m[i].t), v1 = videoAt(pieces, j > 0 ? m[j].t : endT);
      if (z > 1.05 && v1 - v0 > 0.3) zooms.push({ v0, v1, z, cw, ch, cx, cy });
    }
    for (const zm of zooms) closeups.push({ v0: sceneStart + zm.v0, v1: sceneStart + zm.v1, zoom: Number(zm.z.toFixed(2)) });
    const fr = n => (n / DW).toFixed(5), fy = n => (n / DH).toFixed(5);
    let f = `[0:v]fps=${FPS},setsar=1,split=${zooms.length + 1}[d0]${zooms.map((_, i) => `[s${i}]`).join('')};[d0]scale=${DW}:${DH}:flags=lanczos[b0]`;
    zooms.forEach((zm, i) => {
      f += `;[s${i}]crop=w=iw*${fr(zm.cw)}:h=ih*${fy(zm.ch)}:x=iw*${fr(zm.cx)}:y=ih*${fy(zm.cy)},scale=${DW}:${DH}:flags=lanczos,setsar=1[z${i}]`;
      f += `;[b${i}][z${i}]overlay=0:0:enable='between(t,${zm.v0.toFixed(3)},${zm.v1.toFixed(3)})'[b${i + 1}]`;
    });
    f += `;[1:v]fps=${FPS},scale=640:960,setsar=1[tm];[b${zooms.length}][tm]hstack=inputs=2,pad=${VW}:${VH}:0:${TOP}:color=0x0b0d10${burnIn('p1.ass')},${COLOUR}[v]`;
    ffmpeg(['-f', 'concat', '-safe', '0', '-i', 'p1-dash.txt', '-f', 'concat', '-safe', '0', '-i', 'p1-term.txt', '-filter_complex', f,
      '-map', '[v]', '-frames:v', String(nd), ...ENC, 'seg1-guard.mp4'], 'part 1');
    segments.push('seg1-guard.mp4');
    clock += nd / FPS;
  }

  // -- the part 2 card
  const card2Len = Math.max(2.5, need('card2'));
  ffmpeg(['-loop', '1', '-framerate', String(FPS), '-i', card.card2, '-t', card2Len.toFixed(3), '-vf', `scale=${VW}:${VH},${COLOUR}`, ...ENC, 'seg2-card.mp4'], 'card 2');
  segments.push('seg2-card.mp4');
  timeline.push({ id: 'card2', start: clock, len: card2Len }); clock += card2Len;

  // -- part 2
  {
    const at = k => (sb.marks.find(x => x.key === k) || {}).t;
    const endT = at('end') || sb.frames.at(-1).t;
    const keyTimes = sb.marks.map(x => x.t);
    // Dead time: everything more than a few seconds after the last thing that happened.
    const keepAfter = 3.2;
    const deads = [];
    let prev = at('start') - 0.8;
    for (const t of [...keyTimes.filter(t => t > prev).sort((x, y) => x - y), endT]) {
      if (t - prev > keepAfter + 0.5) deads.push([prev + keepAfter, t - 0.3]);
      prev = Math.max(prev, t);
    }
    // [scene, from, to, where a frame is held if the words need more time]
    const plan = [
      ['sandbox', at('start') - 0.8, at('s4'), null],
      ['network', at('s4'), at('s6'), at('decided') && at('decided') + 1.0],
      ['gateway', at('s6'), at('pause1'), at('redaction') && at('redaction') + 1.5],
      ['analyst', at('pause1'), at('audit'), at('pause1') + 2.0],
      ['audit', at('audit'), Math.min(endT, (at('verify') || at('audit')) + 6), at('verify') && at('verify') + 1.0],
    ].filter(([, a, b]) => a && b && b > a);
    let pieces = [];
    const sceneStart = clock;
    for (const [id, a, b, holdAt] of plan) {
      const p = cutScene(a, b, deads, { holdAt, minLen: need(id), keep: d => Math.min(d, 0.6 + 0.08 * d) });
      timeline.push({ id, start: clock + lenOf(pieces), len: lenOf(p) });
      pieces = pieces.concat(p);
    }
    const len2 = lenOf(pieces);
    const caps = SANDBOX_CAPTIONS.filter(([k]) => at(k)).map(([k, text]) => ({ v: videoAt(pieces, at(k)), text }));
    caps.sort((x, y) => x.v - y.v);
    for (let i = 1; i < caps.length; i++) caps[i].v = Math.max(caps[i].v, caps[i - 1].v + 1.8);
    for (const c of caps) allCaps.push({ v: sceneStart + c.v, text: c.text });
    for (const [k, name] of [['pause1', 'analyst'], ['ask', 'sandbox-ask']]) if (at(k)) still.push({ name, v: sceneStart + videoAt(pieces, at(k)) + 2.0, part: 2 });
    const n = frameList(sb.frames, pieces, path.join(TMP, 'p2.txt'));
    writeAss(path.join(TMP, 'p2.ass'), caps, len2);
    ffmpeg(['-f', 'concat', '-safe', '0', '-i', 'p2.txt', '-filter_complex',
      `[0:v]fps=${FPS},scale=${VW}:${VH - BAND},setsar=1,pad=${VW}:${VH}:0:${TOP}:color=0x0b0d10${burnIn('p2.ass')},${COLOUR}[v]`,
      '-map', '[v]', '-frames:v', String(n), ...ENC, 'seg3-sandbox.mp4'], 'part 2');
    segments.push('seg3-sandbox.mp4');
    clock += n / FPS;
  }

  // -- the end card
  const endLen = Math.max(4, need('end'));
  ffmpeg(['-loop', '1', '-framerate', String(FPS), '-i', card.end, '-t', endLen.toFixed(3), '-vf', `scale=${VW}:${VH},${COLOUR}`, ...ENC, 'seg4-end.mp4'], 'end card');
  segments.push('seg4-end.mp4');
  timeline.push({ id: 'end', start: clock, len: endLen }); clock += endLen;

  // -- one file
  fs.writeFileSync(path.join(TMP, 'segments.txt'), segments.map(s => `file '${s}'`).join('\n'));
  const mp4 = path.join(OUT, 'agentwarden-demo.mp4');
  ffmpeg(['-f', 'concat', '-safe', '0', '-i', 'segments.txt', '-c', 'copy', '-movflags', '+faststart', mp4], 'joining');
  log(`video: ${mp4} (${mmss(clock)}, ${clock.toFixed(1)} s)`);

  // -- the voiceover
  const scenes = timeline.map(s => ({ ...s, words: VO[s.id].split(/\s+/).length }));
  let md = `# AgentWarden demo: voiceover\n\nVideo: \`agentwarden-demo.mp4\`, ${mmss(clock)} (${clock.toFixed(1)} s), made by \`node demo/make-video.mjs\`.\n\n` +
    'Read slowly: about 2.3 words a second. Each scene is long enough for its words plus one second. Start each scene when its time comes; a short silence is fine.\n\n' +
    'In both parts the AI\'s choices are scripted so that the take is the same every time: in part 1 the real Claude Code talks to a scripted stand-in for the AI model; in part 2 the agent is a script. What AgentWarden does is real: the checks, the question, the copies, the refusals, the pauses and the records.\n\n' +
    '## Scenes\n\n| # | Time | On screen | Say |\n|---|---|---|---|\n';
  scenes.forEach((s, i) => { md += `| ${i + 1} | ${mmss(s.start)}–${mmss(s.start + s.len)} (${s.len.toFixed(1)} s; words need ${need(s.id).toFixed(1)} s) | ${SHOWN[s.id]} | ${VO[s.id]} |\n`; });
  md += '\n## Reading script\n\n' + scenes.map(s => `[${mmss(s.start)}] ${VO[s.id]}`).join('\n\n') + '\n' +
    (NO_CAPTIONS ? '' : '\n## On-screen captions\n\n' + allCaps.map(c => `- ${mmss(c.v)} ${c.text}`).join('\n') + '\n');
  fs.writeFileSync(path.join(OUT, 'VOICEOVER.md'), md);
  fs.writeFileSync(path.join(OUT, 'voiceover.srt'), scenes.map((s, i) => `${i + 1}\n${ts(s.start + 0.15)} --> ${ts(s.start + s.len - 0.1)}\n${VO[s.id]}\n`).join('\n'));
  fs.writeFileSync(path.join(OUT, 'timeline.json'), JSON.stringify({ length: clock, scenes, captions: NO_CAPTIONS ? [] : allCaps, stills: still, closeups }, null, 1));

  // -- stills: four moments, from the finished video; the hero GIF: the delete question
  const dir = path.join(OUT, 'stills');
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const pick = ['question', 'red', 'lockdown', 'analyst'];
  pick.forEach((name, i) => {
    const s = still.find(x => x.name === name);
    if (!s) return;
    ffmpeg(['-ss', s.v.toFixed(3), '-i', mp4, '-frames:v', '1', path.join(dir, `${i + 1}-${name}.png`)], `still ${name}`);
  });
  // The GIF: the dashboard only (the left 1280x960), from just before the close-up of the delete
  // question until after "Allow once", so its words can be read at 960 px.
  const q = still.find(x => x.name === 'question');
  if (q) {
    const z = closeups.find(c => c.v1 > q.v) || { v0: q.v };
    const from = Math.max(0, z.v0 - 0.8), gif = path.join(dir, 'hero.gif');
    for (const [fps, colors] of [[12, 160], [10, 128], [8, 96]]) {
      ffmpeg(['-ss', from.toFixed(3), '-t', '8', '-i', mp4, '-vf', `crop=1280:960:0:${TOP},fps=${fps},scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=${colors}:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4`, gif], 'hero.gif');
      if (fs.statSync(gif).size <= 5 * 1024 * 1024) break;
    }
  }
  return clock;
}

// ---------------------------------------------------------------- go
const t0 = Date.now();
if (!SKIP_GUARD || !SKIP_SANDBOX) build();
if (!SKIP_GUARD) { log('part 1: Guard mode with the real Claude Code'); await recordGuard(); }
if (!SKIP_SANDBOX) { log('part 2: the sandbox (Demo.ps1 -Autopilot)'); await recordSandbox(); }
log('cutting and joining');
const len = await assemble();
if (!flag('keep') && !flag('assemble-only')) {
  for (const d of [GUARD_DIR, SANDBOX_DIR, TMP]) if (fs.existsSync(path.join(d, MARK))) fs.rmSync(d, { recursive: true, force: true });
}
log(`done in ${((Date.now() - t0) / 1000).toFixed(0)} s: ${OUT} (video ${len.toFixed(1)} s)`);
