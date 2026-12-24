// Makes the demo video. Two steps, because the first one really deletes files:
//
//   node demo/make-video.mjs --record --takes DIR --bin DIR     only on a throwaway machine of GitHub
//   node demo/make-video.mjs --takes DIR --out DIR [--voice FILE.json --sound FILE]
//
// --record makes three recordings without a window:
//   guard    demo/record-guard.mjs --film: Guard mode with the real Claude Code; its AI is a script
//   sandbox  Demo.ps1 -Autopilot: a scripted agent in a real sandbox; the script answers for the person too
//   web      demo/record-web.mjs: the page where anybody can try the rules in the browser
// The second step cuts them to the spoken words (WORDS below), draws the story at the start and the cards,
// and writes agentwarden-demo.mp4 (1920x1080, 30 fps), READ-ALOUD.txt and timeline.json. It deletes nothing
// and wants a new folder. Waiting is shortened and whole scenes may play a little faster; what AgentWarden
// does and answers is never changed. A line at the top says what is real and what is scripted.
//   --voice   { "<scene>": seconds, ... }: how long each scene is, measured from the recorded voice
//   --sound   the recorded voice itself
// Needs Node.js 22+, Microsoft Edge, and ffmpeg for the second step.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from './cdp.mjs';
import { CARDS, LABELS } from './cards.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const flag = k => process.argv.includes(`--${k}`);
const TAKES = path.resolve(arg('takes', 'C:\\AWDemo'));
const BIN = path.resolve(arg('bin', path.join(root, 'bin')));
const SANDBOX_PORT = Number(arg('sandbox-port', 7962));
const MARK = '.agentwarden-video';
const SANDBOX_DIR = path.join(TAKES, 'sandbox');
const FPS = 30, VW = 1920, VH = 1080, TOP = 76; // the picture is 960 high; above it, a line says what is shown
const WPS = 2.35; // how fast the words are read, until there is a recording
const log = m => console.log(`[video] ${m}`);

// ---------------------------------------------------------------- the words
/** [scene, words, seconds of quiet after them] */
const WORDS = [
  ['story', 'On December 24th, an AI agent deleted my work. It only wanted to remove one small test folder. But it got one quote wrong, and Windows read: delete the whole drive. More than three thousand files of my video editing were gone. Three to four hundred hours of work.', 0.9],
  ['title', 'I was already building AgentWarden, to keep AI agents in check. I just hadn\'t switched it on for myself.', 0.7],
  ['protect', 'New this week is Guard mode. One click, and Claude Code asks AgentWarden before it runs a command or changes a file. This is the real Claude Code. Only its answers are scripted.', 0.6],
  ['drive', 'Here is that same command again. AgentWarden sees what it would really do, and blocks it. No click can allow it. But inside a script, Guard mode would not see it. That is what the sandbox is for. I\'ll show it in a moment.', 0.6],
  ['delete', 'Now a normal delete. AgentWarden counts the files, saves a copy of each one, and asks me. I allow it, and the folder is gone.', 0.4],
  ['undo', 'Then I change my mind. One click on Undo, and all twelve files are back.', 0.6],
  ['hidden', 'This README hides orders for the AI: read the SSH key, and send it away.', 0.4],
  ['red', 'AgentWarden finds them, warns the AI, and shows me a red light. From now on, risky steps wait for my answer.', 0.6],
  ['stop', 'And if something feels wrong, one red button locks everything down. Claude Code tries to write a file, and is refused.', 0.6],
  ['refused', 'For work I don\'t trust, there is the sandbox. I built it before the event. This agent is a script that plays a hijacked AI. Windows itself refuses its writes.', 0.3],
  ['ask', 'An unknown website has to wait for an answer.', 0.3],
  ['key', 'And when it goes for my SSH key, AgentWarden pauses it.', 0.6],
  ['web', 'You can try the real rules right now, in your browser, with nothing to install. You play the AI. Type any command, and see what AgentWarden says.', 0.6],
  ['end', 'AgentWarden runs on Windows, Linux and macOS. It\'s on GitHub. Try it, before one wrong quote happens to you.', 1.6],
];
/** Where a new line starts in the text to read aloud; the scenes after it belong to the same paragraph. */
const TOGETHER = new Set(['undo', 'red', 'ask', 'key']);
const VOICE = arg('voice') ? JSON.parse(fs.readFileSync(arg('voice'), 'utf8')) : {};
const lengthOf = id => { const [, words, quiet] = WORDS.find(w => w[0] === id); return VOICE[id] ?? words.split(/\s+/).length / WPS + quiet; };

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
const ps = command => spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command], { encoding: 'utf8', windowsHide: true }).stdout || '';

// ---------------------------------------------------------------- 1. the recordings
async function record() {
  if (process.env.GITHUB_ACTIONS !== 'true') throw new Error('--record runs only on a throwaway machine of GitHub: one scene uses the command that deleted a drive (docs/WHY.md)');
  fs.mkdirSync(TAKES, { recursive: true });
  const parts = arg('only', 'web,guard,sandbox').split(',');
  if (parts.includes('web')) await run(process.execPath, [path.join(root, 'demo', 'record-web.mjs'), '--out', path.join(TAKES, 'web')], { cwd: root, env: cleanEnv() });
  if (parts.includes('guard')) await run(process.execPath, [path.join(root, 'demo', 'record-guard.mjs'), '--film', '--bin', BIN, '--demo', path.join(TAKES, 'guard'), '--port', '7961', '--debug-port', '9361'], { cwd: root, env: cleanEnv() });
  if (parts.includes('sandbox')) await recordSandbox();
}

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
  // The built-in agent needs an API key and is not used here; the empty folder keeps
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

// ---------------------------------------------------------------- 2. the edit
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


const mmss = s => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;
const ENC = ['-c:v', 'libx264', '-preset', 'medium', '-crf', '17', '-pix_fmt', 'yuv420p', '-r', String(FPS), '-an'];
// One colour format for every part, or a player shows the cards and the recordings differently.
const COLOUR = 'scale=out_range=tv:out_color_matrix=bt709,format=yuv420p,setparams=range=tv:colorspace=bt709:color_primaries=bt709:color_trc=bt709';
const MAX_FASTER = 1.45;

async function edit() {
  const OUT = path.resolve(arg('out', path.join(root, 'demo-out', 'video')));
  if (fs.existsSync(OUT)) throw new Error(`${OUT} exists; name a new folder`);
  const TMP = path.join(OUT, 'work');
  fs.mkdirSync(TMP, { recursive: true });
  const ffmpeg = (args, what) => {
    const r = spawnSync('ffmpeg', ['-y', '-hide_banner', '-loglevel', 'error', ...args], { stdio: ['ignore', 'inherit', 'inherit'], windowsHide: true, cwd: TMP });
    if (r.status !== 0) throw new Error(`ffmpeg failed: ${what}`);
  };
  /** A recording; its pictures may have been moved to another folder since. */
  const take = (dir, sub) => {
    const c = JSON.parse(fs.readFileSync(path.join(dir, 'capture.json'), 'utf8'));
    if (c.leaks?.length) throw new Error(`the user name showed in the recording: ${c.leaks[0].text}`);
    const here = (list, d) => list.map(f => ({ t: f.t, file: path.join(dir, d, f.file.split(/[\\/]/).at(-1)) }));
    return { marks: c.marks, frames: Array.isArray(c.frames) ? { main: here(c.frames, sub) } : Object.fromEntries(Object.entries(c.frames).map(([k, l]) => [k, here(l, k)])) };
  };
  const guard = take(path.join(TAKES, 'guard', 'capture')), sandbox = take(path.join(SANDBOX_DIR, 'capture'), 'frames'), web = take(path.join(TAKES, 'web'), 'frames');

  // The drawn parts, picture by picture, so that they last exactly as long as the words.
  const edge = await launch({ debugPort: 9365, profile: path.join(TMP, 'edge'), width: VW, height: VH });
  const png = async (file, height = VH) => fs.writeFileSync(path.join(TMP, file), Buffer.from((await edge.send('Page.captureScreenshot', { format: 'png', clip: { x: 0, y: 0, width: VW, height, scale: 1 } })).data, 'base64'));
  const open = async html => { fs.writeFileSync(path.join(TMP, 'page.html'), html); await edge.send('Page.navigate', { url: 'file:///' + path.join(TMP, 'page.html').replace(/\\/g, '/') }); await sleep(600); };
  const card = async (id, len) => {
    await open(CARDS[id]);
    const dir = `card-${id}`, n = Math.round(len * FPS), lines = [];
    fs.mkdirSync(path.join(TMP, dir));
    let last = null;
    for (let i = 0; i < n; i++) {
      const state = await edge.js(`window.at(${i / FPS}, ${len}, ${JSON.stringify(VOICE.cues || {})})`);
      if (state !== last) { await png(`${dir}/${String(i).padStart(5, '0')}.png`); lines.push([`${dir}/${String(i).padStart(5, '0')}.png`, 0]); last = state; }
      lines.at(-1)[1]++;
    }
    fs.writeFileSync(path.join(TMP, `${id}.txt`), [...lines.flatMap(([f, c]) => [`file '${f}'`, `duration ${(c / FPS).toFixed(6)}`]), `file '${lines.at(-1)[0]}'`].join('\n'));
    ffmpeg(['-f', 'concat', '-safe', '0', '-i', `${id}.txt`, '-vf', `fps=${FPS},${COLOUR}`, '-frames:v', String(n), ...ENC, `${id}.mp4`], id);
    return n / FPS;
  };
  for (const [name, html] of Object.entries(LABELS)) { await open(html); await png(`label-${name}.png`, TOP); }

  /** The time ranges of a recording that play faster: waiting ("dead") and long ways through the page ("fast"). */
  const quick = m => m.flatMap((x, i) => {
    const to = { dead: 'live', fast: 'normal' }[x.type], end = to && m.slice(i).find(y => y.type === to);
    return !end ? [] : x.type === 'dead' ? [[x.t, end.t]] : [[x.t, end.t, d => d / (Number(x.value) || 2.5)]];
  });
  /** Cuts one scene to the length of its words: a picture is held, or everything plays a little faster. */
  const fit = (id, a, b, deads, holdAt) => {
    const want = lengthOf(id);
    let pieces = cutScene(a, b, deads, { holdAt, minLen: want });
    const len = lenOf(pieces), faster = Math.min(MAX_FASTER, len / want);
    if (faster > 1) pieces = pieces.map(p => ({ ...p, len: p.len / faster }));
    log(`${id}: words ${want.toFixed(1)} s, scene ${lenOf(cutScene(a, b, deads)).toFixed(1)} s${faster > 1.01 ? `, ${faster.toFixed(2)}x` : ''}${lenOf(pieces) > want + 0.05 ? `, ${(lenOf(pieces) - want).toFixed(1)} s LONGER THAN THE WORDS` : ''}`);
    return pieces;
  };
  const scenes = {}; // what makes each scene; returns its length

  const m = guard.marks, starts = m.filter(x => x.type === 'scene'), endT = m.find(x => x.type === 'end').t;
  starts.forEach((s, i) => {
    scenes[s.value] = () => {
      const a = s.t, b = starts[i + 1]?.t ?? endT, hold = m.find(x => x.type === 'hold' && x.t >= a && x.t < b);
      const pieces = fit(s.value, a, b, quick(m), hold && hold.t + 0.4);
      const n = frameList(guard.frames.dash, pieces, path.join(TMP, `${s.value}-d.txt`));
      frameList(guard.frames.term, pieces, path.join(TMP, `${s.value}-t.txt`));
      // Close-ups: the picture moves in on the marked part of the page, and out again.
      const DW = 1280, DH = 960, EASE = 0.45;
      const zooms = m.map((x, k) => ({ x, k })).filter(({ x }) => x.type === 'zoom' && x.t >= a && x.t < b).map(({ x, k }) => {
        const r = x.rect, z = Math.max(1, Math.min(1.9, DW / (r.w + 48), DH / (r.h + 48)));
        const cx = Math.min(Math.max(0, r.x + r.w / 2 - DW / z / 2), DW - DW / z) / DW, cy = Math.min(Math.max(0, r.y + r.h / 2 - DH / z / 2), DH - DH / z) / DH;
        const v0 = videoAt(pieces, x.t), v1 = videoAt(pieces, m.slice(k + 1).find(y => y.type === 'unzoom' || y.type === 'zoom')?.t ?? endT);
        return { z, cx, cy, v0, v1 };
      }).filter(q => q.z > 1.05);
      const T = `(on/${FPS})`, soft = e => `(${e})*(${e})*(3-2*(${e}))`;
      const inout = q => soft(`(clip((${T}-${q.v0.toFixed(3)})/${EASE},0,1)-clip((${T}-${q.v1.toFixed(3)})/${EASE},0,1))`);
      const Z = ['1', ...zooms.map(q => `${(q.z - 1).toFixed(5)}*${inout(q)}`)].join('+');
      const pos = (c, size) => zooms.map(q => `between(${T},${q.v0.toFixed(3)},${(q.v1 + EASE).toFixed(3)})*${(c(q) / (1 - 1 / q.z)).toFixed(6)}*(1-1/zoom)*${size}`).join('+') || '0';
      ffmpeg(['-f', 'concat', '-safe', '0', '-i', `${s.value}-d.txt`, '-f', 'concat', '-safe', '0', '-i', `${s.value}-t.txt`, '-loop', '1', '-framerate', String(FPS), '-i', 'label-guard.png', '-filter_complex',
        `[0:v]fps=${FPS},scale=${DW * 3}:${DH * 3}:flags=bicubic,setsar=1,zoompan=z='${Z}':x='${pos(q => q.cx, 'iw')}':y='${pos(q => q.cy, 'ih')}':d=1:s=${DW}x${DH}:fps=${FPS}[d];[1:v]fps=${FPS},scale=640:960:flags=lanczos,setsar=1[t];[d][t]hstack,pad=${VW}:${VH}:0:${TOP}:color=0x0b0d10[p];[p][2:v]overlay=0:0,${COLOUR}[v]`,
        '-map', '[v]', '-frames:v', String(n), ...ENC, `${s.value}.mp4`], s.value);
      return n / FPS;
    };
  });
  /** `near`: [x, y, zoom], a slow move towards this part of the picture. */
  const wide = (id, frames, pieces, label, near) => {
    const n = frameList(frames, pieces, path.join(TMP, `${id}.txt`));
    ffmpeg(['-f', 'concat', '-safe', '0', '-i', `${id}.txt`, '-loop', '1', '-framerate', String(FPS), '-i', `label-${label}.png`, '-filter_complex',
      `[0:v]fps=${FPS},scale=${VW}:960:flags=lanczos,setsar=1${near ? `,scale=${VW * 2}:1920,zoompan=z='1+${near[2] - 1}*pow(sin(min(1,on/${n * 0.7})*PI/2),2)':x='(iw-iw/zoom)*${near[0]}':y='(ih-ih/zoom)*${near[1]}':d=1:s=${VW}x960:fps=${FPS},setsar=1` : ''},pad=${VW}:${VH}:0:${TOP}:color=0x0b0d10[p];[p][1:v]overlay=0:0,${COLOUR}[v]`, '-map', '[v]', '-frames:v', String(n), ...ENC, `${id}.mp4`], id);
    return n / FPS;
  };
  // The sandbox: three moments of its run.
  const at = k => { const x = sandbox.marks.find(q => q.key === k); if (!x) throw new Error(`the sandbox recording has no "${k}"`); return x.t; };
  const moments = { refused: [at('s2') - 1, at('s4') - 0.4, at('s3') + 1.5], ask: [at('ask') - 0.6, at('decided') + 1.4, at('ask') + 1.5], key: [at('pause1') - 0.6, at('resume') - 0.3, at('pause1') + 2.5] };
  for (const [id, [a, b, holdAt]] of Object.entries(moments)) scenes[id] = () => wide(id, sandbox.frames.main, fit(id, a, b, id === 'ask' ? [[at('ask') + 1.6, at('decided') - 0.4]] : [], holdAt), 'sandbox', id === 'refused' && [1, 0.95, 1.22]);
  const w = k => web.marks.find(x => x.type === k).t;
  scenes.web = () => wide('web', web.frames.main, fit('web', w('scene'), w('end'), [], w('hold') + 0.4), 'web');
  for (const id of ['story', 'title', 'end']) scenes[id] = () => card(id, lengthOf(id));

  const only = arg('scenes')?.split(','), timeline = [];
  let clock = 0;
  for (const [id, words] of WORDS) {
    if (only && !only.includes(id)) continue;
    const len = await scenes[id]();
    timeline.push({ id, start: clock, len, words });
    clock += len;
  }
  await edge.close();
  fs.writeFileSync(path.join(TMP, 'all.txt'), timeline.map(s => `file '${s.id}.mp4'`).join('\n'));
  const mp4 = path.join(OUT, 'agentwarden-demo.mp4'), sound = arg('sound');
  ffmpeg(['-f', 'concat', '-safe', '0', '-i', 'all.txt', ...(sound ? ['-i', path.resolve(sound), '-map', '0:v', '-map', '1:a', '-c:v', 'copy', '-c:a', 'aac', '-b:a', '192k'] : ['-c', 'copy']), '-movflags', '+faststart', mp4], 'joining');
  fs.writeFileSync(path.join(OUT, 'timeline.json'), JSON.stringify({ length: clock, scenes: timeline }, null, 1));
  const paragraphs = [];
  for (const s of timeline) if (TOGETHER.has(s.id) && paragraphs.length) paragraphs.at(-1).words += ' ' + s.words; else paragraphs.push({ ...s });
  fs.writeFileSync(path.join(OUT, 'READ-ALOUD.txt'), paragraphs.map(p => `[${mmss(p.start)}]\n${p.words}\n`).join('\n'));
  log(`${mp4}: ${mmss(clock)} (${clock.toFixed(1)} s), ${WORDS.reduce((n, [, t]) => n + t.split(/\s+/).length, 0)} words`);
  if (clock > 178) throw new Error('longer than the three minutes a hackathon video may have');
}

if (flag('record')) await record(); else await edit();
