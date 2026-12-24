// Makes the pictures of the README from real runs, in one command:
//
//   node demo/make-pictures.mjs --bin <folder with the programs> --opinion gemma4:12b [--work C:\AWDemo\pictures] [--out docs\images]
//
// demo/record-guard.mjs records Guard mode with the real Claude Code (its AI is a script, see
// there); this script only picks moments out of its recordings:
//   guard-question.gif   a delete outside the project: the question, the answer, Undo
//   2-red.jpg            hidden instructions in a README: the light, and what the AI was told
//   3-lockdown.jpg       lockdown: the write is refused
//   4-second-opinion.jpg the AI obeys the hidden text, and a real local AI (Ollama, the model after
//                        --opinion) says what it thinks of that step. A recording of its own; left
//                        out without --opinion.
// Nothing is drawn into AgentWarden's page but the pointer. The line under the moving picture is
// added here, and so is Claude Code's output on the right: it is the text the program printed.
//
// Options: --port N (default 7961), --skip-record (use the recordings that are in --work already).
// Needs Windows, Node.js 22+, ffmpeg on PATH, Microsoft Edge and Claude Code, as the recorder does.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const BIN = path.resolve(arg('bin', path.join(root, 'bin')));
const WORK = path.resolve(arg('work', 'C:\\AWDemo\\pictures'));
const OUT = path.resolve(arg('out', path.join(root, 'docs', 'images')));
const PORT = Number(arg('port', 7961));
const OPINION = arg('opinion', '');
const FONT = 'C\\:/Windows/Fonts/segoeui.ttf';

function record(name, more = []) {
  const dir = path.join(WORK, name);
  if (!process.argv.includes('--skip-record')) {
    fs.mkdirSync(WORK, { recursive: true });
    const r = spawnSync(process.execPath, [path.join(root, 'demo', 'record-guard.mjs'), '--bin', BIN, '--demo', dir, '--port', String(PORT), '--debug-port', String(PORT + 1400), ...more], { stdio: 'inherit', windowsHide: true });
    if (r.status !== 0) throw new Error('the recording failed');
  }
  const t = JSON.parse(fs.readFileSync(path.join(dir, 'capture', 'capture.json'), 'utf8'));
  if (t.leaks.length) throw new Error(`the Windows user name shows in the recording: ${JSON.stringify(t.leaks[0])}`);
  return t;
}
const take = record('guard'), opinion = OPINION && record('opinion', ['--opinion', OPINION]);
const tmp = path.join(WORK, 'tmp');
fs.rmSync(tmp, { recursive: true, force: true });
fs.mkdirSync(tmp, { recursive: true });
fs.mkdirSync(OUT, { recursive: true });

const mark = (type, value, after = 0, from = take) => {
  const m = from.marks.find(x => x.type === type && (value === null || x.value === value) && x.t >= after);
  if (!m) throw new Error(`the recording has no ${type} ${value ?? ''}`);
  return m.t;
};
/** What a screen showed at that time: its newest frame until then. */
const at = (screen, t, from = take) => (from.frames[screen].filter(f => f.t <= t).at(-1) || from.frames[screen][0]).file;
function ffmpeg(args, what) {
  const r = spawnSync('ffmpeg', ['-y', '-loglevel', 'error', ...args], { cwd: tmp, encoding: 'utf8', windowsHide: true });
  if (r.status !== 0) throw new Error(`${what}: ${r.stderr}`);
}
const size = f => `${(fs.statSync(f).size / 1024).toFixed(0)} KB`;

// ---------------------------------------------------------------- the still pictures: the page, and Claude Code beside it
function still(name, t, from = take) {
  const file = path.join(OUT, name);
  ffmpeg(['-i', at('dash', t, from), '-i', at('term', t, from), '-filter_complex', '[0]scale=1200:900:flags=lanczos[a];[1]scale=600:900:flags=lanczos[b];[a][b]hstack', '-frames:v', '1', '-q:v', '3', file], name);
  console.log(`${name}: ${size(file)}`);
}
still('2-red.jpg', mark('still', 'red') + 0.9);
// The end of that scene, when Claude Code has said what became of its step.
still('3-lockdown.jpg', mark('caption', 'The write is refused') + 0.5);
if (opinion) {
  still('4-second-opinion.jpg', mark('still', 'opinion', 0, opinion) + 1.5, opinion);
  console.log(`   ${OPINION}: ${opinion.facts.opinion.detail.replace(/\n/g, ' / ')}`);
}

// ---------------------------------------------------------------- the moving picture
const asked = mark('still', 'question'), allowed = mark('fast', null, asked), undo = mark('scene', 'undo'), back = mark('still', 'undo'), list = mark('unzoom', null, back);
const files = take.facts.notes;
const PIECES = [
  { from: asked - 0.9, to: asked + 4.2, speed: 1, text: 'Claude Code wants to delete a folder. AgentWarden saves the files first and asks.' },
  { from: allowed - 1.4, to: allowed + 0.9, speed: 1, text: `You allow it, and the ${files} files are deleted.` },
  { from: undo, to: back - 0.2, speed: 1.7, text: 'Changed your mind? Undo.' },
  { from: back + 0.9, to: list - 0.1, speed: 0.8, text: `All ${files} files are back.` },
];
// Without the menu on the left, so that the words stay readable at the README's width.
const VIEW = { x: 264, y: 56, w: 1016, h: 762 }, W = 960, H = 720, BAND = 64;
const px = n => Math.round(n * take.size.dash.scale / 2) * 2;
const FPS = 10;
const shots = [];
for (const p of PIECES) {
  for (let t = p.from; t < p.to; t += p.speed / FPS) {
    const file = at('dash', t), last = shots.at(-1);
    if (last && last.file === file && last.text === p.text) last.n++;
    else shots.push({ file, text: p.text, n: 1 });
  }
}
const lines = [];
for (const [i, s] of shots.entries()) {
  const f = path.join(tmp, `s${String(i).padStart(4, '0')}.png`);
  const words = s.text.replace(/'/g, '’').replace(/:/g, '\\:').replace(/,/g, '\\,');
  ffmpeg(['-i', s.file, '-vf', `crop=${px(VIEW.w)}:${px(VIEW.h)}:${px(VIEW.x)}:${px(VIEW.y)},scale=${W}:${H}:flags=lanczos,pad=${W}:${H + BAND}:0:0:color=0x0b0d10,drawtext=fontfile='${FONT}':text='${words}':fontcolor=white:fontsize=25:x=(w-text_w)/2:y=${H}+(${BAND}-text_h)/2`, '-frames:v', '1', f], 'a frame');
  lines.push(`file '${path.basename(f)}'`, `duration ${(s.n / FPS).toFixed(3)}`);
}
// The last picture has to be named twice, or its time is lost.
lines.push(lines.at(-2));
fs.writeFileSync(path.join(tmp, 'list.txt'), lines.join('\n') + '\n');
const gif = path.join(OUT, 'guard-question.gif');
for (const colors of [200, 128, 80]) {
  ffmpeg(['-f', 'concat', '-safe', '0', '-i', 'list.txt', '-vf', `fps=${FPS},split[a][b];[a]palettegen=max_colors=${colors}:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle`, gif], 'the moving picture');
  if (fs.statSync(gif).size <= 4 * 1024 * 1024) break;
}
console.log(`guard-question.gif: ${size(gif)}, ${shots.length} pictures, ${(shots.reduce((n, s) => n + s.n, 0) / FPS).toFixed(1)} s`);
fs.rmSync(tmp, { recursive: true, force: true });
