// Builds "Try AgentWarden in your browser" (demo/site): a folder of plain files that works from
// any web server and any sub-folder, with nothing loaded from anywhere else.
//
//   node demo/build-site.mjs <out folder> [--wasm <file>] [--static <folder>]
//
// --wasm    an engine that is already built (without it, cargo builds crates/warden-try; that
//           needs `rustup target add wasm32-wasip1` once)
// --static  another copy of the dashboard's files than crates/wardend/static
//
// The dashboard is copied from the program's own files, so the page always shows the real one.
// If those files no longer look the way this script expects, it stops and says what changed.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const option = name => { const i = args.indexOf(name); return i < 0 ? null : args.splice(i, 2)[1]; };
const fail = why => { console.error(`build-site: ${why}`); process.exit(1); };
const wasm = option('--wasm'), STATIC = option('--static') || path.join(ROOT, 'crates', 'wardend', 'static');
const out = args[0];
if (!out || out.startsWith('--')) fail('say where to put the site: node demo/build-site.mjs <out folder> [--wasm <file>]');

/** The engine: AgentWarden's rules, compiled for the browser. */
function engine() {
  if (wasm) return fs.readFileSync(wasm);
  const target = process.env.CARGO_TARGET_DIR || path.join(ROOT, 'target');
  const r = spawnSync('cargo', ['build', '-p', 'warden-try', '--target', 'wasm32-wasip1', '--profile', 'try', '--locked'], { cwd: ROOT, stdio: 'inherit', windowsHide: true, env: { ...process.env, CARGO_TARGET_DIR: target } });
  if (r.error || r.status !== 0) fail(`the engine could not be built (${r.error ? r.error.message : `cargo ended with ${r.status}`}). It needs Rust and "rustup target add wasm32-wasip1".`);
  return fs.readFileSync(path.join(target, 'wasm32-wasip1', 'try', 'warden_try.wasm'));
}

/** The text between the first `{` after `start` and the `}` that closes it. */
function block(css, start) {
  const from = css.indexOf(start);
  if (from < 0) fail(`the dashboard's colours were not found: index.html has no "${start}"`);
  let depth = 0;
  for (let i = css.indexOf('{', from); i < css.length; i++) {
    if (css[i] === '{') depth++;
    if (css[i] === '}' && --depth === 0) return css.slice(from, i + 1);
  }
  return fail(`"${start}" in index.html never ends`);
}

const read = file => fs.readFileSync(path.join(STATIC, file), 'utf8').replaceAll('\r\n', '\n');
const html = read('index.html');
const scripts = [...html.matchAll(/<script src="\/ui\/([a-z0-9-]+)\.js"><\/script>/g)].map(m => m[1]);
const ui = Object.fromEntries(scripts.map(name => [name, fs.existsSync(path.join(STATIC, `ui-${name}.js`)) ? read(`ui-${name}.js`) : fail(`index.html loads /ui/${name}.js, but there is no ui-${name}.js`)]));
const all = [html, ...Object.values(ui)].join('\n');

// What pretend.js relies on: the dashboard talks to the service in two places only, and loads
// nothing but its own files.
const expect = (what, found, n) => { if (found !== n) fail(`the dashboard has ${found} ${what} instead of ${n}. Look at demo/site/pretend.js before you change this number.`); };
expect('calls of fetch()', (all.match(/(?<![\w.$])fetch\(/g) || []).length, 1);
expect('event streams', (all.match(/new EventSource\(/g) || []).length, 1);
expect('other ways to reach a server', (all.match(/XMLHttpRequest|sendBeacon|new WebSocket|new Worker|(?<![\w.$])import\(/g) || []).length, 0);
expect('addresses of other sites', (all.match(/https?:\/\/(?!www\.w3\.org\/2000\/svg)[a-z0-9]/g) || []).length, 0);
expect('scripts from elsewhere', (html.match(/<script[^>]*\bsrc=/g) || []).length, scripts.length);
if (scripts.length < 10 || !('guard' in ui)) fail(`only ${scripts.length} scripts were found in index.html`);
for (const id of ['stopAll', 'approvals', 'toasts', 'content']) if (!html.includes(`id="${id}"`)) fail(`index.html has no element with the id "${id}" any more`);

const CSP = "default-src 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'";
const HEAD = `<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="${CSP}">`;
const FIRST = '<script>\n';
if (html.split('<meta charset="utf-8">').length !== 2 || !html.includes(FIRST) || html.indexOf(FIRST) > html.indexOf('<script src=')) fail('the head or the first script of index.html looks different');
const app = html.replace('<meta charset="utf-8">', HEAD)
  .replace(FIRST, () => `<script src="computer.js"></script>\n<script src="pretend.js"></script>\n${FIRST}`)
  .replaceAll('<script src="/ui/', '<script src="ui/');

const site = path.join(ROOT, 'demo', 'site');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(path.join(out, 'app', 'ui'), { recursive: true });
const put = (file, content) => fs.writeFileSync(path.join(out, file), content);
const bytes = engine();
if (bytes.readUInt32LE(0) !== 0x6d736100) fail('the engine is not a WebAssembly file');
put('app/engine.wasm.gz', zlib.gzipSync(bytes, { level: 9 }));
put('app/index.html', app);
for (const [name, text] of Object.entries(ui)) put(`app/ui/${name}.js`, text);
for (const f of ['computer.js', 'pretend.js', 'recorded.json']) fs.copyFileSync(path.join(site, f), path.join(out, 'app', f));
for (const f of ['index.html', 'site.css', 'site.js', 'stories.js', 'card.jpg']) if (fs.existsSync(path.join(site, f))) fs.copyFileSync(path.join(site, f), path.join(out, f));
// The page around the dashboard uses the dashboard's own colours, type and corners.
put('tokens.css', `/* From the dashboard (crates/wardend/static/index.html), by demo/build-site.mjs. */\n${block(html, ':root {')}\n${block(html, '@media (prefers-color-scheme: light) {')}\n`);
// GitHub Pages: publish the files as they are.
put('.nojekyll', '');

const size = dir => fs.readdirSync(dir, { withFileTypes: true }).reduce((n, e) => n + (e.isDirectory() ? size(path.join(dir, e.name)) : fs.statSync(path.join(dir, e.name)).size), 0);
const kb = n => `${Math.round(n / 1024)} KB`;
console.log(`${out}: ${kb(size(out))} (engine ${kb(bytes.length)}, ${kb(fs.statSync(path.join(out, 'app', 'engine.wasm.gz')).size)} compressed; ${scripts.length} dashboard scripts)`);
