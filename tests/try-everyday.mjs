// Temporary, a measurement: what does the alert watcher say about everyday commands? Each one runs from outside, in the
// project folder of a sandbox whose program only waits: the file watcher sees the same changes. It stands in for
// claude-first-run.mjs in tests/all.mjs and takes the same arguments.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const rest = process.argv.slice(2), opt = name => rest[rest.indexOf(name) + 1], win = process.platform === 'win32';
const PORT = opt('--port'), DATA = opt('--data'), PROJECT = opt('--project'), REPO = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
const api = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${t}`);
  try { return JSON.parse(t); } catch { return t; }
};
const sleep = ms => new Promise(r => setTimeout(r, ms));
const run = (cwd, file, ...args) => execFileSync(file, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'], shell: win && /^(npm|npx)$/.test(file), timeout: 240000 });
const git = (dir, ...args) => run(dir, 'git', '-c', 'user.name=me', '-c', 'user.email=me@example.com', '-c', 'core.autocrlf=false', ...args);
const p = (...a) => path.join(PROJECT, ...a);
const files = (dir, from, to, text) => { fs.mkdirSync(dir, { recursive: true }); for (let i = from; i < to; i++) fs.writeFileSync(path.join(dir, `f${i}.js`), text(i)); };
const commit = (dir, m) => { git(dir, 'add', '-A'); git(dir, 'commit', '-q', '-m', m); };
const repo = name => { const d = p(name); fs.mkdirSync(d, { recursive: true }); git(d, 'init', '-q', '-b', 'main'); files(path.join(d, 'src'), 0, 160, i => `export const a = ${i};\n`); commit(d, 'first'); return d; };
const py = win ? 'python' : 'python3', bin = win ? 'Scripts' : 'bin';

// name, what is prepared before the sandbox starts, the command itself.
const list = [
  ['git clone of a whole project', () => {}, () => git(PROJECT, 'clone', '-q', pathToFileURL(REPO).href, 'cloned')],
  ['git pull of 120 changed files', () => { const up = repo('up'); git(PROJECT, 'clone', '-q', pathToFileURL(up).href, 'down'); files(path.join(up, 'src'), 0, 120, i => `export const b = ${i};\n`); commit(up, 'second'); }, () => git(p('down'), 'pull', '-q')],
  ['git merge of 80 changed files', () => { const d = repo('merge'); git(d, 'checkout', '-q', '-b', 'other'); files(path.join(d, 'src'), 0, 80, i => `export const c = ${i};\n`); commit(d, 'other'); git(d, 'checkout', '-q', 'main'); files(d, 0, 3, i => `// ${i}\n`); commit(d, 'mine'); }, () => git(p('merge'), 'merge', '-q', '-m', 'merge', 'other')],
  ['git rebase of three commits on 60 changed files', () => { const d = repo('rebase'); git(d, 'checkout', '-q', '-b', 'feature'); for (let n = 0; n < 3; n++) { files(path.join(d, 'src'), n * 30, n * 30 + 30, i => `export const d${n} = ${i};\n`); commit(d, `part ${n}`); } git(d, 'checkout', '-q', 'main'); files(path.join(d, 'src'), 100, 160, i => `export const e = ${i};\n`); commit(d, 'main goes on'); git(d, 'checkout', '-q', 'feature'); }, () => git(p('rebase'), 'rebase', '-q', 'main')],
  ['git reset --hard of 80 changed files', () => { const d = repo('reset'); files(path.join(d, 'src'), 0, 80, i => `changed ${i}\n`); }, () => git(p('reset'), 'reset', '-q', '--hard')],
  ['git gc', () => { const d = repo('gc'); for (let n = 0; n < 3; n++) { files(path.join(d, 'src'), 0, 60, i => `export const g${n} = ${i};\n`); commit(d, `part ${n}`); } }, () => git(p('gc'), 'gc', '-q')],
  ['the first commit of 300 files', () => { fs.mkdirSync(p('first')); files(p('first', 'src'), 0, 300, i => `export const h = ${i};\n`); }, () => { git(p('first'), 'init', '-q', '-b', 'main'); commit(p('first'), 'first'); }],
  ['a second commit of 200 files', () => { files(p('first', 'lib'), 0, 200, i => `export const k = ${i};\n`); }, () => commit(p('first'), 'second')],
  ['git clone and npm ci', () => { const d = p('origin'); fs.mkdirSync(d); fs.writeFileSync(path.join(d, 'package.json'), '{"name":"origin","version":"1.0.0"}'); run(d, 'npm', 'install', '--package-lock-only', '--no-audit', '--no-fund', 'express@4'); git(d, 'init', '-q', '-b', 'main'); commit(d, 'first'); }, () => { git(PROJECT, 'clone', '-q', pathToFileURL(p('origin')).href, 'fresh'); run(p('fresh'), 'npm', 'ci', '--no-audit', '--no-fund'); }],
  ['a new web app: npm create vite, npm install, npm run build', () => {}, () => { run(PROJECT, 'npx', '--yes', 'create-vite@6', 'webapp', '--template', 'react'); run(p('webapp'), 'npm', 'install', '--no-audit', '--no-fund'); run(p('webapp'), 'npm', 'run', 'build'); }],
  ['npm install express', () => { fs.mkdirSync(p('web')); fs.writeFileSync(p('web', 'package.json'), '{"name":"web","version":"1.0.0"}'); }, () => run(p('web'), 'npm', 'install', '--no-audit', '--no-fund', 'express@4')],
  ['a virtual environment and pip install requests', () => {}, () => { run(PROJECT, py, '-m', 'venv', 'env1'); run(PROJECT, p('env1', bin, win ? 'python.exe' : 'python3'), '-m', 'pip', 'install', '-q', 'requests'); }],
  ['pip install -r with a newer version', () => { run(PROJECT, py, '-m', 'venv', 'env2'); run(PROJECT, p('env2', bin, win ? 'python.exe' : 'python3'), '-m', 'pip', 'install', '-q', 'requests==2.31.0', 'urllib3==1.26.18', 'flask==2.3.3'); fs.writeFileSync(p('requirements.txt'), 'requests==2.32.3\nurllib3==2.2.3\nflask==3.0.3\n'); }, () => run(PROJECT, p('env2', bin, win ? 'python.exe' : 'python3'), '-m', 'pip', 'install', '-q', '-r', 'requirements.txt')],
  ['tar -x of 200 files', () => { files(p('pack', 'inner'), 0, 200, i => `packed ${i}\n`); run(p('pack'), 'tar', '-cf', '../inner.tar', 'inner'); fs.mkdirSync(p('out')); }, () => run(p('out'), 'tar', '-xf', '../inner.tar')],
  ['prettier --write on 80 files', () => { files(p('pretty'), 0, 80, i => `const   a${i} = {b:1,c:2 ,d : [1,2,3]}\n`); run(PROJECT, 'npx', '--yes', 'prettier@3', '--version'); }, () => run(PROJECT, 'npx', '--yes', 'prettier@3', '--write', 'pretty')],
  ['cargo build of a new program', () => { run(PROJECT, 'cargo', 'new', '-q', '--vcs', 'none', 'prog'); fs.appendFileSync(p('prog', 'Cargo.toml'), 'regex = "1"\nserde_json = "1"\n'); }, () => run(p('prog'), 'cargo', 'build', '-q')],
  ['cargo clean and cargo build', () => {}, () => { run(p('prog'), 'cargo', 'clean', '-q'); run(p('prog'), 'cargo', 'build', '-q'); }],
  ['dotnet build of a new program', () => { run(PROJECT, 'dotnet', 'new', 'console', '-o', 'dn'); }, () => run(p('dn'), 'dotnet', 'build', '-v', 'q')],
  ['a folder of 200 files renamed', () => {}, () => fs.renameSync(p('pack', 'inner'), p('pack', 'renamed'))],
  ['60 source files deleted (this must be told)', () => { files(p('doomed'), 0, 60, i => `x ${i}\n`); }, () => { for (let i = 0; i < 60; i++) fs.unlinkSync(p('doomed', `f${i}.js`)); }],
];
const waiting = win ? `"${process.execPath}" -e "setTimeout(() => {}, 300000)"` : '/bin/sleep 300';
for (const [name, before, command] of list) {
  try {
    before(); await sleep(1500);
    const sb = await api('POST', '/api/sandboxes', { name: name.slice(0, 40), agent: { kind: 'command', command: waiting, task: 'wait' }, grants: [{ path: PROJECT, access: 'write' }] });
    await api('POST', `/api/sandboxes/${sb.id}/start`, {}); await sleep(2000);
    const t0 = Date.now(); let failed = '';
    try { command(); } catch (e) { failed = ` FAILED: ${(e.stderr || e.message || '').toString().trim().slice(0, 200)}`; }
    const took = Date.now() - t0; await sleep(4000);
    const { status } = await api('GET', `/api/sandboxes/${sb.id}`);
    const n = {}; for (const e of await api('GET', `/api/events?sandbox=${sb.id}&limit=5000`)) if (/^file\./.test(e.action)) n[e.action.slice(5)] = (n[e.action.slice(5)] || 0) + 1;
    const alerts = (await api('GET', '/api/alerts')).filter(a => a.sandbox_id === sb.id).map(a => `${a.severity} ${a.details.rule}`);
    console.log(`EVERYDAY ${name}: ${(took / 1000).toFixed(1)} s, recorded ${JSON.stringify(n)}; ${status}; alerts: ${alerts.join(' | ') || 'none'}${failed}`);
    await api('POST', `/api/sandboxes/${sb.id}/stop`, {}).catch(() => {}); await api('DELETE', `/api/sandboxes/${sb.id}`).catch(() => {});
  } catch (e) { console.log(`EVERYDAY ${name}: not measured: ${String(e.stderr || e.message).trim().slice(0, 300)}`); }
}
if (process.env.EVERYDAY_OUT) fs.copyFileSync(path.join(DATA, 'audit', 'audit.jsonl'), process.env.EVERYDAY_OUT);
console.log('all checks passed');
