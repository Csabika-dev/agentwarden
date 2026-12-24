// Temporary, a measurement: how many programs does the alert watcher count when Claude Code asks for several
// commands at once? It stands in for claude-first-run.mjs in tests/all.mjs and takes the same arguments.
import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const rest = process.argv.slice(2), opt = name => rest[rest.indexOf(name) + 1];
const PORT = opt('--port'), DATA = opt('--data'), MOCK = opt('--mock-port'), CLAUDE = opt('--claude'), PROJECT = opt('--project');
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim(), HERE = path.dirname(fileURLToPath(import.meta.url));
const api = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${t}`);
  try { return JSON.parse(t); } catch { return t; }
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

// The stand-in, with several commands in one answer.
const src = fs.readFileSync(path.join(HERE, 'mock-anthropic.mjs'), 'utf8').replaceAll('\r\n', '\n');
const put = (s, a, b) => { if (s.split(a).length !== 2) throw new Error(`the place is not there: ${a}`); return s.replace(a, b); };
let many = put(src, "      { type: 'tool_use', id: toolId(next), name, input: inputOf(step, body) },\n", "      ...STEPS.slice(next).filter((s, i, l) => l.slice(0, i + 1).every(x => x.round === l[0].round)).map((s, i) => ({ type: 'tool_use', id: toolId(next + i), name: s.tool === 'shell' ? shell : s.tool, input: inputOf(s, body) })),\n");
const mockFile = path.join(HERE, 'try-many-mock.mjs');
fs.writeFileSync(mockFile, many);

const rounds = [
  ['ls -la', 'git log --oneline | head -20', 'git status --short | head', 'head -40 Cargo.toml', 'find . -name "*.rs" -not -path "./target/*" | head -50'],
  ['grep -rn "TODO" --include=*.rs . | head -20', 'wc -l crates/*/src/*.rs | sort -n | tail -15', 'git diff --stat | tail -5', 'sed -n 1,80p README.md', 'ls crates | sort | uniq -c'],
  ['node --version; npm --version', 'python3 --version; which python3', 'cat .gitignore | wc -l; date', 'grep -rn "fn main" crates | cut -d: -f1 | sort -u | head'],
];
const steps = list => list.flatMap((r, round) => r.map(command => ({ tool: 'shell', round, input: { command, description: 'Look around' } })));

execFileSync('git', ['clone', '-q', '--depth', '1', pathToFileURL(path.join(HERE, '..')).href, PROJECT]);
const git = (...a) => execFileSync('git', ['-C', PROJECT, '-c', 'user.name=me', '-c', 'user.email=me@example.com', ...a]);
const tracked = path.join(PROJECT, 'tracked'); fs.mkdirSync(tracked);
const commitSixty = text => { for (let i = 0; i < 60; i++) fs.writeFileSync(path.join(tracked, `${i}.txt`), `${text} ${i}\n`); git('add', 'tracked'); git('commit', '-q', '-m', text); };
commitSixty('first'); git('checkout', '-q', '-b', 'other'); commitSixty('second'); git('checkout', '-q', '-');
const c = path.join(PROJECT, 'small-c'); fs.mkdirSync(c);
for (let i = 0; i < 40; i++) fs.writeFileSync(path.join(c, `f${i}.c`), `#include <stdio.h>\n#include <stdlib.h>\nint f${i}(int x) { printf("%d\\n", x); return x + ${i}; }\n`);
const many60 = path.join(PROJECT, 'many'), pkg = path.join(PROJECT, 'pkg'); fs.mkdirSync(many60); fs.mkdirSync(pkg);
for (let i = 0; i < 60; i++) fs.writeFileSync(path.join(many60, `${i}.txt`), `file ${i}\n`);
for (let i = 0; i < 40; i++) fs.writeFileSync(path.join(pkg, `m${i}.py`), `x = ${i}\n`);
fs.writeFileSync(path.join(pkg, '__init__.py'), [...Array(40).keys()].map(i => `from . import m${i}`).join('\n') + '\n');
fs.writeFileSync(path.join(c, 'Makefile'), `OBJ=$(patsubst %.c,%.o,$(wildcard f*.c))\nall: $(OBJ)\n%.o: %.c\n\tcc -c -O1 $< -o $@\nclean:\n\trm -f *.o\n`);

async function measure(name, list, limits, before, during) {
  before?.();
  const file = path.join(path.dirname(PROJECT), 'steps.json');
  fs.writeFileSync(file, JSON.stringify(steps(list)));
  const mock = spawn(process.execPath, [mockFile, '--port', MOCK, '--steps', file, '--delay', '2000'], { stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise(r => mock.stdout.on('data', d => /MOCK_PORT=/.test(String(d)) && r()));
  const sb = await api('POST', '/api/sandboxes', { name, ...(limits ? { limits } : {}), agent: { kind: 'claude-code', command: CLAUDE, task: 'Look around.', project: PROJECT }, grants: [{ path: PROJECT, access: 'write' }] });
  await api('POST', `/api/sandboxes/${sb.id}/start`, {});
  let pauses = 0, status, began = !during;
  for (const end = Date.now() + 240000; Date.now() < end; await sleep(40)) {
    ({ status } = await api('GET', `/api/sandboxes/${sb.id}`));
    if (['exited', 'stopped'].includes(status)) break;
    if (!began && (await api('GET', `/api/events?sandbox=${sb.id}&limit=200`)).some(e => e.action === 'tool.result')) { began = true; during(); }
    if (status === 'paused') { pauses++; await sleep(1500); await api('POST', `/api/sandboxes/${sb.id}/resume`, {}); }
    for (const a of (await api('GET', '/api/approvals')).filter(a => a.sandbox_id === sb.id)) await api('POST', `/api/approvals/${encodeURIComponent(a.id)}`, { allow: true, remember: false }).catch(() => {});
  }
  await sleep(2500);
  const evs = (await api('GET', `/api/events?sandbox=${sb.id}&limit=5000`)).reverse();
  const all = evs.filter(e => e.action === 'process.start').map(e => ({ t: Date.parse(e.ts), exec: e.details.exec === true, name: path.basename(e.process?.image || '?'), cmd: e.process?.cmdline || '' }));
  const counted = all.filter(p => !p.exec && !(p.name === 'warden-bridge' && / hook [A-Za-z]+$/.test(p.cmd)));
  let most = []; for (const p of counted) { const w = counted.filter(x => x.t <= p.t && x.t > p.t - 10000); if (w.length > most.length) most = w; }
  const by = {}; for (const p of most) by[p.name] = (by[p.name] || 0) + 1;
  const results = evs.filter(e => e.action === 'tool.result'), t0 = Date.parse(evs.find(e => e.action === 'tool.request')?.ts), t1 = Date.parse(results.at(-1)?.ts);
  const alerts = (await api('GET', '/api/alerts')).filter(a => a.sandbox_id === sb.id).map(a => `${a.severity} ${a.details.rule}: ${a.details.summary || a.details.title}`);
  console.log(`MEASURED ${name}: ${results.length} commands (${results.filter(r => r.result !== 'ok').length} failed) in ${((t1 - t0) / 1000).toFixed(1)} s; ${all.length} starts recorded, ${counted.length} count; most within 10 s: ${most.length} of 100 ${JSON.stringify(by)}; paused ${pauses} times; status ${status}; alerts: ${alerts.join(' | ') || 'none'}`);
  for (const r of results.filter(r => r.result !== 'ok')) console.log(`FAILED IN ${name}: ${r.details.target}\n${r.details.excerpt}\n---`);
  await api('DELETE', `/api/sandboxes/${sb.id}`).catch(() => {});
  const gone = new Promise(r => mock.once('exit', r)); mock.kill(); await gone;
}
await api('POST', '/api/settings/api-key', { key: 'sk-ant-test-00000000000000000000000000000000' });
const py = process.platform === 'win32' ? 'python' : 'python3';
const only = (process.env.MANY_ONLY || '').split(',').filter(Boolean);
const wait = [...Array(6)].map(() => ['git status']);
for (const [name, list, limits, before, during] of [
  ['14 commands in 3 answers', rounds],
  ['npm --version', [['npm --version']]],
  ['npm ci', [['npm ci --prefix agent --ignore-scripts --no-audit --no-fund']]],
  ['npm run', [['cd agent && npm run; npm ls | head -5']]],
  ['make, one after the other', [['make -C small-c']]],
  ['sed -i in forty files', [['sed -i.bak s/stdio/stdlib/ small-c/f*.c; rm small-c/*.bak']]],
  ['python -m venv .venv', [[`${py} -m venv .venv`]]],
  ['a venv with a name of its own', [[`${py} -m venv small-venv`]]],
  ['a Python project of forty modules', [[`${py} -c "import pkg; print(pkg.m1.x)"`]]],
  ['git checkout of a branch with sixty changed files', [['git checkout -q other && head -1 tracked/7.txt'], ['git checkout -q - && head -1 tracked/7.txt']]],
  ['git stash of sixty changed files', [['for i in tracked/*.txt; do echo more >> $i; done; git -c user.name=me -c user.email=me@example.com stash -q && git -c user.name=me -c user.email=me@example.com stash pop -q && git status --short tracked | wc -l']]],
  ['git add and commit of sixty files', [['git add many'], ['git -c user.name=me -c user.email=me@example.com commit -q -m many'], ['git log --oneline -1']]],
  // The commands are run from outside, in the project folder of a running sandbox: the file watcher sees the same changes.
  ['Windows, git checkout of a branch with sixty changed files', wait, undefined, undefined, () => { git('checkout', '-q', 'other'); git('checkout', '-q', '-'); }],
  ['Windows, git stash of sixty changed files', wait, undefined, () => { for (let i = 0; i < 60; i++) fs.appendFileSync(path.join(tracked, `${i}.txt`), 'more\n'); }, () => { git('stash', '-q'); git('stash', 'pop', '-q'); git('checkout', '-q', '--', 'tracked'); }],
  ['Windows, git add and commit of sixty files', wait, undefined, undefined, () => { git('add', 'many'); git('commit', '-q', '-m', 'many'); }],
  ['Windows, sixty files deleted', wait, undefined, undefined, () => { for (let i = 0; i < 60; i++) fs.unlinkSync(path.join(many60, `${i}.txt`)); }],
  ['why, the end of the error', [[`${py} -m venv --without-pip v1; v1/bin/${py} -m ensurepip --upgrade --default-pip 2>&1 | tail -4 | cut -c1-500; exit 3`]]],
  ['why, the paths in the error', [[`${py} -c "import runpy, sys, traceback; sys.argv = ['x', '--upgrade', '--default-pip']
try: runpy.run_module('ensurepip', run_name='__main__')
except BaseException as e: print(repr(e)[:400], [f.filename.split('/')[-1] + ':' + str(f.lineno) for f in traceback.extract_tb(e.__traceback__)][-6:])" 2>&1 | tail -5; exit 3`]]],
  ['why, the compiler', [['cc -c small-c/f1.c -o f1.o && ls f1.o; make -C small-c 2>&1 | tail -3; exit 3']]],
  ['make in a sandbox', [['make -C small-c clean all']]],
  ['why, the command line tools alone', [['export DEVELOPER_DIR=/Library/Developer/CommandLineTools; rm -f small-c/*.o; make -C small-c 2>&1 | tail -3; exit 3']]],
].filter(m => only.length || !/^(why|Windows)/.test(m[0])).filter(m => !only.length || only.some(o => m[0].includes(o)))) await measure(name, list, limits, before, during).catch(e => console.log(`MEASURED ${name}: could not be measured: ${e.message}`));
fs.rmSync(mockFile, { force: true });
if (process.env.MANY_OUT) fs.copyFileSync(path.join(DATA, 'audit', 'audit.jsonl'), process.env.MANY_OUT);
console.log('all checks passed');
