// Runs the end-to-end tests against one folder of built programs, several at a time, and prints
// one table. (The unit tests are `cargo test --workspace`.)
//
//   node tests/all.mjs <folder with wardend.exe> [--only word,word] [--skip word,word] [--lanes 3]
//                      [--port 8300] [--out <folder for the logs>] [--list]
//
// Each test gets a copy of the programs, a data folder, a home folder and ports of its own under
// the temp folder, so several can run at the same time and none touches the AgentWarden, the AI
// tools or the settings on this PC. (The copy matters: a service writes where it can be found next
// to its own program, and the hook program beside it reads that. Two services started from one
// folder would get each other's messages.) A test that needs a running service gets one (hidden), which is stopped again by its
// own handle. Nothing reaches the internet: the AI models are the stand-ins in this folder.
//
// Tests marked "claude" run the real Claude Code (CLAUDE_EXE, or .local\bin\claude.exe) with such a
// stand-in. Without it they are skipped, and the table says so. So are the tests with the real Codex,
// Copilot and Gemini CLI, unless AW_CODEX, AW_COPILOT and AW_GEMINI say where to find them (the
// first lines of each test tell how to get one without changing anything on the PC): codex.exe,
// the folder Copilot was installed into, gemini.js. Two tests depend on the build, so
// a complete run takes two: guard needs a debug build of warden-guard.exe (a release build ignores
// the test variables it uses), record-load a release build (its limits are for real speed).
//
// Not in here, because they need finished packages: package-check, upgrade-check, update-e2e.
// Exit code 0 = everything that ran has passed.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const argv = process.argv.slice(2);
const opt = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const words = k => opt(k, '').split(',').map(w => w.trim()).filter(Boolean);
const LIST = argv.includes('--list');
const binArg = argv[0] && !argv[0].startsWith('--') ? path.resolve(argv[0]) : null;
if (!binArg && !LIST) { console.error('usage: node tests/all.mjs <folder with wardend.exe> [--only word,word] [--skip word,word] [--lanes 3] [--port 8300] [--out <folder>] [--list]'); process.exit(2); }
const here = path.dirname(fileURLToPath(import.meta.url)), repo = path.dirname(here);
const win = process.platform === 'win32', exe = n => (win ? `${n}.exe` : n);
const CLAUDE = process.env.CLAUDE_EXE || path.join(os.homedir(), '.local', 'bin', exe('claude'));
const LANES = Number(opt('lanes', 3)), FIRST_PORT = Number(opt('port', 8300)), MINUTES = 12;
// The real path of the temp folder: some tests compare paths that Windows reports in full.
const scratch = path.join(fs.realpathSync.native(os.tmpdir()), `aw-all-${process.pid}`);
const out = path.resolve(opt('out', path.join(scratch, 'logs')));
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---- the tests. `minutes` is only a guess that decides the order: long ones start first.
// t.service(...) starts wardend on t.port, t.node(...) a helper, t.run(...) the test itself.
const TESTS = [
  { name: 'pages', minutes: 7, run: t => t.run('ui-pages-check.mjs', [t.bin, '--port', t.port, '--out', t.dir, '--shots', '0']) },
  { name: 'guard-page', minutes: 3, run: async t => {
    await t.node('ui-mock.mjs', [t.port], { port: t.port });
    return t.run('ui-guard-check.mjs', ['--port', t.port, '--out', t.dir, '--shots', '0']);
  } },
  { name: 'guard', claude: true, debug: true, minutes: 4, run: t => t.run('guard-e2e.mjs', [t.bin], { AW_E2E_PORT: t.port }) },
  { name: 'guard-check', minutes: 3, run: t => t.run('guard-check-e2e.mjs', [t.bin, '--port', t.port]) },
  { name: 'guard-day', minutes: 2, file: 'guard-day.mjs', run: t => t.run('guard-day.mjs', [t.bin, t.port]) },
  { name: 'decoy', minutes: 2, run: t => t.run('decoy-e2e.mjs', [t.bin], { AW_E2E_PORT: t.port }) },
  { name: 'lockdown', minutes: 4, run: t => t.run('lockdown-e2e.mjs', ['--wardend', path.join(t.bin, exe('wardend')), '--port', t.port, '--data', path.join(t.dir, 'data'), '--work', path.join(t.dir, 'work')]) },
  { name: 'stories', minutes: 2, run: t => t.run('stories-e2e.mjs', [t.bin, '--port', t.port]) },
  { name: 'changes', minutes: 2, run: async t => {
    await t.service(['--no-analyzer']);
    return t.run('changes-e2e.mjs', ['--port', t.port, '--data', t.data, '--work', path.join(t.dir, 'work')]);
  } },
  { name: 'incident', minutes: 3, run: async t => { await t.service(); return t.run('incident-e2e.mjs', ['--port', t.port, '--data', t.data]); } },
  { name: 'integrations', minutes: 1, run: async t => { await t.service(['--no-analyzer']); return t.run('integrations-e2e.mjs', [t.data, t.port, t.home]); } },
  { name: 'local-ai', minutes: 1, run: async t => {
    await t.service(['--no-analyzer'], { WARDEN_TEST_OLLAMA_PORT: t.mock });
    return t.run('localai-e2e.mjs', [t.data, t.port, t.mock]);
  } },
  { name: 'second-opinion', minutes: 1, run: async t => {
    const env = { WARDEN_TEST_OLLAMA_PORT: t.mock }, args = [t.data, t.port, t.mock];
    const first = await t.service(['--no-analyzer'], env);
    if (await t.run('review-e2e.mjs', args)) return 1;
    await t.stop(first);
    await t.service(['--no-analyzer'], env);
    return t.run('review-e2e.mjs', [...args, 'after-restart']);
  } },
  { name: 'mcp', minutes: 3, run: async t => { await t.service(); return t.run('mcp-e2e.mjs', ['--port', t.port, '--data', t.data]); } },
  { name: 'setup-rules', minutes: 1, run: async t => { await t.service(['--no-analyzer']); return t.run('setup-e2e.mjs', ['rules', t.data, t.port, t.homeProject()]); } },
  { name: 'setup-ai', minutes: 2, run: async t => {
    const log = path.join(t.dir, 'mock-ai.log');
    await t.node('setup-mock-ai.mjs', [t.mock, log], { port: t.mock });
    await t.service(['--no-analyzer'], { ANTHROPIC_API_KEY: 'test-key', WARDEN_UPSTREAM: `http://127.0.0.1:${t.mock}` });
    return t.run('setup-e2e.mjs', ['ai', t.data, t.port, t.homeProject(), log]);
  } },
  { name: 'injection', claude: true, minutes: 2, run: async t => {
    await t.service([], { WARDEN_UPSTREAM: `http://127.0.0.1:${t.mock}` });
    return t.run('injection-e2e.mjs', ['--port', t.port, '--data', t.data, '--mock-port', t.mock, '--claude', CLAUDE, '--project', t.project]);
  } },
  ...[['claude-allowed', ['claude', '--answer', 'allow'], true], ['claude-denied', ['claude', '--answer', 'deny'], true], ['claude-links', ['links'], false]].map(([name, args, key]) => (
    { name, claude: true, minutes: 1, run: async t => {
      const log = path.join(t.dir, 'mock.ndjson');
      await t.node('mock-anthropic.mjs', ['--port', t.mock, '--log', log], { port: t.mock });
      await t.service(['--no-analyzer'], { WARDEN_UPSTREAM: `http://127.0.0.1:${t.mock}` });
      if (key) await t.post('/api/settings/api-key', { key: 'sk-ant-test-00000000000000000000000000000000' });
      const [scenario, ...rest] = args;
      return t.run('e2e-agents.mjs', [scenario, '--port', t.port, '--data', t.data, '--claude', CLAUDE, '--project', t.project, ...rest, '--mock-log', log]);
    } })),
  { name: 'claude-no-key', claude: true, minutes: 1, run: async t => {
    await t.service(['--no-analyzer']);
    return t.run('e2e-agents.mjs', ['nokey', '--port', t.port, '--data', t.data, '--claude', CLAUDE, '--project', t.project]);
  } },
  { name: 'command-line-agent', minutes: 1, run: async t => {
    await t.service(['--no-analyzer']);
    return t.run('e2e-agents.mjs', ['cli', '--port', t.port, '--data', t.data, '--project', t.project]);
  } },
  // Each of these copies the programs and starts its own service.
  ...['codex', 'copilot', 'gemini'].map(name => {
    const real = `AW_${name.toUpperCase()}`;
    return { name: `real-${name}`, real, minutes: 3, run: t => t.run(`${name}-real-e2e.mjs`, [t.bin, process.env[real]], { AW_E2E_PORT: t.port }) };
  }),
  { name: 'record-load', release: true, minutes: 2, file: 'record-load.mjs', run: t => t.run('record-load.mjs', [t.bin, t.port]) },
  { name: 'update-card', minutes: 0, run: t => t.run('update-card-check.mjs', []) },
  { name: 'decoy-card', minutes: 0, run: t => t.run('ui-decoy-check.mjs', []) },
  { name: 'setup-decoys', minutes: 0, run: t => t.run('setup-decoy-check.mjs', []) },
  { name: 'setup-unix', minutes: 1, run: t => t.run('setup-unix-check.mjs', []) },
  { name: 'docs', minutes: 0, file: 'docs-check.mjs', run: t => t.run('docs-check.mjs', []) },
];

// ---- one test's surroundings
class Test {
  constructor(test, index) {
    this.name = test.name;
    this.dir = path.join(scratch, test.name);
    this.data = path.join(this.dir, 'data');
    this.home = path.join(this.dir, 'home');
    this.project = path.join(this.home, 'code', 'project');
    this.port = FIRST_PORT + index * 10;      // the tests use up to three ports above it
    this.mock = this.port + 5;
    this.children = new Set();
    this.log = fs.openSync(path.join(out, `${test.name}.log`), 'w');
    for (const d of [this.project, path.join(this.dir, 'claude')]) fs.mkdirSync(d, { recursive: true });
  }
  // The programs, copied when a test first needs them (tests of a single file never do).
  get bin() {
    const own = path.join(this.dir, 'bin');
    if (!fs.existsSync(own)) fs.cpSync(binArg, own, { recursive: true, filter: f => path.basename(f) !== 'warden-guard.json' });
    return own;
  }
  env(more = {}) {
    // Nothing of the person's own setup may reach a test: no key, no provider, no other home.
    const env = { ...process.env };
    for (const k of Object.keys(env)) if (/^(WARDEN_|ANTHROPIC_|CLAUDE_CODE_|OPENAI_|GEMINI_)/i.test(k)) delete env[k];
    for (const [k, v] of Object.entries(more)) env[k] = String(v);
    return env;
  }
  start(file, args, env) {
    const child = spawn(file, args.map(String), { cwd: repo, env, windowsHide: true, stdio: ['ignore', this.log, this.log] });
    this.children.add(child);
    child.ended = new Promise(done => {
      child.on('exit', (code, signal) => { this.children.delete(child); done(code ?? `stopped (${signal})`); });
      child.on('error', e => { this.children.delete(child); done(e.message); });
    });
    return child;
  }
  async service(args = [], env = {}) {
    const child = this.start(path.join(this.bin, exe('wardend')), ['--data', this.data, '--port', this.port, '--agent-dir', path.join(repo, 'agent'), ...args],
      this.env({ WARDEN_HOME: this.home, CLAUDE_CONFIG_DIR: path.join(this.dir, 'claude'), ...env }));
    const token = path.join(this.data, 'secrets', 'api.token');
    for (let i = 0; i < 300; i++) {
      if (fs.existsSync(token) && await open(this.port)) {
        this.token = fs.readFileSync(token, 'utf8').trim();
        const r = await fetch(`http://127.0.0.1:${this.port}/api/sandboxes`, { headers: { Authorization: `Bearer ${this.token}` } }).catch(() => null);
        if (r && r.ok) return child;
      }
      if (!this.children.has(child)) throw new Error('the service ended at once, see the log');
      await sleep(100);
    }
    throw new Error('the service did not answer within 30 s');
  }
  async node(script, args, { port }) {
    this.start(process.execPath, [path.join(here, script), ...args], this.env());
    for (let i = 0; i < 100; i++) { if (await open(port)) return; await sleep(100); }
    throw new Error(`${script} did not start`);
  }
  async post(route, body) {
    const r = await fetch(`http://127.0.0.1:${this.port}${route}`, { method: 'POST', headers: { Authorization: `Bearer ${this.token}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`${route}: ${r.status} ${await r.text()}`);
  }
  // A project outside AppData: AgentWarden refuses to share anything in there with an agent, and
  // the temp folder is in it. Removed again at the end.
  homeProject() {
    this.outside = path.join(os.homedir(), `agentwarden-test-${process.pid}-${this.name}`);
    fs.mkdirSync(this.outside);
    return this.outside;
  }
  run(script, args, env = {}) { return this.start(process.execPath, [path.join(here, script), ...args], this.env(env)).ended; }
  async stop(child) { child.kill(); await child.ended; }
  async end() {
    await Promise.all([...this.children].map(c => this.stop(c)));
    if (this.outside) fs.rmSync(this.outside, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    fs.closeSync(this.log);
  }
}
const open = port => new Promise(done => {
  const s = net.connect({ port: Number(port), host: '127.0.0.1' });
  s.on('connect', () => { s.destroy(); done(true); });
  s.on('error', () => done(false));
});

// ---- which ones
const only = words('only'), skip = words('skip');
const has = (t, w) => t.name.includes(w) || (w === 'claude' && t.claude);
const chosen = TESTS.filter(t => (!only.length || only.some(w => has(t, w))) && !skip.some(w => has(t, w)));
if (LIST) { for (const t of chosen) console.log(`${t.name}${t.claude ? '  (needs Claude Code)' : t.real ? `  (needs ${t.real})` : ''}`); process.exit(0); }
if (!fs.existsSync(path.join(binArg, exe('wardend')))) { console.error(`not found: ${path.join(binArg, exe('wardend'))}`); process.exit(2); }
fs.mkdirSync(out, { recursive: true });
fs.mkdirSync(scratch, { recursive: true });

const results = new Map(), running = new Set();
// Some tests print a line per check, some only how many there were.
const count = log => (log.match(/^\s*(ok|PASS)\b/gm) || []).length || Number((log.match(/(\d+) (?:checks )?passed/) || [])[1] || 0);
// Only a debug build of the hook program contains the names of its test variables.
const debugBuild = () => { try { return fs.readFileSync(path.join(binArg, exe('warden-guard'))).includes('WARDEN_GUARD_DATA'); } catch { return false; } };
const why = t => (t.file && !fs.existsSync(path.join(here, t.file)) ? `tests/${t.file} is not in this version` : t.claude && !fs.existsSync(CLAUDE) ? 'Claude Code is not installed'
  : t.real && !win ? 'only for Windows' : t.real && !process.env[t.real] ? `${t.real} does not say where the program is`
  : t.debug && !debugBuild() ? 'needs a debug build of warden-guard.exe' : t.release && debugBuild() ? 'needs a release build' : '');
async function one(t, index) {
  const reason = why(t);
  if (reason) { results.set(t.name, { skipped: reason }); return; }
  const at = Date.now(), test = new Test(t, index);
  running.add(test);
  let code;
  try {
    if (await open(test.port)) throw new Error(`port ${test.port} is taken`);
    const clock = AbortSignal.timeout(MINUTES * 60e3);
    code = await Promise.race([t.run(test), new Promise(done => clock.addEventListener('abort', () => done(`not finished after ${MINUTES} minutes`)))]);
  } catch (e) { code = e.message; }
  await test.end();
  running.delete(test);
  const log = fs.readFileSync(path.join(out, `${t.name}.log`), 'utf8');
  const failed = log.split('\n').filter(l => /^\s*FAIL\b/.test(l));
  results.set(t.name, { code, checks: count(log), failed, seconds: Math.round((Date.now() - at) / 1000) });
  const r = results.get(t.name);
  console.log(`${code === 0 ? 'passed' : 'FAILED'}  ${t.name}  ${r.checks} checks, ${r.seconds} s${code === 0 ? '' : `  (${typeof code === 'number' ? `exit code ${code}` : code})`}`);
}
process.on('SIGINT', async () => { for (const t of running) await t.end().catch(() => {}); process.exit(130); });

const began = Date.now();
const queue = [...chosen].sort((a, b) => b.minutes - a.minutes);
await Promise.all(Array.from({ length: LANES }, async () => { while (queue.length) { const t = queue.shift(); await one(t, TESTS.indexOf(t)); } }));

// ---- the table
let bad = 0, checks = 0;
console.log(`\n${'test'.padEnd(20)} ${'result'.padEnd(8)} ${'checks'.padStart(6)} ${'time'.padStart(6)}`);
for (const t of chosen) {
  const r = results.get(t.name);
  if (r.skipped) { console.log(`${t.name.padEnd(20)} skipped: ${r.skipped}`); continue; }
  if (r.code !== 0) bad++;
  checks += r.checks;
  console.log(`${t.name.padEnd(20)} ${(r.code === 0 ? 'passed' : 'FAILED').padEnd(8)} ${String(r.checks).padStart(6)} ${`${r.seconds} s`.padStart(6)}`);
  for (const l of r.failed.slice(0, 12)) console.log(`    ${l.trim().slice(0, 300)}`);
}
const ran = chosen.filter(t => !results.get(t.name).skipped).length;
console.log(`\n${ran - bad} of ${ran} passed, ${checks} checks, ${Math.round((Date.now() - began) / 60e3)} min. Logs: ${out}`);
// The tests' folders are kept when something failed, to look at.
if (!bad) {
  for (const t of chosen) fs.rmSync(path.join(scratch, t.name), { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  try { fs.rmdirSync(scratch); } catch { /* the logs are in it */ }
}
process.exit(bad ? 1 : 0);
