// Runs the end-to-end tests against one folder of built programs, several at a time, and prints
// one table. (The unit tests are `cargo test --workspace`.)
//
//   node tests/all.mjs <folder with wardend> [--only word,word] [--skip word,word] [--because <why>]
//                      [--lanes 3] [--port 8300] [--out <folder for the logs>] [--summary <file>] [--list]
//
// It runs on Windows, Linux and macOS. What a system cannot run is skipped, and the table says why.
// --summary appends the same table as Markdown to a file (GitHub's page for a run). --because gives
// the table a reason for the tests that --skip leaves out.
//
// Each test gets a copy of the programs, a data folder, a home folder and ports of its own under
// the temp folder, so several can run at the same time and none touches the AgentWarden, the AI
// tools or the settings on this PC. (The copy matters: a service writes where it can be found next
// to its own program, and the hook program beside it reads that. Two services started from one
// folder would get each other's messages.) A test that needs a running service gets one (hidden), which is stopped again by its
// own handle. The AI models are the stand-ins in this folder; no account and no key is used. Two
// agents fetch a public page from inside their sandbox (command-line-agent, incident).
//
// Tests marked "claude" run the real Claude Code (CLAUDE_EXE, or claude in .local/bin) with such a
// stand-in. Without it they are skipped, and the table says so. So are the tests with the real Codex,
// Copilot and Gemini CLI, unless AW_CODEX, AW_COPILOT and AW_GEMINI say where to find them (the
// first lines of each test tell how to get one without changing anything on the PC): codex.exe,
// the folder Copilot was installed into, gemini.js. Two tests depend on the build, so
// a complete run takes two: guard needs a debug build of warden-guard (a release build ignores
// the test variables it uses), record-load a release build (its limits are for real speed).
//
// Not in here, because they need finished packages: package-check, upgrade-check, update-e2e.
// Exit code 0 = everything that ran has passed.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { win, mac, exe, SYSTEM } from './system.mjs';

const argv = process.argv.slice(2);
const opt = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const words = k => opt(k, '').split(',').map(w => w.trim()).filter(Boolean);
const LIST = argv.includes('--list');
const binArg = argv[0] && !argv[0].startsWith('--') ? path.resolve(argv[0]) : null;
if (!binArg && !LIST) { console.error('usage: node tests/all.mjs <folder with wardend> [--only word,word] [--skip word,word] [--because <why>] [--lanes 3] [--port 8300] [--out <folder>] [--summary <file>] [--list]'); process.exit(2); }
const here = path.dirname(fileURLToPath(import.meta.url)), repo = path.dirname(here);
// Its installer (and npm) put a link in the usual place: AgentWarden's record names the real file.
const CLAUDE = (f => { try { return win ? f : fs.realpathSync(f); } catch { return f; } })(process.env.CLAUDE_EXE || path.join(os.homedir(), '.local', 'bin', exe('claude')));
const LANES = Number(opt('lanes', 3)), FIRST_PORT = Number(opt('port', 8300));
// Ends a test that hangs. A very busy computer needs a quarter of an hour for guard and guard-check.
const MINUTES = 25;
// The real path of the temp folder: some tests compare paths that Windows reports in full.
const scratch = path.join(fs.realpathSync.native(os.tmpdir()), `aw-all-${process.pid}`);
const out = path.resolve(opt('out', path.join(scratch, 'logs'))), summary = opt('summary', '');
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---- the tests. `minutes` is only a guess that decides the order: long ones start first.
// t.service(...) starts wardend on t.port, t.node(...) a helper, t.run(...) the test itself.
// `windows` is the reason why a test runs on Windows only, `macos` why on macOS only;
// `packages` those that need the built-in agent's npm packages.
const TESTS = [
  { name: 'pages', minutes: 7, run: t => t.run('ui-pages-check.mjs', [t.bin, '--port', t.port, '--out', t.dir, '--shots', '0']) },
  { name: 'guard-page', minutes: 3, run: async t => {
    await t.node('ui-mock.mjs', [t.port], { port: t.port });
    return t.run('ui-guard-check.mjs', ['--port', t.port, '--out', t.dir, '--shots', '0']);
  } },
  { name: 'guard', claude: true, debug: true, minutes: 4, run: t => t.run('guard-e2e.mjs', [t.bin], { AW_E2E_PORT: t.port, CLAUDE_EXE: CLAUDE }) },
  { name: 'guard-check', minutes: 3, run: t => t.run('guard-check-e2e.mjs', [t.bin, '--port', t.port]) },
  { name: 'own-words', claude: true, minutes: 2, run: t => t.run('own-words-e2e.mjs', [t.bin, '--port', t.port, '--claude', CLAUDE]) },
  { name: 'guard-day', minutes: 2, file: 'guard-day.mjs', run: t => t.run('guard-day.mjs', [t.bin, t.port]) },
  { name: 'gateway', minutes: 1, run: async t => {
    await t.service(['--no-analyzer'], { WARDEN_UPSTREAM: `http://127.0.0.1:${t.mock}` });
    return t.run('gateway-e2e.mjs', ['--port', t.port, '--data', t.data, '--mock-port', t.mock]);
  } },
  { name: 'decoy', minutes: 2, run: t => t.run('decoy-e2e.mjs', [t.bin], { AW_E2E_PORT: t.port }) },
  { name: 'lockdown', minutes: 4, run: t => t.run('lockdown-e2e.mjs', ['--wardend', path.join(t.bin, exe('wardend')), '--port', t.port, '--data', path.join(t.dir, 'data'), '--work', path.join(t.dir, 'work')]) },
  { name: 'testlab', minutes: 4, run: t => t.run('testlab-e2e.mjs', [t.bin, '--port', t.port]) },
  { name: 'stories', windows: 'the attack stories need a tool server in a sandbox of its own, which exists on Windows only', minutes: 2, run: t => t.run('stories-e2e.mjs', [t.bin, '--port', t.port]) },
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
  { name: 'mcp', windows: 'tool servers get a sandbox of their own on Windows only', minutes: 3, run: async t => { await t.service(); return t.run('mcp-e2e.mjs', ['--port', t.port, '--data', t.data]); } },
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
  { name: 'claude-first-run', claude: true, minutes: 3, run: async t => {
    await t.service([], { WARDEN_UPSTREAM: `http://127.0.0.1:${t.mock}` });
    return t.run('claude-first-run.mjs', ['--port', t.port, '--data', t.data, '--mock-port', t.mock, '--claude', CLAUDE, '--project', t.project]);
  } },
  // Linux and macOS: from the dashboard's offer. (On Windows that would be the person's own Claude Code.)
  ...[['claude-allowed', ['claude', '--answer', 'allow', ...(win ? [] : ['--offered'])], true], ['claude-no-folder', ['claude', '--answer', 'allow', '--no-project'], true], ['claude-denied', ['claude', '--answer', 'deny'], true], ['claude-links', ['links'], false]].map(([name, args, key]) => (
    { name, claude: true, minutes: 1, run: async t => {
      const log = path.join(t.dir, 'mock.ndjson');
      await t.node('mock-anthropic.mjs', ['--port', t.mock, '--log', log], { port: t.mock });
      if (args.includes('--offered')) t.installClaude();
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
  { name: 'built-in-agent', packages: true, minutes: 1, run: async t => {
    const log = path.join(t.dir, 'mock.ndjson');
    await t.node('mock-anthropic.mjs', ['--port', t.mock, '--log', log, '--log-text', '--wrong-form', '1'], { port: t.mock });
    await t.service(['--no-analyzer'], { WARDEN_UPSTREAM: `http://127.0.0.1:${t.mock}`, ...t.homeNode() });
    await t.post('/api/settings/api-key', { key: 'sk-ant-test-00000000000000000000000000000000' });
    return t.run('e2e-agents.mjs', ['builtin', '--port', t.port, '--data', t.data, '--mock-log', log]);
  } },
  { name: 'mac-key', macos: 'only macOS asks the person before a program may read a saved key', minutes: 2, run: t => t.run('mac-key-e2e.mjs', [t.bin, '--port', t.port, '--data', t.data]) },
  // Each of these copies the programs and starts its own service.
  ...['codex', 'copilot', 'gemini'].map(name => {
    const real = `AW_${name.toUpperCase()}`;
    return { name: `real-${name}`, real, windows: 'the test with the real program is written for Windows so far', minutes: 3, run: t => t.run(`${name}-real-e2e.mjs`, [t.bin, process.env[real]], { AW_E2E_PORT: t.port }) };
  }),
  { name: 'signout', windows: 'only Windows ends a service without telling it', minutes: 1, run: t => t.run('signout-e2e.mjs', [t.bin, '--port', t.port]) },
  { name: 'record-load', release: true, minutes: 2, file: 'record-load.mjs', run: t => t.run('record-load.mjs', [t.bin, t.port]) },
  { name: 'update-card', minutes: 0, run: t => t.run('update-card-check.mjs', []) },
  { name: 'decoy-card', minutes: 0, run: t => t.run('ui-decoy-check.mjs', []) },
  { name: 'setup-decoys', windows: 'Setup.ps1 is the setup for Windows', minutes: 0, run: t => t.run('setup-decoy-check.mjs', []) },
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
    this.groups = [];
    this.log = fs.openSync(path.join(out, `${test.name}.log`), 'w');
    for (const d of [this.project, path.join(this.dir, 'claude')]) fs.mkdirSync(d, { recursive: true });
    if (mac) this.keychain();
  }
  // The programs, copied when a test first needs them (tests of a single file never do). Only the
  // programs and what an installation has beside them: cargo's own folder holds gigabytes more.
  get bin() {
    const own = path.join(this.dir, 'bin');
    if (!fs.existsSync(own)) {
      fs.mkdirSync(own);
      for (const e of fs.readdirSync(binArg, { withFileTypes: true })) {
        if (!(e.isFile() ? /^(wardend|warden-[a-z-]+)(\.exe)?$|\.dll$/.test(e.name) : ['agent', 'skills'].includes(e.name))) continue;
        // FICLONE: at once and without taking space, where the disk can do that (macOS).
        // With their times: a test can say then that one program is older than the others.
        fs.cpSync(path.join(binArg, e.name), path.join(own, e.name), { recursive: true, preserveTimestamps: true, mode: fs.constants.COPYFILE_FICLONE });
      }
    }
    return own;
  }
  env(more = {}) {
    // Nothing of the person's own setup may reach a test: no key, no provider, no other home.
    const env = { ...process.env };
    for (const k of Object.keys(env)) if (/^(WARDEN_|ANTHROPIC_|CLAUDE_CODE_|OPENAI_|GEMINI_|XDG_(CONFIG|DATA|STATE|CACHE)_HOME$)/i.test(k)) delete env[k];
    for (const [k, v] of Object.entries(more)) env[k] = String(v);
    return env;
  }
  start(file, args, env) {
    // Away from Windows each program starts a group of its own, so that what it starts itself can
    // be ended with it (endGroup).
    const child = spawn(file, args.map(String), { cwd: repo, env, windowsHide: true, detached: !win, stdio: ['ignore', this.log, this.log] });
    this.children.add(child);
    if (!win && child.pid) this.groups.push(child.pid);
    child.ended = new Promise(done => {
      child.on('exit', (code, signal) => { this.children.delete(child); done(code ?? `stopped (${signal})`); });
      child.on('error', e => { this.children.delete(child); done(e.message); });
    });
    return child;
  }
  async service(args = [], env = {}) {
    const child = this.start(path.join(this.bin, exe('wardend')), ['--data', this.data, '--port', this.port, '--agent-dir', path.join(repo, 'agent'), ...args],
      this.env({ ...this.own, WARDEN_HOME: this.home, CLAUDE_CONFIG_DIR: path.join(this.dir, 'claude'), ...env }));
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
  // A project in the home folder, for the setup wizard. Windows: in the person's own one, because
  // AgentWarden refuses to share anything in AppData with an agent, and the temp folder is in it.
  // Removed again at the end.
  homeProject() {
    if (!win) {
      for (const d of ['Documents', 'Desktop', 'Pictures', 'shop-site']) fs.mkdirSync(path.join(this.home, d), { recursive: true });
      return path.join(this.home, 'shop-site');
    }
    this.outside = path.join(os.homedir(), `agentwarden-test-${process.pid}-${this.name}`);
    fs.mkdirSync(this.outside);
    return this.outside;
  }
  // Linux and macOS: the link that Claude Code's installer makes in the home folder.
  installClaude() {
    const bin = path.join(this.home, '.local', 'bin');
    fs.mkdirSync(bin, { recursive: true });
    fs.symlinkSync(CLAUDE, path.join(bin, 'claude'));
  }
  // Linux and macOS: Node.js in the home folder, where nvm and its like put it and where no sandbox
  // looks. (Not every Node.js runs from another place: then it stays the usual one.)
  homeNode() {
    if (win) return {};
    const bin = path.join(this.home, '.nvm', 'versions', 'node', process.version, 'bin'), node = path.join(bin, 'node');
    fs.mkdirSync(bin, { recursive: true });
    fs.copyFileSync(process.execPath, node, fs.constants.COPYFILE_FICLONE);
    const runs = spawnSync(node, ['-v']).status === 0;
    fs.writeSync(this.log, `[all.mjs] Node.js ${runs ? `of the service: ${node}` : 'cannot run from the home folder; the usual one is used'}\n`);
    return runs ? { PATH: `${bin}${path.delimiter}${process.env.PATH}` } : {};
  }
  // macOS: AgentWarden keeps the AI key in the login Keychain, which belongs to the home folder. The
  // test's own gets one too. (Without one macOS asks in a window, and the service waits for the answer.)
  keychain() {
    const file = path.join(this.home, 'Library', 'Keychains', 'login.keychain-db');
    for (const d of ['Keychains', 'Preferences']) fs.mkdirSync(path.join(this.home, 'Library', d), { recursive: true });
    for (const a of [['create-keychain', '-p', 'test', file], ['set-keychain-settings', file], ['unlock-keychain', '-p', 'test', file],
      ['list-keychains', '-d', 'user', '-s', file], ['default-keychain', '-d', 'user', '-s', file]]) {
      const r = spawnSync('/usr/bin/security', a, { env: this.env(this.own), encoding: 'utf8', timeout: 20000 });
      if (r.status !== 0) fs.writeSync(this.log, `[all.mjs] security ${a[0]}: ${r.stderr || r.error || r.signal}\n`);
    }
  }
  // Linux and macOS: the test's own home folder is the home folder of everything it starts.
  get own() { return win ? {} : { HOME: this.home }; }
  run(script, args, env = {}) {
    // Its own temp folder too, by the real path: on macOS the system's one is behind a link. (The
    // services above keep the system's: that is where their sockets are in real use.)
    return this.start(process.execPath, [path.join(here, script), ...args], this.env(win ? env : { ...this.own, TMPDIR: this.dir, ...env })).ended;
  }
  async stop(child) { if (win) child.kill(); else await endGroup(child.pid); await child.ended; }
  async end() {
    await Promise.all([...this.children].map(c => this.stop(c)));
    for (const pid of this.groups) {
      const left = groupOf(pid);
      if (await endGroup(pid)) fs.writeSync(this.log, `\n[all.mjs] program ${pid} had left something running; it was ended: ${left.join(' | ') || '(gone by itself)'}\n`);
    }
    if (this.outside) fs.rmSync(this.outside, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    fs.closeSync(this.log);
  }
}
// Linux and macOS: what a program started and what still runs, as command lines.
const groupOf = pid => (spawnSync('ps', ['-A', '-o', 'pgid=', '-o', 'args='], { encoding: 'utf8', timeout: 10000 }).stdout || '').split('\n')
  .map(l => /^\s*(\d+)\s+(.*)$/.exec(l)).filter(m => m && Number(m[1]) === pid).map(m => m[2].slice(0, 120));
// Linux and macOS: ends a program and everything it started. Politely first: wardend stops its
// agents before it goes. Returns false when nothing was left.
async function endGroup(pid) {
  const tell = signal => { try { process.kill(-pid, signal); return true; } catch { return false; } };
  if (!tell('SIGTERM')) return false;
  for (let i = 0; i < 100 && tell(0); i++) await sleep(100);
  tell('SIGKILL');
  return true;
}
const open = port => new Promise(done => {
  const s = net.connect({ port: Number(port), host: '127.0.0.1' });
  s.on('connect', () => { s.destroy(); done(true); });
  s.on('error', () => done(false));
});

// ---- which ones
const only = words('only'), skip = words('skip');
const has = (t, w) => t.name.includes(w) || (w === 'claude' && t.claude);
// A test left out with --skip keeps its row in the table: nobody shall believe that it ran.
const leftOut = t => skip.some(w => has(t, w));
const chosen = TESTS.filter(t => !only.length || only.some(w => has(t, w)));
if (LIST) { for (const t of chosen.filter(t => !leftOut(t))) console.log(`${t.name}${t.claude ? '  (needs Claude Code)' : t.real ? `  (needs ${t.real})` : ''}${t.windows ? '  (Windows only)' : t.macos ? '  (macOS only)' : ''}`); process.exit(0); }
if (!fs.existsSync(path.join(binArg, exe('wardend')))) { console.error(`not found: ${path.join(binArg, exe('wardend'))}`); process.exit(2); }
fs.mkdirSync(out, { recursive: true });
fs.mkdirSync(scratch, { recursive: true });

const results = new Map(), running = new Set();
// Some tests print a line per check, some only how many there were. One that says neither gets no
// number in the table: "0" would look as if nothing had been checked.
const count = log => (log.match(/^\s*(ok|PASS)\b/gm) || []).length || Number((log.match(/(\d+) (?:checks )?passed/) || [])[1] || 0);
// Only a debug build of the hook program contains the names of its test variables.
const debugBuild = () => { try { return fs.readFileSync(path.join(binArg, exe('warden-guard'))).includes('WARDEN_GUARD_DATA'); } catch { return false; } };
const why = t => (leftOut(t) ? opt('because', 'left out with --skip') : t.file && !fs.existsSync(path.join(here, t.file)) ? `tests/${t.file} is not in this version` : t.windows && !win ? t.windows : t.macos && !mac ? t.macos
  : t.claude && !fs.existsSync(CLAUDE) ? 'Claude Code is not installed'
    : t.real && !process.env[t.real] ? `${t.real} does not say where the program is`
      : t.debug && !debugBuild() ? 'needs a debug build of warden-guard' : t.release && debugBuild() ? 'needs a release build'
        : t.packages && !fs.existsSync(path.join(repo, 'agent', 'node_modules')) ? 'needs `npm ci` in agent/' : '');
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
  // The copy of the programs is by far the largest part of a test's folder.
  if (code === 0) tidy(path.join(test.dir, 'bin'));
  const r = results.get(t.name);
  console.log(`${code === 0 ? 'passed' : 'FAILED'}  ${t.name}  ${r.checks ? `${r.checks} checks, ` : ''}${r.seconds} s${code === 0 ? '' : `  (${typeof code === 'number' ? `exit code ${code}` : code})`}`);
}
/** A file that a browser or a virus scanner still holds is no failure of the product. */
function tidy(dir) { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch (e) { console.log(`left behind: ${dir} (${e.code})`); } }
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, async () => { for (const t of running) await t.end().catch(() => {}); process.exit(130); });

const began = Date.now();
const queue = [...chosen].sort((a, b) => b.minutes - a.minutes);
await Promise.all(Array.from({ length: LANES }, async () => { while (queue.length) { const t = queue.shift(); await one(t, chosen.indexOf(t)); } }));

// ---- the table
let bad = 0, checks = 0;
console.log(`\n${'test'.padEnd(20)} ${'result'.padEnd(8)} ${'checks'.padStart(6)} ${'time'.padStart(6)}`);
for (const t of chosen) {
  const r = results.get(t.name);
  if (r.skipped) { console.log(`${t.name.padEnd(20)} skipped: ${r.skipped}`); continue; }
  if (r.code !== 0) bad++;
  checks += r.checks;
  console.log(`${t.name.padEnd(20)} ${(r.code === 0 ? 'passed' : 'FAILED').padEnd(8)} ${String(r.checks || '').padStart(6)} ${`${r.seconds} s`.padStart(6)}`);
  for (const l of r.failed.slice(0, 12)) console.log(`    ${l.trim().slice(0, 300)}`);
}
const ran = chosen.filter(t => !results.get(t.name).skipped).length;
const total = `${ran - bad} of ${ran} passed, ${checks} checks, ${Math.round((Date.now() - began) / 60e3)} min`;
console.log(`\n${total}. Logs: ${out}`);
if (summary) {
  const cell = s => String(s).replaceAll('|', '\\|').replaceAll('<', '&lt;');
  const rows = chosen.map(t => {
    const r = results.get(t.name);
    return r.skipped ? `| ${t.name} | skipped: ${cell(r.skipped)} | | |` : `| ${t.name} | ${r.code === 0 ? 'passed' : '**FAILED**'} | ${r.checks || ''} | ${r.seconds} s |`;
  });
  const lost = chosen.filter(t => results.get(t.name).code).map(t => { const r = results.get(t.name); return [`${t.name}: ${r.failed.length ? '' : typeof r.code === 'number' ? `exit code ${r.code}` : r.code}`, ...r.failed.slice(0, 12).map(l => `  ${l.trim().slice(0, 300)}`)].join('\n'); });
  fs.appendFileSync(summary, [`### End to end on ${SYSTEM}: ${total}`, '', '| Test | Result | Checks | Time |', '|---|---|---:|---:|', ...rows, '', ...(lost.length ? ['```', ...lost, '```', ''] : [])].join('\n') + '\n');
}
// The tests' folders are kept when something failed, to look at.
if (!bad) {
  for (const t of chosen) tidy(path.join(scratch, t.name));
  try { fs.rmdirSync(scratch); } catch { /* the logs are in it */ }
}
process.exit(bad ? 1 : 0);
