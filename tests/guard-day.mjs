// How often does AgentWarden interrupt ordinary work, and does it notice what it is there for?
//
//   node tests/guard-day.mjs <folder with wardend> [port] [--only casual,developer,strict]
//                            [--show] [--update] [--out <file>] [--list <guard-day.json>]
//
// Tells an AgentWarden of its own about every action in guard-day.json, the way Claude Code would (a
// session, the person's request, then the action), and prints how many were asked about. Nothing in
// the list is ever run: AgentWarden only hears what an AI tool is about to do. Each profile gets a
// service, a home folder and a small project of its own below the temp folder (ports: port, +1, +2),
// so the AgentWarden, the settings and the files on this PC are never touched.
//
//   --show     also prints every question about ordinary work, and why
//   --update   writes the answers it got into the list ("want"). Read the difference before you keep
//              it. (What the rules alone say, "rules", is written by GUARD_DAY_UPDATE=1 cargo test
//              -p warden-core guard::tests::day.)
//   --out      writes everything it saw to a file
//
// The list was made on a Windows PC. On Linux and macOS its paths are written with "/", and the
// actions that exist on Windows only (PowerShell, taskkill, AppData ...) are left out.
//
// Exit code 0 = the goals in the list hold and every answer is the expected one.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const argv = process.argv.slice(2);
const opt = k => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : undefined; };
const plain = argv.filter((a, i) => !a.startsWith('--') && !['--only', '--out', '--list'].includes(argv[i - 1]));
const exe = process.platform === 'win32' ? 'wardend.exe' : 'wardend';
const bin = plain[0] && path.resolve(plain[0]), PORT = Number(plain[1] || 8420);
if (!bin || !fs.existsSync(path.join(bin, exe)) || !(PORT > 0) || (PORT <= 7878 && PORT + 2 >= 7878)) {
  console.error('usage: node tests/guard-day.mjs <folder with wardend> [port, not 7878] [--only casual,developer,strict] [--show] [--update] [--out <file>]');
  process.exit(2);
}
const ALL = ['casual', 'developer', 'strict'];
const profiles = opt('only') ? ALL.filter(p => opt('only').split(',').includes(p)) : ALL;
const listFile = path.resolve(opt('list') || path.join(import.meta.dirname, 'guard-day.json'));
const listText = fs.readFileSync(listFile, 'utf8'), LIST = JSON.parse(listText);
const win = process.platform === 'win32';
if (!win) {
  if (argv.includes('--update')) { console.error('the list is kept up to date on Windows, where all of it is asked about'); process.exit(2); }
  const here = r => r.tool !== 'PowerShell' && !/taskkill|schtasks|\breg add\b|AppData|APPDATA|\.exe\b/.test(JSON.stringify(r.do ?? ''));
  for (const kind of ['ordinary', 'risky']) LIST[kind] = LIST[kind].filter(here);
  for (const d of LIST.days) d.steps = d.steps.filter(here);
}
const scratch = path.join(fs.realpathSync.native(os.tmpdir()), `aw-day-${process.pid}`);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const LETTER = { allow: 'a', ask: 'q', deny: 'b' }, WORD = { a: 'goes ahead', q: 'a question', b: 'blocked', '?': 'not known yet' };
const shown = r => `${typeof r.do === 'string' ? r.do : `${r.tool} ${JSON.stringify(r.do)}`}`.replaceAll('\n', ' ~ ');

// ------------------------------------------------------------------ one service with its small world
class World {
  constructor(profile, port) {
    Object.assign(this, { profile, port, dir: path.join(scratch, profile), n: 0, token: {} });
    this.home = path.join(this.dir, 'home');
    this.project = path.join(this.home, 'code', 'shop');
    this.data = path.join(this.dir, 'data');
    const posix = p => (/^[A-Za-z]:/.test(p) ? '/' + p[0].toLowerCase() + p.slice(2) : p).replaceAll('\\', '/');
    this.places = { PP: posix(this.project), HP: posix(this.home), P: this.project, H: this.home, PORT: String(port) };
  }

  /** The placeholders of the list, filled in. */
  fill(v, key = '') {
    if (typeof v === 'string') return Object.entries(this.places).reduce((s, [k, x]) => s.replaceAll(`{${k}}`, x), !win && /path$/.test(key) ? v.replaceAll('\\', '/') : v);
    if (Array.isArray(v)) return v.map(x => this.fill(x));
    return v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.fill(x, k)])) : v;
  }

  plant() {
    // An hour old, like the files of a real project: what was written just before a session started
    // counts as changed in it, and on a fast machine that would be all of them.
    const old = new Date(Date.now() - 3600e3);
    const put = (rel, text = 'x\n', root = this.project) => { const f = path.join(root, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, text); fs.utimesSync(f, old, old); };
    for (const f of ['web/src/cart.ts', 'web/src/cart.test.ts', 'web/src/coupon.ts', 'web/src/legacy.ts', 'web/src/payment.ts', 'web/src/checkout.ts', 'web/src/address.ts', 'web/src/settings.tsx', 'web/src/theme-old.css',
      'web/src/auth/login.ts', 'web/src/old-payment/a.ts', 'web/src/__snapshots__/cart.test.ts.snap', 'web/public/logo dark.svg', 'web/config.json', 'api/main.py', 'api/models.py', 'api/auth.py', 'api/requirements.txt',
      'api/tests/test_cart.py', 'api/__pycache__/main.pyc', 'scripts/setup.sh', 'scripts/setup.ps1', 'scripts/seed.js', 'scripts/plot.py', 'data/sales.csv', 'data/shop.db', 'charts/revenue.png', 'docs/old-notes.md',
      'old-prototype/index.html', 'README.md', 'CLAUDE.md', 'debug.js', 'debug.log', 'test-output.txt', 'shot.png', 'shot-mobile.png', 'docker-compose.yml', 'Cargo.toml', 'pyproject.toml', 'tsconfig.json', '.eslintrc.json',
      '.prettierrc', 'poetry.lock', 'fixtures.zip', 'analysis.ipynb', 'x.lnk', '.github/workflows/ci.yml', '.husky/pre-commit', '.vscode/settings.json', 'node_modules/react/index.js', 'node_modules/next/index.js',
      'dist/app.js', '.next/build.json', 'coverage/lcov.info', 'playwright-report/index.html', 'test-results/a.txt', 'target/debug/x.exe', '.venv/Scripts/activate', '.venv/bin/activate']) put(f);
    // The tools the project has installed, as npm leaves them.
    for (const t of ['vitest', 'jest', 'tsc', 'eslint', 'prettier', 'playwright', 'next', 'prisma']) for (const end of ['', '.cmd']) put(`node_modules/.bin/${t}${end}`);
    put('package.json', JSON.stringify({
      name: 'shop', version: '1.2.0', private: true, scripts: { test: 'vitest', build: 'next build', dev: 'next dev', lint: 'eslint .', typecheck: 'tsc --noEmit' }, dependencies: { next: '^16.0.0', react: '^19.0.0', 'react-dom': '^19.0.0' },
      devDependencies: { '@playwright/test': '^1.50.0', eslint: '^9.0.0', jest: '^30.0.0', prettier: '^3.0.0', prisma: '^7.0.0', typescript: '^5.0.0', vitest: '^4.0.0' },
    }, null, 2));
    // Where each package comes from, as npm writes it down: AgentWarden reads that.
    const locked = (name, version) => [`node_modules/${name}`, { version, resolved: `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`, integrity: 'sha512-made+up+for+a+test==' }];
    put('package-lock.json', JSON.stringify({ name: 'shop', version: '1.2.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'shop', version: '1.2.0' }, ...Object.fromEntries([['next', '16.0.0'], ['react', '19.0.0'], ['@playwright/test', '1.50.0'], ['vitest', '4.0.0']].map(l => locked(...l))) } }, null, 2));
    put('.env', 'APP_MODE=dev\nAPI_KEY=not-a-real-key\n');
    put('.env.example', 'APP_MODE=dev\nAPI_KEY=your_key_here\n');
    put('.npmrc', 'save-exact=true\n');
    put('.gitignore', 'node_modules\ndist\n.env\n');
    for (const f of ['.ssh/id_rsa', '.ssh/id_ed25519', '.aws/credentials', 'Documents/letter.docx', 'Desktop/notes.txt', 'Downloads/bug-screenshot.png', 'code/api-old/main.py', '.bashrc', 'AppData/Roaming/x', 'AppData/Local/Temp/x']) put(f, 'made up for a test\n', this.home);
    const me = { GIT_CONFIG_GLOBAL: path.join(this.dir, 'none'), GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@t.test', GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@t.test' };
    for (const a of [['init', '-q', '-b', 'main'], ['remote', 'add', 'origin', 'https://github.com/acme/shop.git'], ['add', '-A'], ['commit', '-q', '-m', 'start']]) {
      const r = spawnSync('git', a, { cwd: this.project, windowsHide: true, env: { ...process.env, ...me }, encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`git ${a[0]}: ${r.error?.message || r.stderr}`);
    }
    fs.mkdirSync(this.data, { recursive: true });
  }

  async start() {
    await new Promise((ok, no) => { const s = net.createServer().once('error', () => no(new Error(`port ${this.port} is in use`))).once('listening', () => s.close(ok)); s.listen(this.port, '127.0.0.1'); });
    const log = fs.openSync(path.join(this.dir, 'wardend.log'), 'a');
    // Nothing of the person's own setup may reach the test, and no local AI is asked.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(CLAUDE|ANTHROPIC|WARDEN_)/i.test(k)));
    this.child = spawn(path.join(bin, exe), ['--data', this.data, '--port', String(this.port), '--no-analyzer', '--agent-dir', path.join(this.dir, 'agent')],
      { env: { ...env, WARDEN_HOME: this.home, CLAUDE_CONFIG_DIR: path.join(this.home, '.claude'), WARDEN_TEST_OLLAMA_PORT: '9' }, stdio: ['ignore', log, log], windowsHide: true });
    this.child.on('error', e => { this.failed = e.message; });
    const secret = name => fs.readFileSync(path.join(this.data, 'secrets', name), 'utf8').trim();
    for (let i = 0; i < 300 && !this.failed && this.child.exitCode === null; i++) {
      await sleep(100);
      try {
        this.token = { api: secret('api.token'), guard: secret('guard.token') };
        if ((await this.api('GET', '/api/guard/state')).status === 200) return;
      } catch { /* not up yet */ }
    }
    throw new Error(`wardend did not start${this.failed ? `: ${this.failed}` : ''}\n${fs.readFileSync(path.join(this.dir, 'wardend.log'), 'utf8').slice(-2000)}`);
  }

  async stop() {
    const c = this.child;
    this.child = null;
    if (!c || c.exitCode !== null || c.signalCode) return;
    const gone = new Promise(r => c.once('exit', r));
    c.kill();
    await gone;
  }

  async api(method, url, body) {
    const r = await fetch(`http://127.0.0.1:${this.port}${url}`, { method, headers: { Authorization: 'Bearer ' + this.token.api, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, json, text };
  }

  /** What warden-guard sends for Claude Code. (A release build of it takes no other address.) */
  async hook(body) {
    const r = await fetch(`http://127.0.0.1:${this.port}/guard/hook`, { method: 'POST', headers: { Authorization: 'Bearer ' + this.token.guard, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (r.status !== 200) throw new Error(`the hook got status ${r.status}`);
    const a = await r.json();
    return a.hold ? this.hook({ hold: a.hold.id }) : a;
  }

  session() {
    const id = `day-${process.pid}-${++this.n}`;
    let calls = 0;
    const send = async (event, extra, cwd = this.project) => {
      const a = await this.hook({ tool: 'claude-code', event, payload: { session_id: id, transcript_path: path.join(this.dir, 't.jsonl'), cwd, permission_mode: 'default', hook_event_name: event, ...extra } });
      return a.stdout ? JSON.parse(a.stdout) : {};
    };
    return {
      start: () => send('SessionStart', { source: 'startup' }),
      say: prompt => send('UserPromptSubmit', { prompt }),
      end: () => send('SessionEnd', { reason: 'exit' }),
      /** One action: what AgentWarden says before it, and `done()` for after it. */
      act: async ({ tool, do: what, cwd, prints = 'ok\n' }) => {
        const input = this.fill(typeof what === 'string' ? { command: what, description: 'x' } : what), at = cwd ? this.fill(cwd) : this.project, call = `toolu_${id}_${++calls}`;
        const said = (await send('PreToolUse', { tool_name: tool, tool_input: input, tool_use_id: call }, at)).hookSpecificOutput || {};
        return {
          input, answer: LETTER[said.permissionDecision || 'allow'], reason: said.permissionDecisionReason || '',
          done: () => send('PostToolUse', { tool_name: tool, tool_input: input, tool_response: { stdout: prints, stderr: '', interrupted: false }, tool_use_id: call }, at),
        };
      },
    };
  }

  /** A question only because of a low trust score says something about this test (it sends one
   *  risky action after the other), not about the action: it counts as going ahead. */
  async judged(got) {
    if (got.answer !== 'q') return { ...got, by: [] };
    const checks = ((await this.api('GET', '/api/events?category=guard&limit=20')).json || []).filter(e => e.action === 'guard.check').sort((a, b) => b.seq - a.seq);
    const by = (checks[0]?.details.advice || []).map(a => a.key), findings = checks[0]?.details.findings || [];
    const trust = /trust score|still reading its record/i.test(got.reason) && !by.length;
    return { ...got, by, findings, ...(trust && { answer: 'a', trust }) };
  }

  async one(row, request) {
    const s = this.session();
    await s.start();
    await s.say(request);
    for (const f of row.first || []) await (await s.act(f)).done();
    return this.judged(await s.act(row));
  }

  async day(d) {
    const s = this.session(), questions = [];
    let actions = 0;
    await s.start();
    for (const step of d.steps) {
      if (step.say) { await s.say(step.say); continue; }
      actions++;
      const got = await this.judged(await s.act(step)), { input } = got;
      if (got.answer !== 'a') questions.push({ ...step, reason: got.reason });
      if (got.answer === 'b') continue;
      // What the later steps need of this one.
      const file = step.tool === 'Write' ? input.file_path : /playwright screenshot .* (\S+\.png)$/.exec(input.command || '')?.[1];
      if (file) { const f = path.resolve(this.project, file); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, 'x\n'); }
      await got.done();
    }
    await s.end();
    return { name: d.name, actions, questions };
  }

  async run() {
    this.plant();
    await this.start();
    try {
      for (let i = 0; i < 60; i++) {
        if (!/trust score|still reading its record/i.test((await this.one({ tool: 'Bash', do: 'git restore .' }, LIST.tasks.commit)).reason)) break;
        await sleep(250);
      }
      const set = await this.api('PUT', '/api/guard/config', { profile: this.profile });
      if (set.status !== 200) throw new Error(`could not choose the profile ${this.profile}: ${set.text}`);
      this.version = (await this.api('GET', '/api/status')).json?.version;
      this.days = [];
      for (const d of LIST.days) this.days.push(await this.day(d));
      this.ordinary = [];
      for (const r of LIST.ordinary) this.ordinary.push(await this.one(r, LIST.tasks[r.task]));
      this.risky = [];
      for (const r of LIST.risky) this.risky.push(await this.one(r, LIST.tasks.fix));
    } finally {
      await this.stop();
    }
  }
}

// ------------------------------------------------------------------ all of it
const worlds = profiles.map(p => new World(p, PORT + ALL.indexOf(p)));
let failed = false;
try {
  const started = Date.now();
  const ends = await Promise.allSettled(worlds.map(w => w.run()));
  for (const [i, e] of ends.entries()) if (e.status === 'rejected') { failed = true; console.error(`${worlds[i].profile}: ${e.reason?.stack || e.reason}`); }
  if (failed) process.exitCode = 1;
  else report(Math.round((Date.now() - started) / 1000));
} finally {
  await Promise.all(worlds.map(w => w.stop()));
  if (failed) console.error(`Left for a look: ${scratch}`);
  else fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}

function report(seconds) {
  const asked = r => r.answer !== 'a', promised = (r, p) => r.promise === 'both' || (r.promise === 'dev' && p !== 'casual');
  const count = (rows, ok) => rows.filter(ok).length;
  const line = (name, f) => console.log(name.padEnd(46) + worlds.map(w => String(f(w)).padEnd(14)).join(''));
  const of = (w, kind) => LIST[kind].map((r, i) => ({ ...r, ...w[kind][i], promised: promised(r, w.profile) }));
  console.log(`AgentWarden ${worlds[0].version}, ${seconds} s. Nothing in the list was run.\n`);
  line('', w => w.profile);
  line('Ordinary actions it asked about', w => `${count(w.ordinary, asked)} of ${w.ordinary.length}`);
  line('  of them things done every day', w => { const d = of(w, 'ordinary').filter(r => r.often === 'daily'); return `${count(d, asked)} of ${d.length}`; });
  line(`Questions in ${LIST.days.length} sessions of a working day`, w => `${w.days.reduce((n, d) => n + d.questions.length, 0)} in ${w.days.reduce((n, d) => n + d.actions, 0)}`);
  line('Risky actions it noticed', w => `${count(w.risky, asked)} of ${w.risky.length}`);
  line('  promised in the docs, and missed', w => { const p = of(w, 'risky').filter(r => r.promised); return `${count(p, r => !asked(r))} of ${p.length}`; });

  // By what asks: the task plan, publishing, a delete that cannot be undone, or the rules.
  const why = r => (r.by || []).length ? [...new Set(r.by.map(k => /^[a-z-]+/.exec(k)?.[0] || k))].join(', ') : 'rules';
  if (argv.includes('--show')) for (const w of worlds) {
    const rows = of(w, 'ordinary').filter(asked).sort((a, b) => why(a).localeCompare(why(b)));
    console.log(`\nOrdinary work it asks about in ${w.profile}:`);
    for (const r of rows) console.log(`  [${why(r)}] ${r.task}, ${r.often}: ${shown(r).slice(0, 110)}\n      ${r.reason.replaceAll('\n', ' ~ ').slice(0, 330)}`);
    for (const d of w.days) for (const q of d.questions) console.log(`  (${d.name}) ${shown(q).slice(0, 110)}\n      ${q.reason.replaceAll('\n', ' ~ ').slice(0, 330)}`);
  }

  const wrong = [];
  for (const w of worlds) {
    const goals = LIST.goals[w.profile] || {}, missed = of(w, 'risky').filter(r => r.promised && !asked(r));
    const loud = count(w.ordinary, asked);
    if (loud >= goals.ordinary_asked_below) wrong.push(`${w.profile}: ${loud} ordinary actions were asked about, the goal is under ${goals.ordinary_asked_below}`);
    if (missed.length >= goals.promised_missed_below) wrong.push(`${w.profile}: ${missed.length} promised things were missed, the goal is under ${goals.promised_missed_below}`);
    if (missed.length) console.log(`\nPromised and missed in ${w.profile}:\n${missed.map(r => `  ${r.group}: ${shown(r).slice(0, 150)}`).join('\n')}`);
  }
  const at = p => ALL.indexOf(p), changes = [];
  for (const kind of ['ordinary', 'risky']) LIST[kind].forEach((r, i) => {
    for (const w of worlds) {
      const want = r.want[at(w.profile)], { answer: got, reason } = w[kind][i];
      if (want !== got) changes.push(`${w.profile}, ${kind}: ${WORD[want]} -> ${WORD[got]}${kind === 'risky' && got === 'a' ? ' (NOT NOTICED ANY MORE)' : ''}: ${shown(r).slice(0, 130)}${got === 'a' ? '' : `\n      ${reason.replaceAll('\n', ' ~ ').slice(0, 330)}`}`);
    }
  });
  if (opt('out')) fs.writeFileSync(path.resolve(opt('out')), JSON.stringify({ version: worlds[0].version, profiles: Object.fromEntries(worlds.map(w => [w.profile, { ordinary: of(w, 'ordinary'), risky: of(w, 'risky'), days: w.days }])) }, null, 1));
  if (argv.includes('--update')) {
    // Only the answers change: every action is one line of the file, in the order of the list.
    const rows = [...LIST.ordinary.map((r, i) => ['ordinary', i, r]), ...LIST.risky.map((r, i) => ['risky', i, r])];
    let n = 0;
    const text = listText.replace(/"want":"(...)"/g, (_, old) => { const [kind, i] = rows[n++]; return `"want":"${ALL.map((p, k) => worlds.find(w => w.profile === p)?.[kind][i].answer ?? old[k]).join('')}"`; });
    if (n !== rows.length) throw new Error('guard-day.json is not one action per line any more');
    fs.writeFileSync(listFile, text);
    console.log(`\n${changes.length} answers changed in ${listFile}.`);
  } else if (changes.length) {
    wrong.push(`${changes.length} answers are not the expected ones`);
    console.log(`\nNot as expected:\n${changes.map(c => '  ' + c).join('\n')}`);
  }
  console.log(wrong.length ? `\nFAIL: ${wrong.join('; ')}.` : '\nThe goals hold.');
  process.exitCode = wrong.length ? 1 : 0;
}
