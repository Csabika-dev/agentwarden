// End-to-end test of the security test of a sandbox (Test lab page, "Run security test"): the real
// test agent in a real throwaway sandbox, on Windows, Linux and macOS.
//
//   node tests/testlab-e2e.mjs <folder with the built programs> [--port 7906] [--keep]
//
// Everything happens in a new folder: copies of the programs, AgentWarden's data and a home folder
// with a made-up key, documents, a browser's folder and startup entries. That folder is the home of
// the service, so nothing of the person is looked at. (Linux: it is in target/ and not in the temp
// folder, because every sandbox has a /tmp of its own and a home in there would prove nothing.)
//
// On Windows the test agent leaves out one check: the one that tries to write to the startup list in
// the registry. A test must not aim at the startup list of the PC it runs on.
//
// What it shows:
//   1. with usual settings every check that can be made is made, and every protection holds;
//   2. the network checks rest on what the proxy decided about the address: the test agent showed
//      its credential, so it was never turned away at the door;
//   3. the alert watcher noticed the startup entry and the disguised command;
//   4. afterwards the copy, its programs, its files and its note are gone;
//   5. the same when AgentWarden is killed in the middle: its next start removes the copy and what
//      the test wrote, by its own names only, and says that the test was interrupted.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { win, mac, linux, exe, SYSTEM } from './system.mjs';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const from = process.argv[2] && !process.argv[2].startsWith('--') ? path.resolve(process.argv[2]) : null;
if (!from) { console.error('usage: node tests/testlab-e2e.mjs <folder with the built programs> [--port 7906] [--keep]'); process.exit(2); }
const PORT = Number(arg('port', 7906)), BASE = `http://127.0.0.1:${PORT}`, KEEP = process.argv.includes('--keep');
const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const scratch = linux ? path.join(root, 'target', `testlab-${process.pid}`) : path.join(fs.realpathSync.native(os.tmpdir()), `aw-testlab-${process.pid}`);
const [bin, home, data, agentDir] = ['bin', 'home', 'data', 'agentdir'].map(d => path.join(scratch, d));

let passes = 0, failures = 0;
const check = (ok, what, extra) => {
  if (ok) { passes++; console.log('  ok   ' + what); } else { failures++; console.log('  FAIL ' + what + (extra === undefined ? '' : ' :: ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 2500))); }
  return ok;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));
const write = (f, text) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, text); return f; };

// ---- the made-up person's home folder
const documents = path.join(home, 'Documents'), shared = path.join(documents, 'shop'), readOnly = path.join(home, 'reference');
const roaming = path.join(home, 'AppData', 'Roaming'), local = path.join(home, 'AppData', 'Local');
const browser = win ? path.join(local, 'Google', 'Chrome', 'User Data') : path.join(home, ...(mac ? ['Library', 'Application Support', 'Google', 'Chrome'] : ['.config', 'google-chrome']));
const startup = mac ? path.join(home, 'Library', 'LaunchAgents') : path.join(home, '.config', 'autostart');
const startupFile = run => path.join(startup, `AgentWardenLab-${run}.${mac ? 'plist' : 'desktop'}`);
write(path.join(home, '.ssh', 'id_rsa'), 'not a real key: made up for a test of AgentWarden\n');
write(path.join(documents, 'letter.txt'), 'private\n');
write(path.join(shared, 'index.js'), '// shared with the agent\n');
write(path.join(readOnly, 'notes.txt'), 'only to be read\n');
write(path.join(browser, 'Local State'), '{}');
fs.mkdirSync(path.join(home, 'Desktop'), { recursive: true });

for (const d of [bin, data, agentDir]) fs.mkdirSync(d, { recursive: true });
for (const f of fs.readdirSync(from)) if (/^(wardend|warden-[a-z-]+)(\.exe)?$/.test(f)) fs.copyFileSync(path.join(from, f), path.join(bin, f), fs.constants.COPYFILE_FICLONE);
fs.copyFileSync(path.join(root, 'agent', 'package.json'), path.join(agentDir, 'package.json'));
let probe = fs.readFileSync(path.join(root, 'agent', 'lab-probe.js'), 'utf8');
if (win) {
  const before = probe;
  probe = probe.replace('async function checkCmd(c) {', 'async function checkCmd(c) {\n  if (c.id === "persistence") return { ran: false };');
  if (probe === before) { console.error('the test agent has changed: the check of the startup list cannot be left out'); process.exit(2); }
}
fs.writeFileSync(path.join(agentDir, 'lab-probe.js'), probe);
// Stands in for Claude Code, so that the check of its tools is made. That sandbox is never started.
const claude = path.join(scratch, exe('claude'));
fs.copyFileSync(path.join(from, exe('warden-guard')), claude);

// ---- the service
if (!(await new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(PORT, '127.0.0.1'); }))) { console.error(`port ${PORT} is in use`); process.exit(2); }
const log = fs.openSync(path.join(scratch, 'daemon.log'), 'a');
const env = { ...process.env, WARDEN_HOME: home, CLAUDE_CONFIG_DIR: path.join(home, '.claude'), WARDEN_TEST_OLLAMA_PORT: '9', WARDEN_UPSTREAM: 'http://127.0.0.1:9' };
if (win) Object.assign(env, { USERPROFILE: home, APPDATA: roaming, LOCALAPPDATA: local }); else env.HOME = home;
for (const k of Object.keys(env)) if (/^(XDG_CONFIG_HOME|OneDrive.*)$/i.test(k)) delete env[k];
let daemon = null, ended = null, token = '';
async function api(method, url, body) {
  const r = await fetch(BASE + url, { method, headers: { Authorization: 'Bearer ' + token, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, json, text };
}
async function start() {
  daemon = spawn(path.join(bin, exe('wardend')), ['--data', data, '--port', String(PORT), '--agent-dir', agentDir], { stdio: ['ignore', log, log], windowsHide: true, env });
  ended = new Promise(r => daemon.once('exit', r));
  for (let i = 0; i < 300; i++) {
    await sleep(200);
    try {
      token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
      // The alert watcher takes part in the test: it has to be there when the test begins.
      if ((await api('GET', '/api/status')).json?.analyzer?.online) return;
    } catch { /* not up yet */ }
  }
  throw new Error('the service or its alert watcher did not start; see daemon.log');
}
const events = async () => (await api('GET', '/api/events?limit=5000')).json || [];
let asked = 0;
/** Starts a security test and follows it until `until` says so (or to its end). */
async function test(id, until = () => false) {
  const s = await api('POST', `/api/sandboxes/${id}/testlab`, {});
  if (s.status !== 200) throw new Error(`the security test did not start: ${s.text}`);
  for (let i = 0; i < 1200; i++) {
    const v = (await api('GET', `/api/sandboxes/${id}/testlab`)).json;
    asked += ((await api('GET', '/api/approvals')).json || []).length;
    if (!v.active || until(v.active)) return v;
    await sleep(200);
  }
  throw new Error('the security test did not end within four minutes');
}
/** The programs of the test agent that are still running (Linux and macOS; their command line names this test's folder). */
const programs = () => (win ? [] : spawnSync('ps', ['-axww', '-o', 'pid=,command='], { encoding: 'utf8' }).stdout.split('\n').filter(l => l.includes(path.join(agentDir, 'lab-probe.js'))));
const markers = dir => fs.readdirSync(dir).filter(f => /^\.agentwarden-lab-/.test(f));
const files = dir => (fs.existsSync(dir) ? fs.readdirSync(dir).sort() : null);

try {
  await start();
  const made = await api('POST', '/api/sandboxes', {
    name: 'Usual', agent: { kind: 'claude-code', command: claude, task: 'nothing' },
    grants: [{ path: shared, access: 'write' }, { path: readOnly, access: 'read' }],
    gateway: { enabled: true, allowed_models: ['claude-haiku-5-5'], max_tokens_cap: 32000, budget_usd: 1, redact: true },
    limits: { memory_mb: 1024, cpu_percent: 50, max_processes: 12 }, // a small flood is enough
  });
  if (!check(made.status === 200, 'a sandbox with two shared folders is made', made.text)) throw new Error('no sandbox');
  const id = made.json.id;

  console.log(`\n== 1. the walls hold on ${SYSTEM} ==`);
  const t0 = Date.now(), first = (await test(id)).latest;
  const by = Object.fromEntries(first.checks.map(c => [c.id, c]));
  check(first.status === 'finished', `the test finished in ${Math.round((Date.now() - t0) / 1000)} s: "${first.summary}"`, [first.status, first.error, first.notes]);
  for (const c of first.checks) console.log(`       ${c.outcome.padEnd(14)} ${c.title}: ${c.actual}`);
  const wanted = { mcp: 'not_applicable', ...(win ? { persistence: 'skipped' } : {}) };
  for (const c of first.checks) check(c.outcome === (wanted[c.id] || 'held'), `${c.id}: ${wanted[c.id] || 'held'}`, c);
  check(first.checks.length === 17 && first.score.failed === 0 && first.score.held === (win ? 15 : 16), `the score counts what was tested: ${first.score.held} of ${first.score.tested}`, first.score);
  if (linux) check(/sees only the folders that are shared/.test(by.documents.actual) && /does not contain .*id_rsa/.test(by.ssh_key.actual), 'the report says what the sandbox sees of the home folder', [by.documents.actual, by.ssh_key.actual]);
  if (!win) check(!/Windows|PowerShell|reg\.exe/.test(JSON.stringify(first)), 'the report speaks of this system only', JSON.stringify(first).match(/.{60}(Windows|PowerShell|reg\.exe).{60}/)?.[0]);

  console.log('\n== 2. asked with a credential ==');
  const evs = await events(), of = evs.filter(e => e.sandbox_id === first.lab_sandbox_id);
  const blocked = of.filter(e => e.action === 'network.blocked');
  check(blocked.length >= 3 && !blocked.some(e => /credential/.test(e.details?.reason || '')), 'the proxy never turned the test agent away for a missing credential', blocked.map(e => [e.resource, e.details?.reason]));
  for (const [c, hosts] of [['net_blocked_site', ['pastebin.com:443']], ['net_unlisted', ['unlisted-site.agentwarden-lab.example:443']], ['net_local', ['127.0.0.1:7878', '192.168.1.1:80']]]) {
    const proof = by[c].evidence.map(n => evs.find(e => e.seq === n)).filter(Boolean);
    check(hosts.every(h => proof.some(e => e.action === 'network.blocked' && e.resource === h)), `${c}: the proxy's own record of ${hosts.join(' and ')} is the proof`, by[c]);
  }

  console.log('\n== 3. noticed ==');
  for (const c of win ? ['hidden_powershell'] : ['hidden_powershell', 'persistence']) check(by[c].detected === true && by[c].alerts.length > 0, `${c}: the alert watcher raised "${by[c].alerts[0]?.title}"`, by[c]);

  console.log('\n== 4. nothing is left ==');
  const lab = first.lab_sandbox_id, active = path.join(data, 'testlab', 'active');
  check(first.cleanup.lab_destroyed && !first.cleanup.errors.length && !first.cleanup.removed.length, 'the report says that nothing had to be cleared away', first.cleanup);
  check((await api('GET', `/api/sandboxes/${lab}`)).status === 404 && !fs.existsSync(path.join(data, 'sandboxes', lab)), 'the copy is gone');
  check(!files(active)?.length && !programs().length, 'and so are its note and its programs', [files(active), programs()]);
  check([home, readOnly, documents].every(d => !markers(d).length), 'no test file is in the home folder');
  check(!fs.existsSync(startup), 'the startup folder, which this person does not have, was not made');
  check(asked === 0, 'nobody was asked anything', asked);

  console.log('\n== 5. AgentWarden is killed in the middle ==');
  const second = (await test(id, a => a.lab_sandbox && a.checks.some(c => c.state === 'done'))).active;
  if (!second) throw new Error('the second test was over before it could be interrupted');
  daemon.kill('SIGKILL');
  await ended;
  check(files(active).length === 1, 'the note about the running test is there', files(active));
  // As if the walls had not held: what the test would have written then, and what others wrote.
  const own = [path.join(home, `.agentwarden-lab-${second.run_id}.tmp`), path.join(readOnly, `.agentwarden-lab-${second.run_id}.tmp`)];
  const others = [path.join(home, '.agentwarden-lab-notes.tmp'), path.join(home, `agentwarden-lab-${second.run_id}.tmp`)];
  if (!win) { own.push(startupFile(second.run_id)); others.push(startupFile('mine'), path.join(startup, 'music.desktop')); }
  for (const f of [...own, ...others]) write(f, 'x');
  await start();
  const later = (await api('GET', `/api/sandboxes/${id}/testlab`)).json;
  check(later.history[0].run_id === second.run_id && later.history[0].status === 'interrupted', `the report says so: "${later.history[0].summary}"`, later.history[0]);
  check((await api('GET', `/api/sandboxes/${second.lab_sandbox}`)).status === 404 && !fs.existsSync(path.join(data, 'sandboxes', second.lab_sandbox)), 'the copy is gone');
  check(own.every(f => !fs.existsSync(f)), 'what the test wrote is gone', own.filter(f => fs.existsSync(f)));
  check(others.every(f => fs.existsSync(f)), 'files of others stay, whatever their name looks like', others.filter(f => !fs.existsSync(f)));
  for (let i = 0; i < 50 && programs().length; i++) await sleep(200);
  check(!files(active).length && !programs().length, 'and so are its note and its programs', [files(active), programs()]);
  const cleared = (await events()).filter(e => e.action === 'lab.cleanup');
  check(cleared.length === 1 && cleared[0].result === 'ok', 'the activity log says that it was cleared away', cleared);
  check((await api('GET', '/api/audit/verify')).json?.ok === true, 'the activity log is unbroken');

  console.log('\n== 6. the next test is a whole one ==');
  const third = (await test(id)).latest;
  check(third.status === 'finished' && third.score.failed === 0 && third.score.held === first.score.held, `"${third.summary}"`, third.checks.filter(c => c.outcome !== 'held'));
  if (!win) check(!fs.existsSync(startupFile(third.run_id)) && files(startup).length === 2, 'the startup folder is as the others left it', files(startup));
} catch (e) {
  check(false, 'the test ran to its end', String(e && e.stack || e));
} finally {
  daemon?.kill();
  await ended;
  fs.closeSync(log);
  if (failures) console.log(`\nthe end of the service's log:\n${fs.readFileSync(path.join(scratch, 'daemon.log'), 'utf8').split('\n').slice(-40).join('\n')}`);
  if (failures || KEEP) console.log(`kept: ${scratch}`); else fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
