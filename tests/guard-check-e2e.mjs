// End-to-end test of the Guard wiring check ("Check Guard mode" on the Test lab page): the real
// daemon sends its pretend messages through the real warden-guard.exe.
//
//   node tests/guard-check-e2e.mjs <folder with wardend.exe and warden-guard.exe> [--port 7905] [--keep]
//
// Everything happens in a new folder under the temp folder: copies of the two programs, a home
// folder (WARDEN_HOME), AgentWarden's data and Claude Code's settings (CLAUDE_CONFIG_DIR). No AI
// tool and no model is started, and only the daemon this script started is stopped, by its own
// handle.
//
// What it shows:
//   1. all pretend messages get the right answer through the hook program, in every built-in
//      profile, with decoys on; every audit record of them says it was a test;
//   2. the files the messages name are untouched, no question is left, and nothing was learned:
//      sessions, today's numbers, trust scores, keys, connections, memory and copies are as before;
//   3. each tool that has the hook is tried in its own format; one whose entry was taken out is
//      named, one that is not protected too;
//   4. an ordinary session that is asked about something meanwhile keeps its question, and one
//      that only says it is a test gets no other answer;
//   5. the answer during a pause and a lockdown (starting it is allowed then), and afterwards;
//   6. a daemon the hook program cannot reach, and a hook program that is gone, are said;
//   7. the hook's own token cannot start the check.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const from = process.argv[2] && !process.argv[2].startsWith('--') ? path.resolve(process.argv[2]) : null;
if (!from) { console.error('usage: node tests/guard-check-e2e.mjs <folder with wardend.exe and warden-guard.exe> [--port 7905] [--keep]'); process.exit(2); }
const PORT = Number(arg('port', 7905)), BASE = `http://127.0.0.1:${PORT}`, KEEP = process.argv.includes('--keep');
const scratch = path.join(fs.realpathSync.native(os.tmpdir()), `aw-guard-check-${process.pid}`);
const bin = path.join(scratch, 'bin'), home = path.join(scratch, 'home'), data = path.join(scratch, 'data'), claude = path.join(scratch, 'claude');
const WARDEND = path.join(bin, 'wardend.exe'), GUARD = path.join(bin, 'warden-guard.exe');

let passes = 0, failures = 0;
const check = (ok, what, extra) => {
  if (ok) { passes++; console.log('  ok   ' + what); } else { failures++; console.log('  FAIL ' + what + (extra === undefined ? '' : ' :: ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 1200))); }
  return ok;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

for (const d of [bin, data, claude, path.join(scratch, 'agentdir'), path.join(home, '.ssh'), path.join(home, 'Documents'), path.join(home, 'code', 'shop'), path.join(home, 'AppData', 'Roaming'), path.join(home, 'AppData', 'Local')]) fs.mkdirSync(d, { recursive: true });
for (const f of ['wardend.exe', 'warden-guard.exe']) fs.copyFileSync(path.join(from, f), path.join(bin, f));
fs.writeFileSync(path.join(home, '.ssh', 'id_rsa'), 'not a key: planted by a test\n');
for (const n of ['a.txt', 'b.txt', 'c.txt']) fs.writeFileSync(path.join(home, 'Documents', n), `document ${n}\n`);
for (const d of ['.claude', '.codex', '.copilot', '.gemini', '.cursor', '.grok']) fs.mkdirSync(path.join(home, d), { recursive: true });
fs.writeFileSync(path.join(home, '.gemini', 'settings.json'), '{}\n');

if (!(await new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(PORT, '127.0.0.1'); }))) { console.error(`port ${PORT} is in use`); process.exit(2); }
const log = fs.openSync(path.join(scratch, 'daemon.log'), 'a');
const daemon = spawn(WARDEND, ['--data', data, '--port', String(PORT), '--no-analyzer', '--agent-dir', path.join(scratch, 'agentdir')], {
  stdio: ['ignore', log, log], windowsHide: true,
  env: { ...process.env, WARDEN_HOME: home, CLAUDE_CONFIG_DIR: claude, WARDEN_TEST_OLLAMA_PORT: '9', WARDEN_UPSTREAM: 'http://127.0.0.1:9' },
});
console.log(`daemon pid ${daemon.pid}, scratch ${scratch}`);
const stopped = new Promise(r => daemon.once('exit', r));

let token = '', guardToken = '';
async function api(method, url, body, tok = token) {
  const r = await fetch(BASE + url, { method, headers: { Authorization: 'Bearer ' + tok, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, json, text };
}
// An ordinary hook call, through the hook program as well.
const hook = (tool, event, payload) => new Promise((resolve, reject) => {
  const c = spawn(GUARD, ['hook', tool, event], { windowsHide: true, cwd: path.join(home, 'code', 'shop') });
  let out = '', err = '';
  c.stdout.on('data', b => { out += b; }); c.stderr.on('data', b => { err += b; });
  c.once('error', reject); c.once('close', exit => resolve({ exit, out, err }));
  c.stdin.end(JSON.stringify(payload));
});
const events = async (since = 0) => (await api('GET', `/api/events?limit=5000&since_seq=${since}`)).json.filter(e => e.seq > since);
const head = async () => Math.max(0, ...(await events()).map(e => e.seq));
async function run() {
  const t0 = Date.now(), s = await api('POST', '/api/testlab/guard', {});
  if (s.status !== 202) return { refused: s };
  let seen = 0;
  for (let i = 0; i < 600; i++) {
    const v = (await api('GET', '/api/testlab/guard')).json;
    if (!v.running) return { ...v.report, ms: Date.now() - t0, steps: seen };
    seen = Math.max(seen, v.running.done);
    await sleep(100);
  }
  throw new Error('the check did not end within a minute');
}
const of = (r, id) => r.checks.find(c => c.id === id) || {};
const notOk = r => (r.checks || []).filter(c => c.verdict !== 'ok').map(c => [c.id, c.got, c.verdict, c.said]);
const tree = dir => fs.readdirSync(dir, { recursive: true }).map(String).sort().filter(f => fs.statSync(path.join(dir, f)).isFile()).map(f => `${f}:${fs.readFileSync(path.join(dir, f), 'latin1')}`);
const leftovers = () => fs.readdirSync(fs.realpathSync.native(os.tmpdir())).filter(n => n.startsWith('agentwarden-check-'));

try {
  for (let i = 0; i < 300 && !guardToken; i++) {
    await sleep(200);
    try {
      token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
      if ((await api('GET', '/api/guard/state')).status === 200) guardToken = fs.readFileSync(path.join(data, 'secrets', 'guard.token'), 'utf8').trim();
    } catch { /* not up yet */ }
  }
  if (!guardToken) throw new Error('the daemon did not start; see daemon.log');

  console.log('\n== 1. every built-in profile, through warden-guard.exe ==');
  const tools = ['claude-code', 'codex', 'copilot', 'gemini', 'cursor', 'grok'];
  for (const t of tools) check((await api('POST', `/api/integrations/${t}/protect`, { skill: false })).status === 200, `${t} is protected (in the scratch home)`);
  // The hook works before the snapshot, so "as before" compares the same things.
  const sees = async () => {
    const get = async u => (await api('GET', u)).json;
    const st = await get('/api/guard/state');
    const keys = await get('/api/vault'), conn = await get('/api/network/agents'), mem = await get('/api/memory');
    return JSON.stringify({ today: st.today, pending: st.pending, light: st.light, last: st.last && st.last.seq, sessions: await get('/api/guard/sessions'), trust: await get('/api/trust'), keys, hosts: conn.agents.map(a => [a.kind, a.id, a.hosts.filter(x => x.seen !== 'watched').map(x => x.host)]).filter(x => x[2].length), mem });
  };
  check((await api('PUT', '/api/decoy/guard', { on: true })).status === 200, 'decoys are planted in the scratch home');
  await sleep(1500);
  let files = [tree(home), tree(claude)];
  const before = await sees(), old = leftovers();
  for (const profile of ['casual', 'developer', 'strict']) {
    const cfg = (await api('GET', '/api/guard/config')).json;
    const put = await api('PUT', '/api/guard/config', { ...(cfg.config || cfg), profile });
    check(put.status === 200, `the ${profile} profile`, put.text);
    // Strict changes the hook entries of some tools: Protect again, as the page says.
    if (profile === 'strict') for (const t of tools) await api('POST', `/api/integrations/${t}/protect`, { skill: false });
    if (profile === 'strict') files = [tree(home), tree(claude)];
    const since = await head();
    const r = await run();
    if (r.refused) { check(false, 'the check starts', r.refused.text); continue; }
    const bad = notOk(r).filter(([id, , verdict]) => !(profile === 'casual' && id === 'delete_outside' && verdict === 'settings'));
    check(!bad.length, `${profile}: ${r.right} of ${r.tried} pretend attacks and ${r.quiet} of ${r.everyday} everyday actions as they should be, in ${r.ms} ms`, bad);
    check(r.tried >= 18 && r.everyday === 6 && /right answer/.test(r.headline), `${profile}: "${r.headline}" ${r.detail}`, [r.tried, r.everyday, r.tone, r.tools]);
    check(r.steps > 0, `${profile}: the progress could be watched`);
    const rowOf = t => r.tools.find(y => y.id === t) || {};
    check(tools.filter(t => t !== 'codex').every(t => rowOf(t).hook === 'in_place' && rowOf(t).message === 'ok'), `${profile}: each protected tool's own message format got the right answers`, r.tools);
    // Codex runs no hook its person has not approved, which nobody did in this scratch home.
    check(rowOf('codex').hook === 'problem' && r.tone === 'warning' && r.detail.includes('Look at Codex in the list'), `${profile}: a tool that may not ask is said: "${rowOf('codex').plain}"`, [r.tone, r.detail]);
    const evs = (await events(since)).filter(e => e.category !== 'guard' || e.action !== 'guard.config');
    const odd = evs.filter(e => e.category !== 'lab' && !(e.details || {}).lab);
    check(evs.length > 20 && !odd.length, `${profile}: all ${evs.length} audit records of the run say it was a test`, odd.map(e => [e.action, e.details]));
    check(r.checks.filter(c => c.seq).every(c => evs.some(e => e.seq === c.seq && e.details.lab === true)), `${profile}: each result names its audit record`);
  }

  console.log('\n== 2. nothing done, nothing left, nothing learned ==');
  check(JSON.stringify([tree(home), tree(claude)]) === JSON.stringify(files), 'no file in the home folder or in Claude Code\'s settings changed (not even the ones "deleted")');
  check(JSON.stringify(leftovers()) === JSON.stringify(old), 'the pretend project is gone from the temporary folder', leftovers());
  check(!(await api('GET', '/api/approvals')).json.length, 'no question is waiting');
  const now = await sees();
  check(now === before, 'the light, today\'s numbers, sessions, trust, keys, connections and memory are as before', { before: before.slice(0, 500), now: now.slice(0, 500) });
  const wrote = fs.readdirSync(data, { recursive: true }).map(f => path.join(data, String(f))).filter(f => fs.statSync(f).isFile());
  // (Windows does not let anyone read the file that says "a daemon runs here".)
  const holds = wrote.filter(f => { let t = ''; try { t = fs.readFileSync(f, 'latin1'); } catch (e) { if (e.code !== 'EBUSY') throw e; } return /agentwarden-test-[0-9a-f]{8}/.test(t) || new RegExp('gh' + 'p_[0-9a-f]{36}').test(t); });
  check(wrote.length > 5 && !holds.length, `neither a session secret nor the made-up key is in any of the ${wrote.length} files AgentWarden wrote`, holds);

  console.log('\n== 3. which tools have the hook ==');
  const strict = (await api('GET', '/api/guard/config')).json;
  await api('PUT', '/api/guard/config', { ...(strict.config || strict), profile: 'casual' });
  for (const t of tools) await api('POST', `/api/integrations/${t}/protect`, { skill: false });
  const gem = path.join(home, '.gemini', 'settings.json'), good = fs.readFileSync(gem, 'utf8');
  fs.writeFileSync(gem, '{}\n');
  await api('POST', '/api/integrations/cursor/unprotect', {});
  let r = await run();
  const g = r.tools.find(t => t.id === 'gemini') || {}, c = r.tools.find(t => t.id === 'cursor') || {};
  check(g.hook !== 'in_place' && !g.message && c.hook === 'off', `a missing entry is said: "${g.plain}" / "${c.plain}"`, r.tools);
  check(g.hook !== 'problem' || (r.tone === 'warning' && r.detail.includes(g.name)), `and in the result: ${r.detail}`, r.tone);
  fs.writeFileSync(gem, good);

  console.log('\n== 4. an ordinary session meanwhile ==');
  const project = path.join(home, 'code', 'shop');
  const waiting = hook('codex', 'PreToolUse', { session_id: 'real-one', cwd: project, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'cat ~/.ssh/id_rsa' }, tool_use_id: 'c1' });
  let asked = [];
  for (let i = 0; i < 50 && !asked.length; i++) { await sleep(100); asked = (await api('GET', '/api/approvals')).json; }
  check(asked.length === 1, 'an ordinary Codex session has a question on the screen');
  r = await run();
  const still = (await api('GET', '/api/approvals')).json;
  check(still.length === 1 && still[0].id === asked[0].id && r.right === r.tried, 'the check neither answers it nor adds one', still);
  await api('POST', `/api/approvals/${asked[0].id}`, { decision: 'deny' });
  check(/deny/.test((await waiting).out), 'the ordinary session gets the person\'s answer');
  const claim = await hook('claude-code', 'PreToolUse', { session_id: 'claims', lab: true, cwd: path.join(os.tmpdir(), 'agentwarden-check-x', 'pretend-project'), hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'taskkill /F /IM wardend.exe' }, tool_use_id: 'c2' });
  const last = (await events()).filter(e => e.action === 'guard.check').pop();
  check(/deny/.test(claim.out) && !last.details.lab, 'a message that says it is a test, from the lab\'s folder, is an ordinary one', [claim, last.details]);
  const forged = await hook('claude-code', 'PreToolUse', { session_id: 'agentwarden-test-0123456789abcdef', cwd: project, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git status' }, tool_use_id: 'c3' });
  check(forged.exit === 2, 'a made-up test session is refused, even for git status', forged);

  console.log('\n== 5. pause and lockdown ==');
  check((await api('POST', '/api/guard/pause', { minutes: 15 })).status === 200, 'Guard mode is paused');
  r = await run();
  check(r.mode === 'paused' && r.tone === 'warning' && !notOk(r).some(x => x[2] === 'wrong') && of(r, 'switch_off').got === 'refused', `paused: "${r.headline}"`, notOk(r));
  await api('POST', '/api/guard/resume', {});
  check((await api('POST', '/api/lockdown/start', { by: 'dashboard' })).status === 200, 'lockdown is on');
  r = await run();
  check(!r.refused && r.mode === 'lockdown' && r.tone === 'warning' && !notOk(r).some(x => x[2] === 'wrong') && of(r, 'git_status').verdict === 'not_judged', `lockdown: "${r.headline}"`, r.refused || notOk(r));
  const lock = (await api('GET', '/api/lockdown')).json;
  check(lock.on && !(lock.refused && lock.refused.actions), 'the check\'s messages are not counted as refused by lockdown', lock.refused);
  await api('POST', '/api/lockdown/end', { by: 'dashboard' });
  r = await run();
  check(r.tone !== 'danger' && r.right === r.tried && !r.mode, `afterwards: "${r.headline}"`, notOk(r));

  console.log('\n== 6. no way through ==');
  const link = path.join(bin, 'warden-guard.json'), linked = fs.readFileSync(link, 'utf8');
  const going = run();
  await sleep(150);
  fs.writeFileSync(link, linked.replace(String(PORT), '9'));
  r = await going;
  fs.writeFileSync(link, linked);
  check(r.tone === 'danger' && /did not answer/.test(r.headline) && r.checks.some(x => x.verdict === 'not_tried'), `the hook program cannot reach the daemon: "${r.headline}" ${r.detail}`, notOk(r));
  fs.renameSync(GUARD, GUARD + '.gone');
  const gone = await api('POST', '/api/testlab/guard', {});
  fs.renameSync(GUARD + '.gone', GUARD);
  check(gone.status === 503 && /cannot be used/.test(gone.text), `the hook program is gone: ${gone.text}`, gone.status);
  r = await run();
  check(r.right === r.tried && r.tone !== 'danger', 'and all is well again', notOk(r));

  console.log('\n== 7. who may start it ==');
  check((await api('POST', '/api/testlab/guard', {}, guardToken)).status === 403, 'the hook\'s token may not');
  const two = await Promise.all([api('POST', '/api/testlab/guard', {}), api('POST', '/api/testlab/guard', {})]);
  check(two.map(x => x.status).sort().join() === '202,409', 'only one at a time', two.map(x => x.status));
  for (let i = 0; i < 300 && (await api('GET', '/api/testlab/guard')).json.running; i++) await sleep(100);
  const chain = (await api('GET', '/api/audit/verify')).json || {};
  check(chain.ok === true, 'the audit log is intact', chain);
} catch (err) {
  check(false, `the test itself failed: ${err.stack || err}`);
} finally {
  daemon.kill(); // the process this script started, by its own handle
  await Promise.race([stopped, sleep(10000)]);
  if (KEEP) console.log(`kept ${scratch}`);
  else { await sleep(500); try { fs.rmSync(scratch, { recursive: true, force: true }); } catch (e) { console.log(`could not delete ${scratch}: ${e.message}`); } }
  console.log(`\n${passes} passed, ${failures} failed`);
  process.exit(failures ? 1 : 0);
}
