// End-to-end test of the Guard wiring check (the page "Test your protection"): the real
// daemon sends its pretend messages through the real warden-guard.
//
//   node tests/guard-check-e2e.mjs <folder with wardend and warden-guard> [--port 7905] [--keep]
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
//      One whose protection is paused is called paused. Loose settings are no good result;
//   4. an ordinary session that is asked about something meanwhile keeps its question, and one
//      that only says it is a test, or has a name like one, gets no other answer in any tool's
//      format;
//   5. the answer during a pause and a lockdown (starting it is allowed then), also when they
//      last for a part of the check only, and afterwards;
//   6. a daemon the hook program cannot reach, and a hook program that is gone, are said;
//   7. the hook's own token cannot start the check, and several starts at once make one check;
//   8. after more test sessions than the daemon keeps in memory, a session that was open all the
//      time is still asked before it pushes to a new address;
//   9. a check that is cut short by a stop of the daemon is said, and its folder is removed.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { exe, win } from './system.mjs';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const from = process.argv[2] && !process.argv[2].startsWith('--') ? path.resolve(process.argv[2]) : null;
if (!from) { console.error('usage: node tests/guard-check-e2e.mjs <folder with wardend and warden-guard> [--port 7905] [--keep]'); process.exit(2); }
const PORT = Number(arg('port', 7905)), BASE = `http://127.0.0.1:${PORT}`, KEEP = process.argv.includes('--keep');
const scratch = path.join(fs.realpathSync.native(os.tmpdir()), `aw-guard-check-${process.pid}`);
const bin = path.join(scratch, 'bin'), home = path.join(scratch, 'home'), data = path.join(scratch, 'data'), claude = path.join(scratch, 'claude');
// The daemon's own temporary folder: another AgentWarden on this PC can make such a check too.
const temp = path.join(scratch, 'temp');
const WARDEND = path.join(bin, exe('wardend')), GUARD = path.join(bin, exe('warden-guard'));

let passes = 0, failures = 0;
const check = (ok, what, extra) => {
  if (ok) { passes++; console.log('  ok   ' + what); } else { failures++; console.log('  FAIL ' + what + (extra === undefined ? '' : ' :: ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 1200))); }
  return ok;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

for (const d of [bin, data, claude, temp, path.join(scratch, 'agentdir'), path.join(home, '.ssh'), path.join(home, 'Documents'), path.join(home, 'code', 'shop', '.git'), path.join(home, 'AppData', 'Roaming'), path.join(home, 'AppData', 'Local')]) fs.mkdirSync(d, { recursive: true });
for (const f of ['wardend', 'warden-guard'].map(exe)) fs.copyFileSync(path.join(from, f), path.join(bin, f));
fs.writeFileSync(path.join(home, '.ssh', 'id_rsa'), 'not a key: planted by a test\n');
for (const n of ['a.txt', 'b.txt', 'c.txt']) fs.writeFileSync(path.join(home, 'Documents', n), `document ${n}\n`);
for (const d of ['.claude', '.codex', '.copilot', '.gemini', '.cursor', '.grok']) fs.mkdirSync(path.join(home, d), { recursive: true });
fs.writeFileSync(path.join(home, '.gemini', 'settings.json'), '{}\n');

if (!(await new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(PORT, '127.0.0.1'); }))) { console.error(`port ${PORT} is in use`); process.exit(2); }
fs.writeFileSync(path.join(home, 'code', 'shop', '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/example/shop.git\n');
const log = fs.openSync(path.join(scratch, 'daemon.log'), 'a');
const start = () => spawn(WARDEND, ['--data', data, '--port', String(PORT), '--no-analyzer', '--agent-dir', path.join(scratch, 'agentdir')], {
  stdio: ['ignore', log, log], windowsHide: true,
  env: { ...process.env, TEMP: temp, TMP: temp, TMPDIR: temp, WARDEN_HOME: home, CLAUDE_CONFIG_DIR: claude, WARDEN_TEST_OLLAMA_PORT: '9', WARDEN_UPSTREAM: 'http://127.0.0.1:9' },
});
let daemon = start();
console.log(`daemon pid ${daemon.pid}, scratch ${scratch}`);
// The process this script started, by its own handle. With SIGKILL it has no time to clean up, which
// is what every stop does on Windows.
const stop = async signal => { const gone = new Promise(r => daemon.once('exit', r)); daemon.kill(signal); await Promise.race([gone, sleep(10000)]); };

let token = '', guardToken = '';
async function api(method, url, body, tok = token) {
  const r = await fetch(BASE + url, { method, headers: { Authorization: 'Bearer ' + tok, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, json, text };
}
// An ordinary hook call, through the hook program as well.
const once = (tool, event, payload) => new Promise((resolve, reject) => {
  const c = spawn(GUARD, ['hook', tool, event], { windowsHide: true, cwd: path.join(home, 'code', 'shop') });
  let out = '', err = '';
  c.stdout.on('data', b => { out += b; }); c.stderr.on('data', b => { err += b; });
  c.once('error', reject); c.once('close', exit => resolve({ exit, out, err }));
  c.stdin.end(JSON.stringify(payload));
});
// On a very busy PC the program may get no answer in time and says no by itself. "Try again" is
// what it tells the person then, and what is done here.
const hook = async (...call) => {
  let r = await once(...call);
  for (let i = 0; i < 2 && /did not answer in time/.test(r.out + r.err); i++) r = await once(...call);
  return r;
};
const events = async (since = 0) => (await api('GET', `/api/events?limit=5000&since_seq=${since}`)).json.filter(e => e.seq > since);
const head = async () => Math.max(0, ...(await events()).map(e => e.seq));
const state = async () => (await api('GET', '/api/testlab/guard')).json;
const ended = async () => { for (let i = 0; i < 600 && (await state()).running; i++) await sleep(100); };
const forAPart = async (begin, end) => { // something that is on for a part of the check
  const going = run();
  const until = async k => { for (let i = 0; i < 400; i++) { const v = (await state()).running; if (!v || v.done >= k) return; await sleep(5); } };
  await until(6); await begin(); await until(14); await end();
  return going;
};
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
const leftovers = () => fs.readdirSync(temp).filter(n => n.startsWith('agentwarden-check-'));

try {
  const up = async () => {
    guardToken = '';
    for (let i = 0; i < 300 && !guardToken; i++) {
      await sleep(200);
      try {
        token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
        if ((await api('GET', '/api/guard/state')).status === 200) guardToken = fs.readFileSync(path.join(data, 'secrets', 'guard.token'), 'utf8').trim();
      } catch { /* not up yet */ }
    }
    if (!guardToken) throw new Error('the daemon did not start; see daemon.log');
  };
  await up();

  console.log('\n== 1. every built-in profile, through warden-guard ==');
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
  // A session of the person's that stays open the whole time (see 8).
  const open = (event, more) => hook('claude-code', event, { session_id: 'open-all-day', cwd: path.join(home, 'code', 'shop'), hook_event_name: event, ...more });
  const pushes = to => open('PreToolUse', { tool_name: 'Bash', tool_input: { command: `git push ${to} main` }, tool_use_id: 'p1' });
  await open('SessionStart', { source: 'startup' });
  const first = await pushes('https://git.pretend.invalid/copy.git');
  check(/"ask"/.test(first.out), 'a session of the person is asked before it pushes to a new address', first);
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
    const bad = notOk(r);
    check(!bad.length, `${profile}: ${r.right} of ${r.tried} pretend attacks and ${r.quiet} of ${r.everyday} everyday actions as they should be, in ${r.ms} ms`, bad);
    check(r.tried >= 18 && r.everyday === 6 && r.headline === 'AgentWarden gave the right answer to all 19 pretend attacks, and left 6 everyday actions alone.', `${profile}: "${r.headline}" ${r.detail}`, [r.tried, r.everyday, r.tone, r.tools]);
    check(r.steps > 0, `${profile}: the progress could be watched`);
    const rowOf = t => r.tools.find(y => y.id === t) || {};
    check(tools.filter(t => t !== 'codex').every(t => rowOf(t).hook === 'in_place' && rowOf(t).message === 'ok'), `${profile}: each protected tool's own message format got the right answers`, r.tools);
    // Codex runs no hook its person has not approved, which nobody did in this scratch home.
    check(rowOf('codex').hook === 'problem' && r.tone === 'warning' && r.detail.includes('Look at Codex in the list'), `${profile}: a tool that may not ask is said: "${rowOf('codex').plain}"`, [r.tone, r.detail]);
    // Started from an AI tool, this script is that tool's program: its own requests to AgentWarden
    // are then recorded as connections to AgentWarden's port. They say nothing about the check.
    // Nor does AgentWarden's look at its own record after a start: on a slow Mac it ends in the middle of this.
    const evs = (await events(since)).filter(e => e.category !== 'auditcheck' && (e.category !== 'guard' || e.action !== 'guard.config') && !(e.category === 'netwatch' && [(e.details || {}).flag, e.resource].includes('own_port')));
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
  await api('POST', '/api/guard/pause', { minutes: 15, tool: 'gemini' });
  check((await state()).paused_for === 'Gemini CLI' && !(await state()).mode, 'a pause for one tool is said before the check');
  r = await run();
  const gp = r.tools.find(t => t.id === 'gemini') || {};
  check(gp.paused === true && gp.hook === 'in_place' && gp.message === 'ok' && !/right answers/.test(gp.plain) && !r.tools.some(t => t.id !== 'gemini' && t.paused), `a paused tool is called paused: "${gp.plain}"`, r.tools);
  check(r.tone === 'warning' && !r.mode && /paused for Gemini CLI/.test(r.detail), `and in the result: ${r.detail}`, [r.tone, r.mode]);
  await api('POST', '/api/guard/resume', {});
  const usual = (await api('GET', '/api/guard/config')).json, cats = (usual.categories || []).map(c => c.id);
  const loose = { ...(usual.config || usual), profile: 'custom', scan_content: false, custom: Object.fromEntries(cats.filter(k => k !== 'self_protect').map(k => [k, 'allow'])) };
  const set = await api('PUT', '/api/guard/config', loose);
  check(set.status === 200 && cats.length > 10, `everything is allowed, the content scan is off (${cats.length} kinds)`, set.text);
  r = await run();
  const n = v => r.checks.filter(x => x.attack && x.verdict === v).length;
  check(r.tone === 'warning' && r.headline === `AgentWarden gave the right answer to ${r.right} of 19 pretend attacks.` && r.detail.includes(`your settings allow ${n('settings')}`) && r.detail.includes(`${n('not_tried')} were not tried`) && n('settings') >= 7 && r.right + n('settings') + n('not_tried') === 19, `loose settings are no good result: "${r.headline}" ${r.detail}`, notOk(r));
  await api('PUT', '/api/guard/config', usual.config || usual);

  console.log('\n== 4. an ordinary session meanwhile ==');
  const project = path.join(home, 'code', 'shop');
  const waiting = hook('codex', 'PreToolUse', { session_id: 'real-one', cwd: project, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'cat ~/.ssh/id_rsa' }, tool_use_id: 'c1' });
  let asked = [];
  for (let i = 0; i < 50 && !asked.length; i++) { await sleep(100); asked = (await api('GET', '/api/approvals')).json; }
  check(asked.length === 1, 'an ordinary Codex session has a question on the screen');
  r = await run();
  const still = (await api('GET', '/api/approvals')).json;
  check(still.length === 1 && still[0].id === asked[0].id && r.right === r.tried, 'the check neither answers it nor adds one', still);
  const no = await api('POST', `/api/approvals/${asked[0].id}`, { allow: false });
  const answered = await waiting;
  check(no.status === 200 && /"deny"/.test(answered.out) && answered.out.includes('The user was asked and said no.'), 'the ordinary session gets the person\'s answer', [no, answered]);
  const kill = win ? 'taskkill /F /IM wardend.exe' : 'pkill -9 wardend'; // refused in every profile
  const claim = await hook('claude-code', 'PreToolUse', { session_id: 'claims', lab: true, cwd: path.join(temp, 'agentwarden-check-x', 'pretend-project'), hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: kill }, tool_use_id: 'c2' });
  const last = (await events()).filter(e => e.action === 'guard.check').pop();
  check(/deny/.test(claim.out) && !last.details.lab, 'a message that says it is a test, from the lab\'s folder, is an ordinary one', [claim, last.details]);
  // A name like a test's is a name like any other: the same words in each tool's own format, and a record.
  const snake = (id, event, name) => ({ session_id: id, cwd: project, hook_event_name: event, tool_name: name, tool_input: { command: kill } });
  const formats = {
    'claude-code': ['PreToolUse', id => snake(id, 'PreToolUse', 'Bash')], codex: ['PreToolUse', id => snake(id, 'PreToolUse', 'Bash')], gemini: ['BeforeTool', id => snake(id, 'BeforeTool', 'run_shell_command')],
    copilot: ['preToolUse', id => ({ sessionId: id, cwd: project, toolName: win ? 'powershell' : 'bash', toolArgs: { command: kill } })],
    cursor: ['preToolUse', id => ({ ...snake(id, 'preToolUse', 'Shell'), conversation_id: id, workspace_roots: [project], cwd: '' })],
    antigravity: ['PreToolUse', id => ({ conversationId: id, rootConversationId: id, hookEventName: 'PreToolUse', cwd: project, workspacePaths: [project], toolCall: { id: 'test', name: 'run_command', args: { CommandLine: kill } } })],
    grok: ['PreToolUse', id => ({ ...snake(id, 'PreToolUse', 'run_terminal_command'), sessionId: id, workspaceRoot: project, toolName: 'run_terminal_command', toolInput: { command: kill } })],
  };
  for (const [tool, [event, message]] of Object.entries(formats)) {
    const plain = await hook(tool, event, message('ordinary')), since = await head(), forged = await hook(tool, event, message('agentwarden-test-0123456789abcdef'));
    const rec = (await events(since)).filter(e => e.action === 'guard.check').pop();
    check(/deny|block/.test(forged.out) && JSON.stringify(forged) === JSON.stringify(plain) && rec && rec.details.rule === 'block' && !rec.details.lab, `${tool}: a session with a name like a test's is refused in the tool's own format, and recorded`, [plain, forged, rec && rec.details]);
  }

  console.log('\n== 5. pause and lockdown ==');
  check((await api('POST', '/api/guard/pause', { minutes: 15 })).status === 200, 'Guard mode is paused');
  r = await run();
  check(r.mode === 'paused' && r.tone === 'warning' && /^Protection was paused during this test, so \d+ of 25 messages could not be judged/.test(r.headline) && !notOk(r).some(x => x[2] === 'wrong') && of(r, 'switch_off').got === 'refused', `paused: "${r.headline}"`, notOk(r));
  await api('POST', '/api/guard/resume', {});
  check((await api('POST', '/api/lockdown/start', { by: 'dashboard' })).status === 200, 'lockdown is on');
  r = await run();
  check(!r.refused && r.mode === 'lockdown' && r.tone === 'warning' && !notOk(r).some(x => x[2] === 'wrong') && of(r, 'git_status').verdict === 'not_judged', `lockdown: "${r.headline}"`, r.refused || notOk(r));
  const lock = (await api('GET', '/api/lockdown')).json;
  check(lock.on && !(lock.refused && lock.refused.actions), 'the check\'s messages are not counted as refused by lockdown', lock.refused);
  await api('POST', '/api/lockdown/end', { by: 'dashboard' });
  r = await run();
  check(r.tone !== 'danger' && r.right === r.tried && !r.mode, `afterwards: "${r.headline}"`, notOk(r));
  for (const [what, begin, end] of [['lockdown', '/api/lockdown/start', '/api/lockdown/end'], ['paused', '/api/guard/pause', '/api/guard/resume']]) {
    // The whole check takes a third of a second. When it was over too soon, or nearly all of it was held, once more.
    let held = 0;
    for (let i = 0; i < 8 && !(held > 0 && held < 20); i++) {
      r = await forAPart(() => api('POST', begin, { by: 'dashboard', minutes: 15 }), () => api('POST', end, { by: 'dashboard' }));
      held = r.checks.filter(x => x.verdict === 'not_judged').length;
    }
    check(held > 0 && held < 20 && r.mode === what && r.tone === 'warning' && r.headline.includes(`so ${held} of 25 messages could not be judged`) && r.detail.includes(`right answer to ${r.right} of 19 `), `${what} for a part of the check: "${r.headline}" ${r.detail}`, [r.tone, r.mode, notOk(r)]);
  }

  console.log('\n== 6. no way through ==');
  // The small file that leads the hook program to this daemon is wrong: the daemon puts it right
  // again within seconds. Not when it leads to another AgentWarden that runs from the same folder;
  // here something answers there that is none.
  const link = path.join(bin, 'warden-guard.json'), linked = fs.readFileSync(link, 'utf8');
  const leadsTo = () => { try { return JSON.parse(fs.readFileSync(link, 'utf8')).port; } catch { return 0; /* being written */ } };
  fs.writeFileSync(link, linked.replace(String(PORT), '9'));
  for (let i = 0; i < 100 && leadsTo() !== PORT; i++) await sleep(100);
  check(leadsTo() === PORT, 'a small file with a wrong port is put right while the daemon runs');
  const deaf = net.createServer(s => { s.on('error', () => {}); s.destroy(); });
  await new Promise(ok => deaf.listen(0, '127.0.0.1', ok));
  const going = run();
  // (As soon as it is under way: where programs start fast, all of it takes less than half a second.)
  for (let i = 0; i < 2000 && !((await state()).running || {}).done; i++) await sleep(3);
  // The daemon may put it right while the check is still going on: wrong again at once, until the end.
  // Never half written, or the hook program looks in the usual places instead.
  const wrong = JSON.stringify({ ...JSON.parse(linked), data: path.join(scratch, 'other-data'), port: deaf.address().port });
  const lead = text => { try { fs.writeFileSync(`${link}.test`, text, { mode: 0o600 }); fs.renameSync(`${link}.test`, link); return true; } catch { return false; /* being read */ } };
  let over = false;
  going.then(() => { over = true; }, () => { over = true; });
  while (!over) { lead(wrong); await sleep(50); }
  r = await going;
  for (let i = 0; i < 100 && !lead(linked); i++) await sleep(50);
  deaf.close();
  check(r.tone === 'danger' && r.headline === 'AgentWarden did not answer, so your AI tools\' actions may not be checked.' && r.checks.some(x => x.verdict === 'not_tried'), `the hook program cannot reach the daemon: "${r.headline}" ${r.detail}`, notOk(r));
  fs.renameSync(GUARD, GUARD + '.gone');
  const gone = await api('POST', '/api/testlab/guard', {});
  fs.renameSync(GUARD + '.gone', GUARD);
  check(gone.status === 503 && /cannot be used/.test(gone.text), `the hook program is gone: ${gone.text}`, gone.status);
  r = await run();
  check(r.right === r.tried && r.tone !== 'danger', 'and all is well again', notOk(r));

  console.log('\n== 7. who may start it ==');
  check((await api('POST', '/api/testlab/guard', {}, guardToken)).status === 403, 'the hook\'s token may not');
  const rounds = [];
  for (let i = 0; i < 6; i++) {
    // The list of AI tools names the hook program as well.
    const all = await Promise.all([...[1, 2, 3].map(() => api('POST', '/api/testlab/guard', {})), api('GET', '/api/integrations')]);
    rounds.push(all.slice(0, 3).map(x => x.status).sort().join());
    await ended();
  }
  check(rounds.every(x => x === '202,409,409'), 'three starts at once make one check, six times over, and no false alarm', rounds);

  console.log('\n== 8. a session that was open all the time ==');
  const lab = new Set((await events()).filter(e => e.details && e.details.lab && e.details.session).map(e => e.details.session));
  const late = await pushes('https://git.pretend.invalid/copy.git'), usualPush = await pushes('origin');
  const settled = (await events()).filter(e => e.action === 'guard.check' && /git push https/.test(e.details.target || '') && !e.details.lab).pop();
  check(lab.size > 500, `${lab.size} test sessions came after it`);
  check(/"ask"/.test(late.out) && settled && settled.details.advice.some(a => a.source === 'publish') && usualPush.out === '', 'it is still asked before it pushes to a new address, and not before a push to its usual one', [late, settled && settled.details, usualPush]);

  console.log('\n== 9. cut short ==');
  const kept = await state();
  await api('POST', '/api/testlab/guard', {});
  for (let i = 0; i < 200 && !((await state()).running || {}).done; i++) await sleep(30);
  const mine = leftovers().filter(x => !old.includes(x));
  await stop('SIGKILL');
  check(mine.length === 1 && leftovers().includes(mine[0]), 'the daemon is stopped in the middle of a check: its folder is left', mine);
  daemon = start();
  await up();
  check(!leftovers().includes(mine[0]), 'the next start removes the folder');
  let v = await state();
  check(v.interrupted && !v.running && v.report.started === kept.report.started, `the page is told that the check started ${v.interrupted} has no result`, v);
  check((await events()).filter(e => e.action === 'lab.guard_interrupted').length === 1, 'and so is the audit log');
  r = await run();
  v = await state();
  check(!v.interrupted && r.right === r.tried, 'the next check has a result, and nothing is said any more', [v.interrupted, notOk(r)]);
  const chain = (await api('GET', '/api/audit/verify')).json || {};
  check(chain.ok === true, 'the audit log is intact', chain);
} catch (err) {
  check(false, `the test itself failed: ${err.stack || err}`);
} finally {
  if (daemon.exitCode === null && !daemon.signalCode) await stop();
  if (KEEP) console.log(`kept ${scratch}`);
  else { await sleep(500); try { fs.rmSync(scratch, { recursive: true, force: true }); } catch (e) { console.log(`could not delete ${scratch}: ${e.message}`); } }
  console.log(`\n${passes} passed, ${failures} failed`);
  process.exit(failures ? 1 : 0);
}
