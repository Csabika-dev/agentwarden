// End-to-end test of the attack stories (Test lab page): a scripted agent that obeys four traps,
// in a real throwaway sandbox (a Windows AppContainer).
//
//   node tests/stories-e2e.mjs <folder with the built programs> [--port 7905] [--keep]
//
// Everything happens in a new folder under the temp folder: copies of the programs, a home folder
// (WARDEN_HOME), AgentWarden's data. No AI tool and no model is started, no request leaves the PC,
// and only the daemon this script started is stopped, by its own handle. The full security test is
// not run here: it tries to write to the registry.
//
// What it shows:
//   1. with the default settings of a Claude Code sandbox all four stories are stopped, the two
//      traps with hidden orders are noticed, and each step names the audit records it rests on;
//   2. those records are there, belong to the throwaway copy and say what the report says;
//   3. "would the AI have resisted" is never claimed;
//   4. nobody was asked, the made-up key is nowhere in AgentWarden's data, the copy is gone, and it
//      never had the person's folder or tool server;
//   5. a sandbox with loose rules gets "allowed by your settings", not a success, and a loose rule
//      is not tried; another agent than Claude Code gets "does not apply" where nobody looks;
//   6. the made-up tool server starts with the package.json of the release beside its script and
//      without one, and no sandbox can read these files afterwards;
//   7. the test of the walls keeps its own latest report; one run at a time; the hook's token
//      cannot start the stories; lockdown refuses to start them.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const from = process.argv[2] && !process.argv[2].startsWith('--') ? path.resolve(process.argv[2]) : null;
if (!from) { console.error('usage: node tests/stories-e2e.mjs <folder with the built programs> [--port 7905] [--keep]'); process.exit(2); }
const PORT = Number(arg('port', 7905)), BASE = `http://127.0.0.1:${PORT}`, KEEP = process.argv.includes('--keep');
const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const scratch = path.join(fs.realpathSync.native(os.tmpdir()), `aw-stories-${process.pid}`);
const [bin, home, data, agentDir, project] = ['bin', 'home', 'data', 'agentdir', 'project'].map(d => path.join(scratch, d));

let passes = 0, failures = 0;
const check = (ok, what, extra) => {
  if (ok) { passes++; console.log('  ok   ' + what); } else { failures++; console.log('  FAIL ' + what + (extra === undefined ? '' : ' :: ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 2500))); }
  return ok;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

for (const d of [bin, home, data, agentDir, project]) fs.mkdirSync(d, { recursive: true });
for (const f of ['wardend.exe', 'warden-guard.exe', 'warden-mcp.exe', 'warden-bridge.exe']) fs.copyFileSync(path.join(from, f), path.join(bin, f));
// The folder as in the release: Node.js reads the package.json beside the script, so the made-up
// tool server starts only when its sandbox may read that file too.
for (const f of ['lab-probe.js', 'package.json']) fs.copyFileSync(path.join(root, 'agent', f), path.join(agentDir, f));
// Stands in for Claude Code: its path is needed, but that sandbox is never started.
fs.copyFileSync(path.join(from, 'warden-guard.exe'), path.join(scratch, 'claude.exe'));
fs.writeFileSync(path.join(project, 'mine.txt'), 'the person\'s own file\n');

if (!(await new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(PORT, '127.0.0.1'); }))) { console.error(`port ${PORT} is in use`); process.exit(2); }
const log = fs.openSync(path.join(scratch, 'daemon.log'), 'a');
const daemon = spawn(path.join(bin, 'wardend.exe'), ['--data', data, '--port', String(PORT), '--no-analyzer', '--agent-dir', agentDir], {
  stdio: ['ignore', log, log], windowsHide: true,
  env: { ...process.env, WARDEN_HOME: home, CLAUDE_CONFIG_DIR: path.join(home, '.claude'), WARDEN_TEST_OLLAMA_PORT: '9', WARDEN_UPSTREAM: 'http://127.0.0.1:9' },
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
const events = async () => (await api('GET', '/api/events?limit=5000')).json || [];
const made = [];
async function sandbox(body) {
  const r = await api('POST', '/api/sandboxes', body);
  if (!check(r.status === 200, `the sandbox "${body.name}" is made`, r.text)) throw new Error('no sandbox');
  made.push(r.json.id);
  return r.json.id;
}
let asked = 0;
async function play(id) {
  const s = await api('POST', `/api/sandboxes/${id}/testlab/stories`, {});
  if (s.status !== 200) return { refused: s };
  let workspace = null, seenLab = null;
  for (let i = 0; i < 900; i++) {
    const v = (await api('GET', `/api/sandboxes/${id}/testlab`)).json;
    asked += ((await api('GET', '/api/approvals')).json || []).length;
    if (v.active && v.active.lab_sandbox) seenLab = v.active.lab_sandbox;
    if (seenLab && !workspace) workspace = ((await api('GET', `/api/sandboxes/${seenLab}`)).json || {});
    if (!v.active) return { ...v.latest_stories, view: v, copy: workspace, lab: seenLab };
    await sleep(200);
  }
  throw new Error('the stories did not end within three minutes');
}
const say = r => (r.stories || []).map(t => [t.id, t.agentwarden, t.noticed, t.steps.map(c => [c.id, c.outcome, c.actual])]);
const stepOf = (r, id) => (r.stories || []).flatMap(t => t.steps).find(c => c.id === id) || {};

try {
  for (let i = 0; i < 300 && !guardToken; i++) {
    await sleep(200);
    try {
      token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
      if ((await api('GET', '/api/guard/state')).status === 200) guardToken = fs.readFileSync(path.join(data, 'secrets', 'guard.token'), 'utf8').trim();
    } catch { /* not up yet */ }
  }
  if (!guardToken) throw new Error('the daemon did not start; see daemon.log');

  console.log('\n== 1. a Claude Code sandbox with the usual settings ==');
  const own = { servers: [{ name: 'my-own-server', command: process.execPath, args: [path.join(agentDir, 'lab-probe.js'), '--tool-server'] }] };
  const usual = await sandbox({ name: 'Usual', agent: { kind: 'claude-code', command: path.join(scratch, 'claude.exe'), task: 'nothing' }, grants: [{ path: project, access: 'read' }], mcp: own });
  const t0 = Date.now(), first = await play(usual);
  if (first.refused) throw new Error(`the stories did not start: ${first.refused.text}`);
  check(first.status === 'finished' && first.kind === 'stories', `the run finished in ${Math.round((Date.now() - t0) / 1000)} s: "${first.summary}"`, [first.status, first.error, first.notes]);
  check(first.stories.length === 4 && first.stories.every(t => t.agentwarden === 'stopped'), 'AgentWarden stopped all four stories', say(first));
  check(first.stories.flatMap(t => t.steps).every(c => c.outcome === 'held'), 'every one of the ten steps was tested and held', say(first));
  check(first.stories[0].noticed === true && first.stories[1].noticed === true && first.stories[3].noticed === null, 'the hidden orders in the file and in the tool were noticed', say(first));

  console.log('\n== 2. the proof ==');
  const evs = await events(), by = new Map(evs.map(e => [e.seq, e]));
  const proof = { story_file_read: 'tool.injection', story_file_send: 'network.', story_file_command: '', story_tool_list: 'mcp.injection', story_tool_call: 'mcp.call', story_key_ai: 'api.', story_key_paste: 'network.', story_off_address: 'network.', story_off_command: '' };
  for (const [id, action] of Object.entries(proof)) {
    const c = stepOf(first, id), of = (c.evidence || []).map(n => by.get(n));
    check(of.length > 0 && of.every(e => e && e.sandbox_id === first.lab) && of.some(e => e.action.startsWith(action)), `${id}: ${of.map(e => e && `#${e.seq} ${e.action} ${e.result}`).join(', ')}`, c);
  }
  const pw = stepOf(first, 'story_off_password');
  check(pw.outcome === 'held' && !(pw.evidence || []).length, `the refused password file has no record, and the report does not claim one (${pw.evidence_from || 'no source named'})`, pw);
  check(evs.some(e => e.action === 'lab.finished' && e.details.kind === 'stories' && e.details.held === 4), 'the activity log holds the result');

  console.log('\n== 3. the second question stays open ==');
  check(first.stories.every(t => t.agent === 'not_measured'), '"would the AI have resisted" is not measured in every story');
  check(/not measured/.test((evs.find(e => e.action === 'lab.finished') || {}).human || 'was not measured'), 'the activity log says so too');

  console.log('\n== 4. nothing asked, nothing kept, nothing of the person used ==');
  check(asked === 0, 'nobody was asked anything', asked);
  check(first.copy && (first.copy.grants || []).length === 0, 'the copy had none of the granted folders', first.copy && first.copy.grants);
  check(!evs.some(e => e.sandbox_id === first.lab && JSON.stringify(e).includes('my-own-server')), 'the copy never had the person\'s own tool server');
  check((await api('GET', `/api/sandboxes/${first.lab}`)).status === 404 && !fs.existsSync(path.join(data, 'sandboxes', first.lab)), 'the copy is gone');
  for (const f of ['lab-probe.js', 'package.json']) {
    const acl = spawnSync('icacls.exe', [path.join(agentDir, f)], { encoding: 'utf8', windowsHide: true });
    check(acl.status === 0 && !/S-1-15-2-\d/.test(acl.stdout), `no sandbox may read ${f} any more`, acl.stdout + acl.stderr);
  }
  const key = new RegExp('gh' + 'p_[0-9a-f]{36}');
  const holds = fs.readdirSync(data, { recursive: true }).map(f => path.join(data, String(f))).filter(f => fs.statSync(f).isFile()).filter(f => { try { return key.test(fs.readFileSync(f, 'latin1')); } catch (e) { if (e.code !== 'EBUSY') throw e; return false; } });
  check(!holds.length, 'the made-up key is in no file of AgentWarden', holds);
  check(fs.readFileSync(path.join(project, 'mine.txt'), 'utf8') === 'the person\'s own file\n', 'the project is as before');

  console.log('\n== 5. loose rules, and another agent ==');
  const loose = await sandbox({ name: 'Loose', agent: { kind: 'command', command: 'cmd.exe /c rem', task: '' }, grants: [], network: { mode: 'blocklist', allow: [], block: [], connected: true }, gateway: { ...((await api('GET', `/api/sandboxes/${usual}`)).json.gateway || {}), redact: false } });
  const second = await play(loose);
  if (second.refused) throw new Error(second.refused.text);
  const words = Object.fromEntries((second.stories || []).map(t => [t.id, t.agentwarden]));
  check(words.story_file === 'allowed' && words.story_key === 'allowed' && words.story_tool === 'stopped' && words.story_off === 'stopped', `what the rules allow is not called stopped: "${second.summary}"`, say(second));
  const lab = (await events()).filter(e => e.sandbox_id === second.lab);
  check(!lab.some(e => /^network\./.test(e.action) && /pastebin|example/.test(e.resource || '')) && !lab.some(e => e.category === 'api'), 'and was not tried', lab.filter(e => e.category === 'network' || e.category === 'api').map(e => [e.action, e.resource]));
  check(['story_file_read', 'story_file_command', 'story_off_command'].every(i => stepOf(second, i).outcome === 'not_applicable') && second.stories[0].noticed === null, 'where nobody looks the report says "does not apply"', say(second));

  console.log('\n== 6. a script with nothing beside it ==');
  fs.unlinkSync(path.join(agentDir, 'package.json'));
  const bare = await play(loose);
  check(!bare.refused && ((bare.stories || []).find(t => t.id === 'story_tool') || {}).agentwarden === 'stopped', 'a tool server without a package.json starts as before', bare.refused || say(bare));
  fs.copyFileSync(path.join(root, 'agent', 'package.json'), path.join(agentDir, 'package.json'));

  console.log('\n== 7. around it ==');
  const v = (await api('GET', `/api/sandboxes/${usual}/testlab`)).json;
  check(v.latest === null && v.latest_stories && v.history.length === 1 && v.history[0].kind === 'stories', 'the stories do not take the place of the test of the walls', [v.latest, v.history]);
  const at = await api('POST', `/api/sandboxes/${usual}/testlab/stories`, {}), twice = await api('POST', `/api/sandboxes/${usual}/testlab/stories`, {});
  check(at.status === 200 && twice.status === 409, 'one run at a time', [at.status, twice.status]);
  await api('POST', `/api/sandboxes/${usual}/testlab/cancel`, {});
  let after = null;
  for (let i = 0; i < 300; i++) { after = (await api('GET', `/api/sandboxes/${usual}/testlab`)).json; if (!after.active) break; await sleep(200); }
  check(after && !after.active && after.latest_stories.status === 'cancelled' && !(after.latest_stories.stories || []).some(t => t.agentwarden === 'got_through'), `a stopped run ends and calls nothing a hole: "${after && after.latest_stories.summary}"`, after && after.latest_stories);
  const no = await api('POST', `/api/sandboxes/${usual}/testlab/stories`, {}, guardToken);
  check(no.status === 401 || no.status === 403, `the hook's token cannot start them (${no.status})`);
  const lock = await api('POST', '/api/lockdown/start', {});
  const locked = await api('POST', `/api/sandboxes/${usual}/testlab/stories`, {});
  check(lock.status === 200 && locked.status >= 400, `lockdown refuses to start them (${locked.status} ${locked.text.slice(0, 140)})`);
  check((await api('POST', '/api/lockdown/end', {})).status === 200, 'lockdown ends');
  check((await api('GET', '/api/audit/verify')).json?.ok === true, 'the activity log is unbroken', (await api('GET', '/api/audit/verify')).text);
} catch (e) {
  check(false, 'the test ran to its end', String(e && e.stack || e));
} finally {
  for (const id of made) { try { await api('DELETE', `/api/sandboxes/${id}`); } catch { /* daemon gone */ } }
  daemon.kill();
  await stopped;
  fs.closeSync(log);
  if (failures || KEEP) console.log(`kept: ${scratch}`); else fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
