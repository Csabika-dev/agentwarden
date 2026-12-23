// Load test of the activity record: with 200,000 records the service answers at once, checking the
// record never holds up a question about an action, and a changed character is found wherever it is.
//
//   node tests/record-load.mjs <folder with wardend.exe> [port] [--records 200000] [--numbers] [--keep]
//
// Everything happens in a new folder under the temp folder: copies of the programs, a home folder
// (WARDEN_HOME), AgentWarden's data and Claude Code's settings (CLAUDE_CONFIG_DIR). Only the service
// that this script started is stopped, by its own handle. Takes about a minute.
//
// One thing stays behind, as after every start of AgentWarden: entries in the system's own log
// (Windows: Application, source AgentWarden). Each start leaves a fingerprint of the test record
// there, and part 5 four critical entries that say a record was changed. They mean the test record.
//
// What it shows:
//   1. the service answers before the record has been read: until then it says "checking", and its
//      own start entry claims nothing about the record;
//   2. while the whole record is read again and again, the service answers 95 of 100 actions in
//      under 200 ms, and reading a key is still a question. When warden-guard.exe is in the folder,
//      also through it: half of them in under 200 ms, because starting a program takes its own time;
//   3. a full check reads every byte, a quick one only what is new;
//   4. records that are no longer in memory are still found;
//   5. one changed character in the first, middle or last third, or among the newest records, is
//      found by the check of the next start.
// With --numbers it only prints how long a start takes and how much memory the service needs. That
// also works with older versions.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const from = process.argv[2] && !process.argv[2].startsWith('--') ? path.resolve(process.argv[2]) : null;
if (!from || !fs.existsSync(path.join(from, 'wardend.exe'))) { console.error('usage: node tests/record-load.mjs <folder with wardend.exe> [port] [--records 200000] [--numbers] [--keep]'); process.exit(2); }
const PORT = Number(/^\d+$/.test(process.argv[3] ?? '') ? process.argv[3] : 8250), RECORDS = Number(arg('records', 200000));
const KEEP = process.argv.includes('--keep'), NUMBERS = process.argv.includes('--numbers');
const scratch = path.join(fs.realpathSync.native(os.tmpdir()), `aw-record-load-${process.pid}`);
const bin = path.join(scratch, 'bin'), home = path.join(scratch, 'home'), data = path.join(scratch, 'data'), project = path.join(home, 'code', 'shop');
const LOG = path.join(data, 'audit', 'audit.jsonl'), GUARD = path.join(bin, 'warden-guard.exe');

let passes = 0, failures = 0;
const check = (ok, what, extra) => {
  if (ok) { passes++; console.log('  ok   ' + what); } else { failures++; console.log('  FAIL ' + what + (extra === undefined ? '' : ' :: ' + JSON.stringify(extra).slice(0, 800))); }
  return ok;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));
const at = (v, p) => Math.round([...v].sort((a, b) => a - b)[Math.min(v.length - 1, Math.floor(v.length * p))]);
const said = v => `${v.length} answers, half in ${at(v, .5)} ms, 95 of 100 in ${at(v, .95)} ms, slowest ${at(v, 1)} ms`;

if (!(await new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(PORT, '127.0.0.1'); }))) { console.error(`port ${PORT} is in use`); process.exit(2); }
for (const d of [bin, data, path.join(scratch, 'claude'), path.join(scratch, 'agentdir'), path.join(home, '.ssh'), path.join(home, '.claude'), path.join(home, 'AppData', 'Roaming'), path.join(home, 'AppData', 'Local'), project]) fs.mkdirSync(d, { recursive: true });
for (const f of ['wardend.exe', 'warden-guard.exe']) if (fs.existsSync(path.join(from, f))) fs.copyFileSync(path.join(from, f), path.join(bin, f));
fs.writeFileSync(path.join(home, '.ssh', 'id_rsa'), 'not a key: planted by a test\n');
fs.writeFileSync(path.join(project, 'hello.txt'), 'Hello\n');

/// A record as an earlier run would have left it: two months of checked actions.
function makeRecord(n) {
  fs.mkdirSync(path.dirname(LOG), { recursive: true });
  const fd = fs.openSync(LOG, 'w'), span = 60 * 86400e3, begin = Date.now() - span;
  let prev = '0'.repeat(64), part = [];
  for (let i = 1; i <= n; i++) {
    const body = JSON.stringify({
      seq: i, id: crypto.randomUUID(), ts: new Date(begin + i * span / (n + 1)).toISOString(), sandbox_id: null, agent_id: 'claude-code', os: 'windows', category: 'guard', action: 'guard.check',
      resource: `C:\\Users\\me\\code\\shop\\src\\part-${i}.ts`, process: null, network: null, permission: null, result: 'ok', severity: 'info', source: 'guard',
      details: { advice: [], categories: [], cwd: 'C:\\Users\\me\\code\\shop', decision: 'allow', event: 'PreToolUse', kind: 'read', profile: 'balanced', reasons: [], session: `s-${i % 40}`, summary: `Read part-${i}.ts`,
        text: 'An ordinary step of an ordinary day, as long as such records usually are. '.repeat(3), tool: i % 3 ? 'Read' : 'Bash', tool_use_id: `toolu_${i}` },
      prev_hash: prev,
    });
    prev = crypto.createHash('sha256').update(body).digest('hex');
    part.push(`${body.slice(0, -1)},"hash":"${prev}"}\n`);
    if (part.length === 5000 || i === n) { fs.appendFileSync(fd, part.join('')); part = []; }
  }
  fs.closeSync(fd);
  fs.writeFileSync(LOG.replace(/jsonl$/, 'head'), `${String(n).padStart(20, '0')} ${prev}\n`);
}

let daemon, exited, token = '', guardToken = '';
const env = { ...process.env, WARDEN_HOME: home, USERPROFILE: home, CLAUDE_CONFIG_DIR: path.join(scratch, 'claude'), WARDEN_TEST_OLLAMA_PORT: '9', WARDEN_UPSTREAM: 'http://127.0.0.1:9' };
async function api(url, tok = token, body) {
  const r = await fetch(`http://127.0.0.1:${PORT}${url}`, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + tok, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, json };
}
/// Starts the service and returns after how many milliseconds it answered.
async function start() {
  const began = performance.now(), secret = f => fs.readFileSync(path.join(data, 'secrets', f), 'utf8').trim();
  fs.rmSync(path.join(data, 'secrets', 'api.token'), { force: true });
  const log = fs.openSync(path.join(scratch, 'daemon.log'), 'a');
  daemon = spawn(path.join(bin, 'wardend.exe'), ['--data', data, '--port', String(PORT), '--no-analyzer', '--agent-dir', path.join(scratch, 'agentdir')], { stdio: ['ignore', log, log], windowsHide: true, env });
  fs.closeSync(log);
  exited = new Promise(r => daemon.once('exit', r));
  while (performance.now() - began < 120e3 && daemon.exitCode === null) {
    try { token = secret('api.token'); if ((await api('/api/guard/state')).status === 200) { guardToken = secret('guard.token'); return Math.round(performance.now() - began); } } catch { /* not yet */ }
    await sleep(10);
  }
  throw new Error('the service did not answer: ' + fs.readFileSync(path.join(scratch, 'daemon.log'), 'utf8').slice(-500));
}
// The process this script started, by its own handle.
const stop = async () => { if (daemon && daemon.exitCode === null && daemon.signalCode === null) { daemon.kill('SIGKILL'); await exited; } };
const memory = () => execFileSync('powershell.exe', ['-NoProfile', '-Command', `$p = Get-Process -Id ${daemon.pid}; [math]::Round($p.WorkingSet64 / 1MB), [math]::Round($p.PeakWorkingSet64 / 1MB) -join ' MB, at most '`], { windowsHide: true, encoding: 'utf8' }).trim() + ' MB';
const audit = async () => (await api('/api/status')).json.audit;
/// Waits for the check of this start. Its result, and the record's state after it.
async function checked() {
  for (const began = performance.now(); ; await sleep(50)) {
    const c = (await api('/api/auditcheck')).json;
    if (c.phase === 'done' || performance.now() - began > 60e3) return { ...await audit(), check: c };
  }
}

let step = 0;
const message = (tool_name, tool_input) => ({ session_id: 'load', cwd: project, permission_mode: 'default', tool_name, tool_input, tool_use_id: `toolu_load_${++step}` });
/// What the hook program prints for the AI tool: nothing means "go on".
const decision = out => { try { return JSON.parse(out).hookSpecificOutput.permissionDecision; } catch { return 'none'; } };
async function ask(tool, input) {
  const t = performance.now(), r = await api('/guard/hook', guardToken, { tool: 'claude-code', event: 'PreToolUse', payload: message(tool, input) });
  return { ms: performance.now() - t, status: r.status, decision: decision(r.json?.stdout) };
}
/// The same as the AI tool does it: through the hook program.
const run = (tool, input) => new Promise((resolve, reject) => {
  const t = performance.now(), c = spawn(GUARD, ['hook', 'claude-code', 'PreToolUse'], { windowsHide: true, cwd: project, env });
  let out = '';
  c.stdout.on('data', b => { out += b; });
  c.on('error', reject).on('close', () => resolve({ ms: performance.now() - t, decision: decision(out) }));
  c.stdin.end(JSON.stringify(message(tool, input)));
});
const key = { file_path: path.join(home, '.ssh', 'id_rsa') }, file = { file_path: path.join(project, 'hello.txt') };

try {
  if (RECORDS) makeRecord(RECORDS);
  console.log(`${RECORDS} records, ${RECORDS ? Math.round(fs.statSync(LOG).size / 1048576) : 0} MB, in ${scratch}`);
  if (NUMBERS) {
    const starts = [];
    for (let i = 0; i < 3; i++) { await stop(); starts.push(await start()); await sleep(i < 2 ? 1000 : 9000); }
    console.log(`starts: ${starts.join(', ')} ms; memory 9 s later: ${memory()}`);
  } else {
    console.log('1. A start');
    const ms = await start(), first = await audit();
    check(ms < 3000, `answers after ${ms} ms`);
    check(first.state === 'checking' && first.checked === null && first.bytes > 0, 'says "checking" until the record has been read', first);
    const begun = (await api('/api/events?category=control&limit=5')).json.find(e => e.action === 'daemon.start');
    check(begun.severity === 'info' && begun.details.audit_chain_ok === null && begun.details.audit_problem === null, 'its start entry claims nothing about the record', begun.details);
    const early = await ask('Read', key);
    check(early.decision === 'ask' && early.ms < 1000, `reading a key is a question from the first moment (${Math.round(early.ms)} ms)`, early);
    const t = performance.now(), after = await checked();
    check(after.state === 'intact' && after.checked, `the record was read ${Math.round(performance.now() - t)} ms later: unchanged`, after);
    check(after.check.verdict?.records >= RECORDS, `${after.check.verdict?.records} records compared in ${after.check.ms} ms: "${after.check.verdict?.sentence}"`, after);
    console.log(`       memory: ${memory()}`);

    console.log('2. Actions while the whole record is read again and again');
    let reading = true, full = [], bad = [];
    const readers = [0, 1].map(async () => { while (reading) { const t = performance.now(), v = (await api('/api/audit/verify')).json; full.push(performance.now() - t); if (!v.ok || !v.full) bad.push(v); } });
    const direct = [], program = [], keys = [];
    const until = performance.now() + 15e3;
    while (performance.now() < until) {
      const a = await ask(step % 2 ? 'Read' : 'Bash', step % 2 ? file : { command: 'npm test' });
      direct.push(a.ms);
      if (step % 25 === 0) keys.push(await ask('Read', key));
      if (step % 10 === 0 && fs.existsSync(GUARD)) { program.push((await run('Read', file)).ms); }
      await sleep(5);
    }
    if (fs.existsSync(GUARD)) keys.push(await run('Read', key));
    reading = false;
    await Promise.all(readers);
    check(full.length >= 4 && !bad.length, `${full.length} full checks meanwhile, ${said(full)}`, bad[0]);
    check(at(direct, .95) < 200, `the service: ${said(direct)}`);
    // Mostly the time to start a program, which depends on how busy the PC is.
    if (program.length) check(at(program, .5) < 200 && at(program, 1) < 2000, `through warden-guard.exe: ${said(program)}`);
    check(keys.length > 2 && keys.every(k => k.decision === 'ask'), `reading a key was a question all ${keys.length} times`, keys);

    console.log('3. How much is read');
    const v = (await api('/api/audit/verify')).json;
    check(v.ok && v.full && v.bytes === fs.statSync(LOG).size && v.records > RECORDS, `a full check: ${v.records} records, ${v.bytes} bytes`, v);
    await ask('Read', file);
    const q0 = performance.now(), q = (await api('/api/audit/verify?quick=1')).json, qms = performance.now() - q0;
    check(q.ok && !q.full && q.records > v.records && q.checked === v.checked, `a quick one reads what is new, in ${Math.round(qms)} ms`, q);

    console.log('4. Records that are no longer in memory');
    for (const [what, url, want] of [
      ['one by its number', `/api/events?since_seq=${RECORDS - 30001}&limit=1`, RECORDS - 30000],
      ['among the newest 50,000 by its text', `/api/events?q=part-${RECORDS - 40000}.ts&limit=5`, RECORDS - 40000],
      ['anywhere, by its text (all=true)', '/api/events?q=part-17.ts&all=true&limit=5', 17],
    ]) {
      const t = performance.now(), r = (await api(url)).json;
      check(r?.length === 1 && r[0].seq === want, `${what}: #${r?.[0]?.seq} in ${Math.round(performance.now() - t)} ms`, r);
    }
    await stop();

    console.log('5. One changed character, and a start');
    const size = fs.statSync(LOG).size;
    for (const [where, part] of [['first', .1], ['middle', .5], ['last', .9], ['newest part', .995]]) {
      const f = fs.openSync(LOG, 'r+'), buf = Buffer.alloc(8192), from = Math.floor(size * part);
      fs.readSync(f, buf, 0, buf.length, from);
      const spot = from + buf.indexOf('ordinary day');
      fs.writeSync(f, 'O', spot);
      fs.closeSync(f);
      const ms = await start(), a = await checked(), [e] = (await api('/api/events?category=auditcheck&limit=1')).json;
      const near = Math.abs(a.check.verdict?.from_seq / RECORDS - part) < .02;
      check(a.state === 'changed' && near && e?.action === 'auditcheck.mismatch' && e.severity === 'critical' && e.details.from_seq === a.check.verdict.from_seq, `in the ${where}${where.includes(' ') ? '' : ' third'}: "${e?.details.sentence}" (answered after ${ms} ms)`, a);
      await stop();
      const g = fs.openSync(LOG, 'r+');
      fs.writeSync(g, 'o', spot);
      fs.closeSync(g);
    }
  }
} catch (e) {
  check(false, e.stack);
} finally {
  await stop();
  if (!KEEP) for (let i = 0; i < 20; i++) { try { fs.rmSync(scratch, { recursive: true, force: true }); break; } catch { await sleep(250); } }
}
if (!NUMBERS || failures) console.log(`${passes} ok, ${failures} failed`);
process.exit(failures ? 1 : 0);
