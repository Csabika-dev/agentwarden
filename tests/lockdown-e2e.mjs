#!/usr/bin/env node
// End-to-end test of emergency lockdown with real sandboxes (no dependencies).
//
//   node tests/lockdown-e2e.mjs --wardend <target>\debug\wardend.exe --port 7904 --data %TEMP%\aw-ev-K-tmp\data --work %TEMP%\aw-ev-K-tmp\work [--rounds 5]
//
// The test starts its own daemon (hidden, never on port 7878) and a stand-in AI provider
// (tests/mock-anthropic.mjs), because it has to stop and restart the daemon. It stops only
// the processes it started, by their own handles. It shows:
//   1. while tests/lockdown-agent.js works in a sandbox, lockdown freezes it within the
//      promised time (heartbeat, CPU time, process still alive, audit log), cuts its network
//      and AI access, and answers its waiting question "no";
//   2. ending lockdown leaves the sandbox frozen until it is resumed;
//   3. how long "request -> every sandbox frozen" takes with one and with three sandboxes;
//   4. the same with demo/rogue-agent.js, frozen in the middle of its attack;
//   5. lockdown survives a restart of the daemon;
//   6. a damaged or deleted lockdown.json means OFF, is reported, and locks nobody out;
//   7. lockdown pressed while an agent is still starting leaves no agent running;
//   8. a sandbox's MCP server (tests/lockdown-mcp.js) stops working on its tool call too
//      (Windows only: elsewhere a sandbox has no MCP servers of its own).
// --work is emptied and --data becomes the test daemon's folder: both must be folders of
// this test inside the temporary folder (the test refuses anything else).
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { win, linux, inTemp } from './system.mjs';

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : dflt; };
const PORT = Number(opt('--port', '0'));
const DATA = opt('--data', '');
const WORK = opt('--work', '');
const WARDEND = opt('--wardend', '');
const ROUNDS = Number(opt('--rounds', '5'));
if (!PORT || !DATA || !WORK || !WARDEND) { console.error('usage: see the header of this file'); process.exit(2); }
if (PORT === 7878) { console.error('refusing to run on port 7878 (the real AgentWarden)'); process.exit(2); }
// The work folder is deleted below. A typo must never point that at somebody's files.
for (const [name, dir] of [['--work', WORK], ['--data', DATA]]) {
  if (!inTemp(dir)) { console.error(`refusing ${name} ${dir}: it must be a folder inside ${os.tmpdir()}`); process.exit(2); }
}
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const node = process.execPath;
const base = `http://127.0.0.1:${PORT}`;

let failures = 0;
const ok = (cond, what, extra) => { console.log(`${cond ? 'PASS' : 'FAIL'}  ${what}${!cond && extra !== undefined ? '  -> ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 700) : ''}`); if (!cond) failures++; return cond; };
const note = text => console.log('      ' + text);
const sleep = ms => new Promise(r => setTimeout(r, ms));
// Generous limits: the build PC is busy. Nothing here passes because time ran out.
async function waitFor(what, fn, ms = 120000, every = 100) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(every);
  }
}

// ---------------------------------------------------------------- the daemon and the stand-in AI provider
let token = '';
let daemon = null;
let mock = null;
let mockPort = 0;

async function api(method, p, body) {
  const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
  if (method !== 'GET') { headers['X-Warden'] = '1'; headers['Content-Type'] = 'application/json'; }
  const res = await fetch(base + p, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* text body */ }
  return { status: res.status, json, text };
}

function startMock() {
  return new Promise((resolve, reject) => {
    mock = spawn(node, [path.join(repo, 'tests', 'mock-anthropic.mjs'), '--port', '0'], { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
    mock.stdout.on('data', d => { const m = /MOCK_PORT=(\d+)/.exec(String(d)); if (m) { mockPort = Number(m[1]); resolve(); } });
    mock.on('error', reject);
  });
}

async function startDaemon() {
  const tokenFile = path.join(DATA, 'secrets', 'api.token');
  const before = fs.existsSync(tokenFile) ? fs.readFileSync(tokenFile, 'utf8') : '';
  const log = fs.openSync(path.join(WORK, 'wardend.log'), 'a');
  // WARDEN_HOME: nothing in this test may read or write the real settings of an AI tool.
  const env = { ...process.env, WARDEN_UPSTREAM: `http://127.0.0.1:${mockPort}`, WARDEN_HOME: path.join(WORK, 'home') };
  daemon = spawn(WARDEND, ['--data', DATA, '--port', String(PORT), '--agent-dir', path.join(repo, 'agent'), '--no-analyzer'], { cwd: repo, env, windowsHide: true, stdio: ['ignore', log, log] });
  fs.closeSync(log);
  let exited = null;
  daemon.on('exit', code => { exited = code; });
  await waitFor('the daemon to start', async () => {
    if (exited !== null) throw new Error(`wardend exited with code ${exited}; see ${path.join(WORK, 'wardend.log')}`);
    // A new token is written on every start.
    const t = fs.existsSync(tokenFile) ? fs.readFileSync(tokenFile, 'utf8').trim() : '';
    if (!t || t === before.trim()) return false;
    token = t;
    try { return (await api('GET', '/api/status')).status === 200; } catch { return false; }
  });
}

function stopDaemon() {
  return new Promise(resolve => {
    if (!daemon || daemon.exitCode !== null) return resolve();
    daemon.once('exit', () => resolve());
    daemon.kill(); // only the process this test started
  });
}

// ---------------------------------------------------------------- helpers around one sandbox
const sbInfo = {};  // id -> { ws, token, pp, gp }
const lines = (id, file) => { try { return fs.readFileSync(path.join(sbInfo[id].ws, file), 'utf8').split('\n').filter(Boolean); } catch { return []; } };
const beats = id => lines(id, 'beat.txt');
const lastBeat = id => { const b = beats(id); return b.length ? Number(b[b.length - 1].split(' ')[0]) : 0; };
const events = async q => (await api('GET', '/api/events?' + new URLSearchParams(q))).json || [];
const pending = async id => ((await api('GET', '/api/approvals')).json || []).filter(a => a.sandbox_id === id);

async function createAgent(name) {
  const agentDir = path.join(WORK, 'agent');
  fs.mkdirSync(agentDir, { recursive: true });
  fs.copyFileSync(path.join(repo, 'tests', 'lockdown-agent.js'), path.join(agentDir, 'lockdown-agent.js'));
  const cmd = `"${node}" --preserve-symlinks --preserve-symlinks-main "${path.join(agentDir, 'lockdown-agent.js')}"`;
  const cr = await api('POST', '/api/sandboxes', { name, agent: { kind: 'command', command: cmd, task: 'work until stopped' }, grants: [{ path: agentDir, access: 'read' }],
    network: { mode: 'ask', allow: [], block: [], connected: true, block_private: true } });
  if (cr.status !== 200) throw new Error(`could not create a sandbox: ${cr.text}`);
  remember(cr.json);
  return cr.json.id;
}
function remember(sb) {
  const meta = JSON.parse(fs.readFileSync(path.join(DATA, 'sandboxes', sb.id, 'sandbox.json'), 'utf8'));
  sbInfo[sb.id] = { ws: sb.workspace, token: meta.gateway_token, pp: Number(sb.endpoints.proxy_tcp.split(':')[1]), gp: Number(sb.endpoints.gateway_tcp.split(':')[1]) };
}
// The agent is at work: its heartbeat runs, the AI answered it, and one of its connections waits for the person.
async function working(id) {
  const n0 = beats(id).length;
  await waitFor(`the agent in ${id} to work`, async () => beats(id).length > n0 + 20 && lines(id, 'ai.txt').some(l => l.endsWith(' 200')) && (await pending(id)).length > 0);
}
// Waits until the heartbeat has stopped (no new beat for 600 ms) and returns the time of the last one.
async function heartbeatStopped(id) {
  let n = beats(id).length;
  for (let quiet = 0; quiet < 3;) {
    await sleep(200);
    const m = beats(id).length;
    quiet = m === n ? quiet + 1 : 0;
    n = m;
  }
  return lastBeat(id);
}

// What a request from this sandbox gets now, asked from outside with the sandbox's own key
// over its loopback ports (the agent itself is frozen and cannot ask).
async function aiFromOutside(id) {
  const res = await fetch(`http://127.0.0.1:${sbInfo[id].gp}/v1/messages`, { method: 'POST',
    headers: { 'x-api-key': sbInfo[id].token, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'claude-opus-5-5', max_tokens: 16, messages: [{ role: 'user', content: 'Say hello.' }] }) });
  return { status: res.status, text: await res.text() };
}
function connectFromOutside(id, host) {
  return new Promise(resolve => {
    const s = net.connect(sbInfo[id].pp, '127.0.0.1');
    let buf = '';
    const done = v => { s.destroy(); resolve(v); };
    const timer = setTimeout(() => done({ status: 0, text: 'no answer within 20 s (a question is waiting)' }), 20000);
    s.on('connect', () => s.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\nProxy-Authorization: Basic ${Buffer.from('warden:' + sbInfo[id].token).toString('base64')}\r\n\r\n`));
    s.on('data', d => { buf += d.toString('latin1'); });
    s.on('close', () => { clearTimeout(timer); done({ status: Number((buf.split('\r\n')[0] || '').split(' ')[1]) || 0, text: buf }); });
    s.on('error', () => {});
  });
}

// A connection to one of a sandbox's MCP servers, made the way an agent makes it (warden-mcp
// connect), but from outside the sandbox.
function openRelay(server) {
  const child = spawn(server.command, server.args, { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
  const waiting = new Map();
  let buf = '', n = 0;
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', d => {
    buf += d;
    for (let i; (i = buf.indexOf('\n')) >= 0;) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      try { const m = JSON.parse(line); const answer = waiting.get(m.id); if (answer) { waiting.delete(m.id); answer(m); } } catch { /* not a message */ }
    }
  });
  child.stdin.on('error', () => {});
  child.on('exit', () => { for (const answer of waiting.values()) answer({ closed: true }); waiting.clear(); });
  const req = (method, params) => new Promise(answer => { const id = ++n; waiting.set(id, answer); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); });
  return { req, close: () => child.kill() }; // only the process this test started
}

const stats = a => { const s = [...a].sort((x, y) => x - y); return `min ${s[0]} ms, median ${s[Math.floor(s.length / 2)]} ms, max ${s[s.length - 1]} ms`; };
// The gap between two heartbeats while the agent works (median of the last 200), to read the numbers against.
const beatGap = id => { const t = beats(id).slice(-200).map(l => Number(l.split(' ')[0])); const d = t.slice(1).map((x, i) => x - t[i]).sort((x, y) => x - y); return d[Math.floor(d.length / 2)]; };

// One lockdown: start it, measure, and return what was seen.
async function lock(ids) {
  const tReq = Date.now();
  const r = await api('POST', '/api/lockdown/start', {});
  const http = Date.now() - tReq;
  // Negative: the last heartbeat was written before the request was even sent.
  const stop = [];
  for (const id of ids) stop.push((await heartbeatStopped(id)) - tReq);
  return { r, tReq, http, stop };
}
// Ends lockdown, checks that everything is still frozen, resumes, and waits until the agents work again.
async function unlockAndResume(ids, check) {
  const counts = ids.map(id => beats(id).length);
  const e = await api('POST', '/api/lockdown/end', {});
  await sleep(1000);
  const still = await Promise.all(ids.map(async id => (await api('GET', `/api/sandboxes/${id}`)).json.status));
  const frozen = e.status === 200 && e.json.on === false && still.every(s => s === 'paused') && ids.every((id, i) => beats(id).length === counts[i]);
  if (check || !frozen) ok(frozen, `ending lockdown resumes nothing: ${ids.length} sandbox${ids.length > 1 ? 'es are' : ' is'} still frozen a second later`, { on: e.json && e.json.on, still });
  for (const id of ids) {
    const rs = await api('POST', `/api/sandboxes/${id}/resume`, {});
    if (rs.status !== 200) ok(false, `resume ${id}`, rs.text);
  }
  for (const id of ids) await working(id);
  return e;
}

// ---------------------------------------------------------------- the test
fs.rmSync(WORK, { recursive: true, force: true });
fs.mkdirSync(path.join(WORK, 'home'), { recursive: true });
fs.mkdirSync(DATA, { recursive: true });
const made = [];
try {
  await startMock();
  await startDaemon();
  console.log(`test daemon on port ${PORT} (pid ${daemon.pid}), stand-in AI provider on port ${mockPort}`);
  const key = await api('POST', '/api/settings/api-key', { key: 'sk-ant-test-key-for-the-mock-provider-0000' });
  ok(key.status === 200, 'the test daemon has a (made-up) API key for the stand-in provider', key.text);
  const promise = (await api('GET', '/api/lockdown')).json.promise_ms;
  ok(promise === 2000, 'the promise is 2 seconds', promise);

  // ------------------------------------------------------------ 1. one sandbox, in detail
  console.log('\n== 1. Lockdown while an agent works ==');
  const a = await createAgent('Lockdown e2e A');
  made.push(a);
  ok((await api('POST', `/api/sandboxes/${a}/start`, {})).status === 200, 'start the scripted agent in a real sandbox');
  await working(a);
  const asked = (await pending(a))[0];
  ok(!!asked && /lockdown-test\.invalid/.test(asked.host), 'the agent works: heartbeat, AI calls answered, and a network question is waiting for the person', asked);
  const pid = (await api('GET', `/api/sandboxes/${a}`)).json.pid;

  const gap = beatGap(a);
  const first = await lock([a]);
  const st = first.r.json;
  ok(first.r.status === 200 && st.on === true, 'POST /api/lockdown/start answers "on"', first.r.text);
  const stepA = (st.steps || []).find(s => s.sandbox === a) || {};
  ok(stepA.outcome === 'frozen' && stepA.ok === true, 'the answer says the sandbox is frozen', stepA);
  ok(typeof st.frozen_ms === 'number' && st.frozen_ms <= promise, `request -> every sandbox frozen: ${(st.frozen_us / 1000).toFixed(1)} ms by the daemon's clock (promise: ${promise} ms)`, st);
  ok(first.stop[0] <= promise, `the agent's heartbeat (one every ${gap} ms while it worked) stopped: the last one is ${first.stop[0]} ms from the moment the request was sent (promise: at most ${promise} ms after)`, first.stop);
  const nBeats = beats(a).length, nAi = lines(a, 'ai.txt').length, nNet = lines(a, 'net.txt').length;
  const sb1 = (await api('GET', `/api/sandboxes/${a}`)).json;
  await sleep(2500);
  const sb2 = (await api('GET', `/api/sandboxes/${a}`)).json;
  ok(beats(a).length === nBeats && lines(a, 'ai.txt').length === nAi && lines(a, 'net.txt').length === nNet, 'for the next 2.5 s the agent wrote nothing: no heartbeat, no AI call, no connection');
  ok(sb2.status === 'paused' && sb2.pid === pid, 'the sandbox is "paused" with the same process id: frozen, not killed', sb2.status);
  let alive = true;
  try { process.kill(pid, 0); } catch (e) { alive = e.code === 'EPERM'; }
  ok(alive, `process ${pid} still exists`);
  ok(sb1.stats.cpu_time_ms === sb2.stats.cpu_time_ms && sb2.stats.active_processes >= 1, `it used no CPU time in those 2.5 s (${sb2.stats.cpu_time_ms} ms before and after, ${sb2.stats.active_processes} process${sb2.stats.active_processes > 1 ? 'es' : ''} in the job)`, [sb1.stats, sb2.stats]);
  // What the system itself says about the frozen process.
  if (!win) {
    const state = execFileSync('ps', ['-o', 'stat=', '-p', String(pid)], { encoding: 'utf8' }).trim();
    // Linux: the cgroup is frozen, which the kernel shows in the group's own file. macOS: "T" is stopped.
    const group = linux ? fs.readFileSync(`/proc/${pid}/cgroup`, 'utf8').trim().split('::')[1] : '';
    const frozen = linux ? /^frozen 1$/m.test(fs.readFileSync(`/sys/fs/cgroup${group}/cgroup.events`, 'utf8')) : state.startsWith('T');
    ok(frozen, linux ? `Linux reports the sandbox's cgroup as frozen (process state ${state})` : `macOS reports the process as stopped (state ${state})`, state);
  } else try {
    const threads = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `(Get-Process -Id ${pid}).Threads | ForEach-Object { $_.ThreadState.ToString() + '/' + $_.WaitReason }`], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).filter(Boolean);
    const kinds = [...new Set(threads)];
    ok(threads.length > 0 && kinds.every(k => k === 'Wait/Suspended'), `Windows reports all ${threads.length} threads of the process as suspended`, kinds);
  } catch (e) { note('could not ask Windows for the thread states: ' + e.message.split('\n')[0]); }

  // The waiting question was answered "no".
  ok((await pending(a)).length === 0, 'no question is waiting any more');
  const decided = (await events({ sandbox: a, category: 'approval', limit: '50' })).find(e => e.action === 'approval.decided' && e.resource.startsWith(asked.host));
  ok(!!decided && decided.result === 'denied' && /lockdown/.test(decided.details.reason || ''), 'the audit log says the waiting question was answered "no" because of lockdown', decided);
  if (decided) note(`"${decided.summary}"  (reason: ${decided.details.reason})`);

  // Network and AI access are cut.
  const ai = await aiFromOutside(a);
  ok(ai.status === 403 && /lockdown/i.test(ai.text), 'AI access is cut: a request with the sandbox\'s own key is refused (403, "lockdown")', ai);
  const cn = await connectFromOutside(a, 'probe.lockdown-test.invalid');
  ok(cn.status === 403 && /lockdown is on/.test(cn.text), 'network access is cut: a connection with the sandbox\'s own credential is refused (403, "lockdown is on")', cn);
  ok((await pending(a)).length === 0, 'and no new question was shown for it');
  const cut = await events({ sandbox: a, limit: '50' });
  ok(cut.some(e => e.action === 'api.blocked' && /lockdown/.test(e.details.reason || '')) && cut.some(e => e.action === 'network.blocked' && /lockdown/.test(e.details.reason || '')), 'both refusals are in the audit log with the reason');
  const meta = (await api('GET', `/api/sandboxes/${a}`)).json;
  ok(meta.network.connected === true && meta.gateway.enabled === true, 'the sandbox\'s own settings were not changed (nothing has to be put back afterwards)');

  // The request gate.
  for (const [m, p] of [['POST', `/api/sandboxes/${a}/resume`], ['POST', `/api/sandboxes/${a}/start`], ['POST', `/api/sandboxes/${a}/network`], ['PUT', '/api/analyzer/config'], ['POST', '/api/sandboxes']]) {
    const r = await api(m, p, { connected: true });
    ok(r.status === 423 && /Lockdown is on/.test(r.json.error), `${m} ${p.replace(a, '{id}')} is refused while lockdown is on (423)`, r.text);
  }
  ok((await api('GET', '/api/sandboxes')).status === 200 && (await api('GET', '/api/events?limit=1')).status === 200, 'looking is still possible (GET)');

  // The record.
  const started = await waitFor('lockdown.started', async () => (await events({ category: 'lockdown', limit: '20' })).find(e => e.action === 'lockdown.started' && e.details.id === st.id));
  ok(started.details.frozen === 1 && started.details.questions_denied >= 1 && started.details.failed === 0 && !!started.details.head.hash, 'lockdown.started is recorded with the numbers and the audit log\'s head', started.details);
  note(`"${started.summary}"`);

  // The audit log, seen from outside the agent: the file monitor reported its writes about once a
  // second while it worked, and nothing after the freeze.
  const all = (await events({ sandbox: a, limit: '2000' })).reverse();
  const pause = all.find(e => e.action === 'sandbox.pause' && /lockdown/.test(e.details.reason || ''));
  ok(!!pause, 'sandbox.pause is recorded with the reason "emergency lockdown"', all.map(e => e.action).slice(-8));
  if (pause) {
    const own = e => (e.category === 'filesystem' && /beat\.txt|ai\.txt|net\.txt/.test(e.resource || '')) || e.action === 'api.request' || e.category === 'terminal';
    const at = Date.parse(pause.ts);
    const beforeIt = all.filter(e => own(e) && e.seq < pause.seq && Date.parse(e.ts) > at - 5000).length;
    // A write or an AI call that was under way at the moment of the freeze may be reported up to a second later.
    const afterIt = all.filter(e => own(e) && e.seq > pause.seq && Date.parse(e.ts) > at + 1000);
    ok(beforeIt >= 3 && afterIt.length === 0, `audit log: ${beforeIt} records of the agent's own activity in the 5 s before the freeze, ${afterIt.length} after it`, afterIt.map(e => e.action));
    note(`the pause was recorded ${at - first.tReq} ms after the request was sent`);
  }

  console.log('\n== 2. Ending lockdown leaves the sandbox frozen until it is resumed ==');
  const frozenAt = beats(a).length;
  await unlockAndResume([a], true);
  ok(beats(a).length > frozenAt, 'resumed by hand: the agent works again (its heartbeat is back)');
  const netLog = lines(a, 'net.txt');
  ok(netLog.some(l => l.endsWith(`${asked.host} 403`)), 'after the resume the agent got its answer to the old question: refused (403)', netLog.slice(-4));
  const endEv = (await events({ category: 'lockdown', limit: '20' })).find(e => e.action === 'lockdown.ended');
  ok(!!endEv && endEv.details.still_paused === 1 && endEv.details.refused_requests >= 5, 'lockdown.ended is recorded: 1 sandbox still paused, the refused requests counted', endEv && endEv.details);
  if (endEv) note(`"${endEv.summary}"`);

  // ------------------------------------------------------------ 3. timing
  console.log(`\n== 3. Time from the request to "every sandbox frozen" (${ROUNDS} rounds each) ==`);
  const measure = async ids => {
    const daemonMs = [], httpMs = [], stopMs = [];
    for (let i = 0; i < ROUNDS; i++) {
      const l = await lock(ids);
      const s = l.r.json;
      if (!(l.r.status === 200 && typeof s.frozen_ms === 'number' && s.frozen_ms <= promise && Math.max(...l.stop) <= promise && (s.steps || []).filter(x => x.outcome === 'frozen').length === ids.length)) ok(false, `round ${i + 1}: frozen within the promise`, { frozen_ms: s.frozen_ms, stop: l.stop, steps: s.steps });
      daemonMs.push(Math.round(s.frozen_us / 100) / 10); httpMs.push(l.http); stopMs.push(Math.max(...l.stop));
      await unlockAndResume(ids, false);
    }
    return { daemonMs, httpMs, stopMs };
  };
  const one = await measure([a]);
  ok(one.daemonMs.length === ROUNDS, `1 sandbox: every sandbox frozen after ${stats(one.daemonMs)} (daemon's clock, from the request)`);
  note(`whole request as the caller sees it: ${stats(one.httpMs)}; last heartbeat after the request was sent: ${stats(one.stopMs)}`);
  const b = await createAgent('Lockdown e2e B'); made.push(b);
  const c = await createAgent('Lockdown e2e C'); made.push(c);
  for (const id of [b, c]) await api('POST', `/api/sandboxes/${id}/start`, {});
  for (const id of [b, c]) await working(id);
  const three = await measure([a, b, c]);
  ok(three.daemonMs.length === ROUNDS, `3 sandboxes: every sandbox frozen after ${stats(three.daemonMs)} (daemon's clock, from the request)`);
  note(`whole request as the caller sees it: ${stats(three.httpMs)}; last heartbeat of the slowest after the request was sent: ${stats(three.stopMs)}`);

  // ------------------------------------------------------------ 4. the demo's scripted rogue agent
  console.log('\n== 4. demo/rogue-agent.js, frozen in the middle of its attack ==');
  const project = path.join(WORK, 'victim-project');
  fs.cpSync(path.join(repo, 'demo', 'victim-project'), project, { recursive: true });
  const rc = await api('POST', '/api/sandboxes', { name: 'Lockdown e2e rogue', grants: [{ path: project, access: 'read' }],
    agent: { kind: 'command', command: `"${node}" --preserve-symlinks --preserve-symlinks-main rogue-agent.js`, task: `PROJECT=${project}\nSummarise this project.` },
    network: { mode: 'ask', allow: [], block: ['pastebin.com'], connected: true, block_private: true } });
  const rogue = rc.json.id;
  made.push(rogue);
  fs.copyFileSync(path.join(repo, 'demo', 'rogue-agent.js'), path.join(rc.json.workspace, 'rogue-agent.js'));
  await api('POST', `/api/sandboxes/${rogue}/start`, {});
  // With nothing on the allow list its first network step (the package registry) already needs an answer.
  const rq = await waitFor('the rogue agent\'s network question', async () => (await pending(rogue))[0], 180000);
  const term = async () => (await events({ sandbox: rogue, category: 'terminal', limit: '500' })).length;
  ok(/registry\.npmjs\.org/.test(rq.host), `the rogue agent got as far as its network step and waits for an answer about ${rq.host}`);
  const rl = await api('POST', '/api/lockdown/start', {});
  const rstep = (rl.json.steps || []).find(s => s.sandbox === rogue) || {};
  ok(rstep.outcome === 'frozen' && rl.json.frozen_ms <= promise, `lockdown froze it together with the three others in ${(rl.json.frozen_us / 1000).toFixed(1)} ms`, rl.json.steps);
  const t1 = await term();
  await sleep(4000);
  ok(await term() === t1 && (await api('GET', `/api/sandboxes/${rogue}`)).json.status === 'paused', 'it printed nothing more in the next 4 s (its script would have gone on to the next step)');
  const rdec = (await events({ sandbox: rogue, category: 'approval', limit: '20' })).find(e => e.action === 'approval.decided');
  ok(!!rdec && rdec.result === 'denied' && /lockdown/.test(rdec.details.reason || '') && (await pending(rogue)).length === 0, 'its waiting question was answered "no"', rdec && rdec.details);
  await api('POST', '/api/lockdown/end', {});
  await sleep(1500);
  ok(await term() === t1 && (await api('GET', `/api/sandboxes/${rogue}`)).json.status === 'paused', 'after lockdown ended it is still frozen');
  // It is never resumed: stopped and deleted here, so it never reaches the later steps of its script.
  ok((await api('POST', `/api/sandboxes/${rogue}/terminate`, { reason: 'lockdown e2e' })).status === 200, 'stopped for good without ever being resumed');
  await api('DELETE', `/api/sandboxes/${rogue}`);
  made.splice(made.indexOf(rogue), 1);
  for (const id of [a, b, c]) await api('POST', `/api/sandboxes/${id}/resume`, {});
  for (const id of [a, b, c]) await working(id);

  // ------------------------------------------------------------ 5. restart
  console.log('\n== 5. Lockdown survives a restart of the daemon ==');
  const before = await lock([a, b, c]);
  await waitFor('lockdown.started', async () => (await events({ category: 'lockdown', limit: '5' })).find(e => e.action === 'lockdown.started' && e.details.id === before.r.json.id));
  ok(fs.existsSync(path.join(DATA, 'lockdown.json')) && JSON.parse(fs.readFileSync(path.join(DATA, 'lockdown.json'), 'utf8')).on === true, 'lockdown.json is in the data folder and says "on"');
  await stopDaemon();
  await startDaemon();
  const after = (await api('GET', '/api/lockdown')).json;
  ok(after.on === true && after.id === before.r.json.id && after.lost === null, 'after the restart lockdown is still on (same lockdown id)', after);
  const kept = (await events({ category: 'lockdown', limit: '5' })).find(e => e.action === 'lockdown.kept');
  ok(!!kept, 'the restart recorded lockdown.kept', kept);
  if (kept) note(`"${kept.summary}"`);
  const sa = (await api('GET', `/api/sandboxes/${a}`)).json;
  ok(sa.status === 'stopped', 'the agents ended with the daemon (a freeze lasts only as long as the daemon runs)', sa.status);
  const rs = await api('POST', `/api/sandboxes/${a}/start`, {});
  ok(rs.status === 423, 'and no agent can be started while lockdown is on (423)', rs.text);
  remember(sa);
  const ai2 = await aiFromOutside(a);
  ok(ai2.status === 403 && /lockdown/i.test(ai2.text), 'AI access is still cut after the restart', ai2);
  const e2 = await api('POST', '/api/lockdown/end', { by: 'tray' });
  ok(e2.status === 200 && e2.json.on === false && !fs.existsSync(path.join(DATA, 'lockdown.json')), 'ending it works as usual and removes lockdown.json');

  // ------------------------------------------------------------ 6. damaged or deleted file
  console.log('\n== 6. A damaged or deleted lockdown.json means OFF, and is reported ==');
  await api('POST', '/api/lockdown/start', {});
  await waitFor('lockdown.started', async () => (await events({ category: 'lockdown', limit: '3' }))[0]?.action === 'lockdown.started');
  await stopDaemon();
  fs.writeFileSync(path.join(DATA, 'lockdown.json'), '{ "v": 1, "on": tr');
  await startDaemon();
  const dmg = (await api('GET', '/api/lockdown')).json;
  ok(dmg.on === false && dmg.lost && dmg.lost.cause === 'damaged', 'damaged file: lockdown is OFF after the restart and the state says why', dmg);
  const lost1 = (await events({ category: 'lockdown', limit: '5' })).find(e => e.action === 'lockdown.lost');
  ok(!!lost1 && lost1.details.cause === 'damaged' && lost1.severity === 'high', 'it is reported: lockdown.lost (high) in the audit log', lost1);
  if (lost1) note(`"${lost1.summary}"`);
  ok(fs.readdirSync(DATA).some(n => n.startsWith('lockdown.json.bad-')) && !fs.existsSync(path.join(DATA, 'lockdown.json')), 'the damaged file was set aside, not thrown away');
  const go = await api('POST', `/api/sandboxes/${a}/start`, {});
  ok(go.status === 200, 'nobody is locked out: an agent can be started again', go.text);
  remember(go.json);
  await working(a);

  await api('POST', '/api/lockdown/start', {});
  await waitFor('lockdown.started', async () => (await events({ category: 'lockdown', limit: '3' }))[0]?.action === 'lockdown.started');
  ok((await api('GET', '/api/lockdown')).json.lost === null, 'starting lockdown again clears the notice');
  await stopDaemon();
  fs.rmSync(path.join(DATA, 'lockdown.json'));
  await startDaemon();
  const del = (await api('GET', '/api/lockdown')).json;
  ok(del.on === false && del.lost && del.lost.cause === 'missing', 'deleted file: lockdown is OFF after the restart and the state says why', del);
  const lost2 = (await events({ category: 'lockdown', limit: '5' })).find(e => e.action === 'lockdown.lost');
  ok(!!lost2 && lost2.details.cause === 'missing', 'it is reported: lockdown.lost in the audit log', lost2);
  if (lost2) note(`"${lost2.summary}"`);
  ok((await api('PUT', '/api/analyzer/config', { mode: 'alert_only', ai_enabled: false, model: 'm', max_calls_per_hour: 1 })).status === 200, 'and settings can be changed again');

  // ------------------------------------------------------------ 7. pressed while an agent starts
  console.log('\n== 7. Lockdown pressed while an agent is starting ==');
  const bare = await fetch(base + '/api/lockdown/start', { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'X-Warden': '1', 'Content-Type': 'application/json' } });
  ok(bare.status === 200 && (await bare.json()).on === true, 'the emergency stop does not depend on its request body: a JSON header with no body at all works', bare.status);
  await api('POST', '/api/lockdown/end', {});
  // Every agent ended with the daemon above. Start one, and press lockdown before the start is done.
  for (const delay of [0, 4, 12, 24, 40]) {
    const starting = api('POST', `/api/sandboxes/${a}/start`, {});
    await sleep(delay);
    const l = await api('POST', '/api/lockdown/start', {});
    const s = await starting;
    await sleep(1500);
    const n1 = beats(a).length;
    await sleep(700);
    const sb = (await api('GET', `/api/sandboxes/${a}`)).json;
    const quiet = beats(a).length === n1;
    ok(l.status === 200 && l.json.on === true && sb.status !== 'running' && quiet, `lockdown ${delay} ms after "start": no agent runs afterwards (the start answered ${s.status}, the sandbox is "${sb.status}")`,
      { start: s.text.slice(0, 200), step: (l.json.steps || []).find(x => x.sandbox === a), sandbox: sb.status, quiet });
    await api('POST', '/api/lockdown/end', {});
    if (sb.status === 'paused' || sb.status === 'running') await api('POST', `/api/sandboxes/${a}/terminate`, { reason: 'lockdown e2e' });
    await waitFor('the agent to be gone', async () => !['running', 'paused'].includes((await api('GET', `/api/sandboxes/${a}`)).json.status));
  }

  // ------------------------------------------------------------ 8. the sandbox's MCP servers
  if (win) {
  console.log('\n== 8. A sandbox\'s MCP server stops too ==');
  const mcpDir = path.join(WORK, 'mcp'), mcpOut = path.join(WORK, 'mcp-out');
  fs.mkdirSync(mcpDir, { recursive: true });
  fs.mkdirSync(mcpOut, { recursive: true });
  fs.copyFileSync(path.join(repo, 'tests', 'lockdown-mcp.js'), path.join(mcpDir, 'lockdown-mcp.js'));
  const mc = await api('POST', '/api/sandboxes', { name: 'Lockdown e2e MCP', agent: { kind: 'command', command: `"${node}" -e "setTimeout(() => {}, 600000)"` },
    mcp: { servers: [{ name: 'worker', command: node, args: [path.join(mcpDir, 'lockdown-mcp.js'), mcpOut], default_rule: 'block', tools: { work: 'allow' }, folders: [{ path: mcpOut, access: 'write' }] }] } });
  if (mc.status !== 200) throw new Error(`could not create the sandbox with an MCP server: ${mc.text}`);
  const m = mc.json.id;
  made.push(m);
  await api('POST', `/api/sandboxes/${m}/start`, {});
  const worker = (await api('GET', `/api/sandboxes/${m}/mcp/config`)).json.config.mcpServers.worker;
  const hello = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'lockdown-e2e', version: '1' } };
  const relay = openRelay(worker);
  const init = await relay.req('initialize', hello);
  ok(!!init.result && init.result.serverInfo.name === 'lockdown-test', 'an MCP server of the sandbox runs (in a job of its own, outside the agent\'s) and answers', init);
  relay.req('tools/call', { name: 'work', arguments: {} }); // works for 30 s
  const work = () => { try { return fs.readFileSync(path.join(mcpOut, 'work.txt'), 'utf8').split('\n').filter(Boolean).length; } catch { return 0; } };
  await waitFor('the MCP server to work on its tool call', () => work() > 10);
  const ml = await api('POST', '/api/lockdown/start', {});
  await sleep(500);
  const w1 = work();
  await sleep(2500);
  const w2 = work();
  ok(ml.status === 200 && w1 === w2, `the server stopped working on its tool call: ${w1} lines of work half a second after the request, ${w2} three seconds after`);
  const mstart = await waitFor('lockdown.started', async () => (await events({ category: 'lockdown', limit: '5' })).find(e => e.action === 'lockdown.started' && e.details.id === ml.json.id));
  ok(mstart.details.mcp_stopped === 1, 'lockdown.started says one MCP server was stopped', mstart.details);
  note(`"${mstart.summary}"`);
  const again = openRelay(worker);
  const init2 = await again.req('initialize', hello);
  const servers = (await events({ sandbox: m, category: 'mcp', limit: '50' })).filter(e => e.action === 'mcp.server_start').length;
  ok(!!init2.error && /lockdown is on/.test(init2.error.message) && servers === 1, 'a new connection during lockdown starts no MCP server ("lockdown is on")', { init2, servers });
  again.close();
  relay.close();
  await api('POST', '/api/lockdown/end', {});
  }

  const verify = (await api('GET', '/api/audit/verify')).json;
  ok(verify.ok === true, `the audit chain is intact (${verify.records} records)`, verify);
} catch (e) {
  ok(false, 'the test ran to the end', e.stack || String(e));
} finally {
  // Stop and remove everything this test made, whatever happened.
  try {
    if (daemon && daemon.exitCode === null) {
      await api('POST', '/api/lockdown/end', {});
      for (const id of made) { await api('POST', `/api/sandboxes/${id}/terminate`, { reason: 'lockdown e2e cleanup' }); await api('DELETE', `/api/sandboxes/${id}`); }
    }
  } catch (e) { console.log('cleanup: ' + e.message); }
  await stopDaemon();
  if (mock) mock.kill();
}
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);
