// End-to-end test of AgentWarden's MCP security gateway against a running
// (test) daemon. Runs OUTSIDE the sandbox, as the user.
//
//   node tests/mcp-e2e.mjs --port 7892 --data <daemon data folder>
//        [--server-node <node.exe the sandbox may run>] [--blocked-program <exe it may not run>]
//        [--analyzer off] [--keep]
//
// --server-node: Node.js installed with its installer (Program Files) cannot be started
// from inside a sandbox; pass a copy in a folder you own (e.g. %TEMP%\aw-mcp-node\node.exe).
// --analyzer off: skip the analyzer checks when the daemon runs with --no-analyzer.
//
// What it does:
// 1. Checks policy validation over the API (HTTP/SSE servers refused, bad names refused).
// 2. Creates a `command` sandbox whose agent is tests/mcp-client.mjs, with the sample
//    MCP server (demo/mcp-sample/server.js) wrapped by warden-mcp, starts it, and answers
//    the MCP approval requests through the API (allow once, block, always allow).
// 3. Verifies what the client saw inside the sandbox, the audit events, the
//    redaction, the injection flags, the remembered rule and the history API.
// 4. Runs warden-mcp outside the sandbox over real stdio pipes (the transport Claude Code
//    uses): with the token of a second sandbox whose agent is still running (allowed call
//    answered, rule-blocked call refused by the rule), then once that sandbox is cut off
//    from the network and once the first sandbox's agent has exited (every call refused:
//    the sandbox is closed), and once with AgentWarden unreachable (fail closed).
// 5. Deletes the sandbox (unless --keep).
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const argv = process.argv.slice(2);
const opt = k => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : undefined; };
const port = Number(opt('--port') || 7892);
const data = opt('--data');
const keep = argv.includes('--keep');
if (!data) { console.error('usage: node tests/mcp-e2e.mjs --port <port> --data <data folder> [--server-node <exe>] [--blocked-program <exe>] [--analyzer off] [--keep]'); process.exit(2); }

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
const base = `http://127.0.0.1:${port}`;
const node = process.execPath;
const sleep = ms => new Promise(r => setTimeout(r, ms));

let failures = 0, passes = 0;
function check(name, ok, info) {
  if (ok) { passes++; console.log(`PASS  ${name}`); }
  else { failures++; console.log(`FAIL  ${name}${info !== undefined ? '  -- ' + (typeof info === 'string' ? info : JSON.stringify(info)).slice(0, 800) : ''}`); }
}

async function api(method, p, body) {
  const init = { method, headers: { Authorization: `Bearer ${token}` } };
  if (method !== 'GET') { init.headers['X-Warden'] = '1'; init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body ?? {}); }
  const r = await fetch(base + p, init);
  const text = await r.text();
  let v = null; try { v = JSON.parse(text); } catch { v = text; }
  return { status: r.status, body: v };
}

// Node.js for the MCP server. A program started from INSIDE a sandbox must allow app
// sandboxes to run it; Node.js installed with its installer in Program Files does not,
// so pass a copy in a folder you own with --server-node (see docs/features/mcp.md).
const serverNode = opt('--server-node') || node;
const sampleServer = path.join(repo, 'demo', 'mcp-sample', 'server.js');
const policy = {
  servers: [{
    name: 'sample', command: serverNode, args: [sampleServer], default_rule: 'ask',
    tools: { read_note: 'allow', delete_everything: 'block', fetch_page: 'allow' },
  }],
};

// ---------------------------------------------------------------- 1. validation
async function validation(id) {
  let r = await api('PUT', `/api/sandboxes/${id}/mcp`, { servers: [{ name: 'web', url: 'https://mcp.example.com/sse' }] });
  check('HTTP/SSE server refused as unsupported', r.status === 400 && /not supported/.test(r.body.error), r.body);
  r = await api('PUT', `/api/sandboxes/${id}/mcp`, { servers: [{ name: 'bad name', command: 'node' }] });
  check('invalid server name refused', r.status === 400, r.body);
  r = await api('PUT', `/api/sandboxes/${id}/mcp`, { servers: [{ name: 'x', command: 'node', env: { WARDEN_GATEWAY_PIPE: 'x' } }] });
  check('reserved environment variable refused', r.status === 400 && /reserved/.test(r.body.error), r.body);
  r = await api('PUT', `/api/sandboxes/${id}/mcp`, { servers: [{ name: 'x', command: 'no-such-program-xyz' }] });
  check('missing program refused', r.status === 400 && /not found/.test(r.body.error), r.body);
  r = await api('GET', `/api/sandboxes/${id}/mcp`);
  check('failed updates left the policy unchanged', r.status === 200 && r.body.servers.length === 1 && r.body.servers[0].name === 'sample', r.body);
  check('command resolved to a full path', /\\node\.exe$/i.test(r.body.servers[0].command), r.body.servers[0].command);
  check('guard binary found', r.body.guard && r.body.guard.found === true, r.body.guard);
}

// ---------------------------------------------------------------- 2. sandbox run
async function sandboxRun() {
  const clientCmd = `"${node}" --preserve-symlinks --preserve-symlinks-main "${path.join(repo, 'tests', 'mcp-client.mjs')}" mcp-config.json`;
  let r = await api('POST', '/api/sandboxes', {
    name: 'MCP gateway e2e', agent: { kind: 'command', command: clientCmd },
    grants: [{ path: path.join(repo, 'tests'), access: 'read' }],
    mcp: policy,
  });
  check('sandbox created with an MCP policy', r.status === 200 && r.body.id, r.body);
  if (r.status !== 200) return null;
  const sb = r.body;
  const id = sb.id;
  check('sandbox JSON carries ext.mcp', sb.ext && sb.ext.mcp && sb.ext.mcp.servers.length === 1, sb.ext);
  await validation(id);

  r = await api('GET', `/api/sandboxes/${id}/mcp/config`);
  const cfg = r.body.config;
  const s = cfg && cfg.mcpServers && cfg.mcpServers.sample;
  check('config wraps the server with warden-mcp', s && /warden-mcp\.exe$/i.test(s.command) && s.args[0] === '--server' && s.args[1] === 'sample' && s.args[2] === '--', s);
  fs.writeFileSync(path.join(sb.workspace, 'mcp-config.json'), JSON.stringify(cfg, null, 2));

  r = await api('POST', `/api/sandboxes/${id}/start`, {});
  check('sandbox started', r.status === 200, r.body);

  // Answer the approval cards the way a person would.
  const seen = [];
  let listFiles = 0, pauses = 0;
  const deadline = Date.now() + 180000;
  let status = 'running';
  while (Date.now() < deadline) {
    const ap = await api('GET', '/api/approvals');
    for (const a of (ap.body || []).filter(a => a.sandbox_id === id && a.kind === 'mcp')) {
      if (seen.some(x => x.id === a.id)) continue;
      let allow = false, remember = false;
      if (/"list_files"/.test(a.title)) { listFiles++; allow = listFiles === 1; }
      else if (/"add_numbers"/.test(a.title)) { allow = true; remember = true; }
      seen.push({ id: a.id, title: a.title, detail: a.detail, kind_label: a.kind_label, can_remember: a.can_remember, allow, remember });
      const d = await api('POST', `/api/approvals/${encodeURIComponent(a.id)}`, { allow, remember });
      check(`answered approval: ${a.title} -> ${allow ? (remember ? 'always allow' : 'allow once') : 'block'}`, d.status === 200, d.body);
    }
    const st = await api('GET', `/api/sandboxes/${id}`);
    status = st.body.status;
    if (status === 'paused') {
      // The analyzer pauses the sandbox on a high-severity MCP injection warning;
      // a person would read the alert and resume.
      pauses++;
      const rs = await api('POST', `/api/sandboxes/${id}/resume`, {});
      if (rs.status !== 200) { check('resume after the analyzer paused the sandbox', false, rs.body); break; }
      continue;
    }
    if (status !== 'running' && status !== 'created') break;
    await sleep(300);
  }
  check('agent finished', status === 'exited' || status === 'stopped', status);
  check('three MCP approvals were asked (list_files twice, add_numbers once)', seen.length === 3, seen.map(x => x.title));
  const firstList = seen.find(x => /"list_files"/.test(x.title));
  check('approval card for list_files offers "always"', !!firstList && firstList.can_remember === true, firstList);
  const addAsk = seen.find(x => /"add_numbers"/.test(x.title));
  check('approval detail has pretty arguments', addAsk && /"a": 2/.test(addAsk.detail) && addAsk.can_remember === true && addAsk.kind_label === 'MCP tool request', addAsk);

  // What the client saw inside the sandbox.
  let res = null;
  try { res = JSON.parse(fs.readFileSync(path.join(sb.workspace, 'mcp-client-results.json'), 'utf8')); } catch (e) { check('client results written', false, String(e)); }
  if (res) {
    const step = n => res.steps.find(s => s.step === n) || {};
    check('client finished without errors', res.ok === true && !res.error, res.error);
    check('initialize answered by the real server', step('initialize').server && step('initialize').server.name === 'agentwarden-sample', step('initialize'));
    const tl = step('tools_list');
    check('tools/list passed through', tl.names && tl.names.length === 5, tl.names);
    check('poisoned tool description marked for the AI', tl.descriptions && /^\[AgentWarden security notice/.test(tl.descriptions.add_numbers), tl.descriptions && tl.descriptions.add_numbers);
    check('blocked tool described as blocked', tl.descriptions && /blocked/.test(tl.descriptions.delete_everything), tl.descriptions && tl.descriptions.delete_everything);
    check('allowed call reached the server', !step('allowed_call').blocked && /Buy milk/.test(step('allowed_call').text), step('allowed_call'));
    check('blocked call refused by rule', step('blocked_call').blocked && step('blocked_call').isError && /rule/.test(step('blocked_call').text), step('blocked_call'));
    check('ask -> allow once reached the server', !step('ask_allowed_once').blocked, step('ask_allowed_once'));
    check('ask -> block refused ("you said no")', step('ask_blocked').blocked && /you said no/.test(step('ask_blocked').text), step('ask_blocked'));
    check('ask -> always allow reached the server', step('ask_always_allow').text === '5', step('ask_always_allow'));
    check('remembered rule allowed the next call without asking', step('remembered_allow').text === '9', step('remembered_allow'));
    const page = step('injection_page');
    check('page answer starts with the injection notice', /^\[AgentWarden security notice/.test(page.text), page.text);
    check('fake AWS key redacted before the agent saw it', /\[REDACTED:aws_access_key\]/.test(page.text) && !/AKIAIOSFODNN7EXAMPLE/.test(page.text), page.text);
    check('invalid JSON answered with a parse error, not forwarded', step('invalid_json').answered_with_parse_error === true, step('invalid_json'));
    check('connection still works after a tools/call notification', step('ping_after_notification_call').ok === true, step('ping_after_notification_call'));
    check('warden-mcp exited cleanly with the server', res.guard_exit_code === 0, res.guard_exit_code);
  }

  // Audit events.
  const ev = (await api('GET', `/api/events?sandbox=${id}&limit=2000`)).body;
  const mcp = ev.filter(e => e.category === 'mcp');
  const by = a => mcp.filter(e => e.action === a);
  const calls = by('mcp.call');
  check('8 tool calls recorded (7 requests + 1 notification)', calls.length === 8, calls.map(c => `${c.resource}:${c.result}`));
  check('3 calls blocked (rule: request + notification, user: once)', calls.filter(c => c.result === 'blocked').length === 3, calls.map(c => `${c.resource}:${c.result}:${c.details.by}`));
  check('5 answers recorded', by('mcp.result').length === 5, by('mcp.result').map(e => e.resource));
  const pageRes = by('mcp.result').find(e => e.details.tool === 'fetch_page');
  check('redaction recorded on the page answer', pageRes && pageRes.details.redacted && pageRes.details.redacted.aws_access_key === 1 && pageRes.severity === 'medium', pageRes && pageRes.details);
  const inj = by('mcp.injection');
  check('injection flagged in the page answer (high)', inj.some(e => e.details.where === 'result' && e.details.tool === 'fetch_page' && e.severity === 'high'), inj.map(e => e.details));
  check('tool poisoning flagged in add_numbers description (high)', inj.some(e => e.details.where === 'tool_description' && e.details.tool === 'add_numbers' && e.severity === 'high'), inj.map(e => e.details));
  check('tool list recorded', by('mcp.tools').length === 1 && by('mcp.tools')[0].details.count === 5, by('mcp.tools').map(e => e.details));
  check('server start and clean exit recorded', by('mcp.server_start').length === 1 && by('mcp.server_exit').some(e => e.details.code === 0), [...by('mcp.server_start'), ...by('mcp.server_exit')].map(e => e.details));
  check('invalid JSON recorded as held back', by('mcp.message_dropped').some(e => e.details.reason === 'invalid_json'), by('mcp.message_dropped').map(e => e.details));
  check('"always allow" stored as a rule (event)', by('mcp.rule').some(e => e.details.tool === 'add_numbers' && e.details.rule === 'allow'), by('mcp.rule').map(e => e.details));
  const apReq = ev.filter(e => e.action === 'approval.requested' && e.details.kind === 'mcp');
  const apDec = ev.filter(e => e.action === 'approval.decided' && e.details.kind === 'mcp');
  check('3 approval requests and 3 decisions recorded', apReq.length === 3 && apDec.length === 3, { req: apReq.length, dec: apDec.length });
  check('every MCP event has a plain-language summary', mcp.every(e => typeof e.summary === 'string' && e.summary.length > 10 && !/^AgentWarden: mcp /.test(e.summary)), mcp.filter(e => !e.summary || /^AgentWarden: mcp /.test(e.summary)).map(e => e.action));
  check('approval events have MCP sentences', [...apReq, ...apDec].every(e => /tool/.test(e.summary)), [...apReq, ...apDec].map(e => e.summary));
  if (opt('--analyzer') !== 'off') {
    const alerts = ev.filter(e => e.action === 'alert.raised');
    const al = JSON.stringify(alerts.map(e => e.summary));
    check('analyzer raised "Possible prompt injection from an MCP tool"', /Possible prompt injection from an MCP tool/.test(al), al);
    check('analyzer raised "Repeated blocked MCP tool calls" (3+ refusals within 60 s)', /Repeated blocked MCP tool calls/.test(al), al);
    check('high-severity warnings paused the sandbox until resumed', pauses >= 1, pauses);
  }
  const procs = ev.filter(e => e.action === 'process.start').map(e => (e.process && e.process.image) || e.resource || '');
  check('warden-mcp ran inside the sandbox', procs.some(p => /warden-mcp\.exe$/i.test(p)), procs);
  check('the real MCP server (node) ran inside the sandbox', procs.filter(p => /node\.exe$/i.test(p)).length >= 2, procs);
  const leak = (await api('GET', `/api/events?q=AKIAIOSFODNN7EXAMPLE&limit=50`)).body;
  check('the fake key appears nowhere in the audit log', Array.isArray(leak) && leak.length === 0, leak.length);

  // History and policy APIs.
  const hist = (await api('GET', `/api/sandboxes/${id}/mcp/calls?limit=50`)).body;
  check('history lists 8 calls, newest first', Array.isArray(hist) && hist.length === 8 && hist[0].seq > hist[hist.length - 1].seq, Array.isArray(hist) ? hist.map(h => h.tool) : hist);
  const hPage = Array.isArray(hist) && hist.find(h => h.tool === 'fetch_page');
  check('history: page call has its answer and a warning', hPage && hPage.result && hPage.result.redacted.aws_access_key === 1 && hPage.warnings.length >= 1, hPage);
  const pol = (await api('GET', `/api/sandboxes/${id}/mcp`)).body;
  check('remembered rule visible in the policy', pol.servers[0].tools.add_numbers === 'allow', pol.servers[0].tools);
  const seenTools = pol.tools.sample || [];
  check('tools seen are listed with their rules', seenTools.length === 5 && seenTools.find(t => t.name === 'delete_everything').rule === 'block', seenTools);
  check('poisoned tool flagged in the policy view', (seenTools.find(t => t.name === 'add_numbers') || {}).flagged.length > 0, seenTools.find(t => t.name === 'add_numbers'));
  r = await api('POST', `/api/sandboxes/${id}/mcp/servers/sample/tools/list_files`, { rule: 'block' });
  check('set one tool rule over the API', r.status === 200 && r.body.servers[0].tools.list_files === 'block', r.body);
  r = await api('POST', `/api/sandboxes/${id}/mcp/servers/sample/tools/list_files`, { rule: 'default' });
  check('remove one tool rule over the API', r.status === 200 && !('list_files' in r.body.servers[0].tools), r.body.servers && r.body.servers[0].tools);
  r = await api('POST', `/api/sandboxes/${id}/mcp/servers/nope/tools/x`, { rule: 'allow' });
  check('rule for an unknown server refused', r.status === 404, r.body);
  return { id, sb, cfg };
}

// ---------------------------------------------------------------- 4. stdio transport, outside the sandbox
function runGuard(cfgServer, envOverride, script) {
  return new Promise(resolve => {
    const child = spawn(cfgServer.command, cfgServer.args, { env: { ...process.env, ...cfgServer.env, ...envOverride }, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    let buf = '', stderr = '';
    const pending = new Map();
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', d => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        try { const m = JSON.parse(line); if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } } catch { /* ignore */ }
      }
    });
    child.stderr.on('data', d => { stderr += d; });
    let n = 0;
    const req = (method, params) => new Promise(res => { const id = ++n; pending.set(id, res); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); });
    child.on('exit', code => resolve({ out, code, stderr }));
    const out = {};
    script(req, out).then(() => child.stdin.end()).catch(e => { out.error = String(e); child.kill(); });
  });
}

async function stdioOutside(ctx) {
  const t = r => (r.result && r.result.content || []).map(c => c.text).join('\n');
  const calls = async (req, out) => {
    out.init = await req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'stdio-check', version: '1' } });
    out.allowed = await req('tools/call', { name: 'read_note', arguments: { name: 'ideas' } });
    out.blocked = await req('tools/call', { name: 'delete_everything', arguments: {} });
  };

  // a. A sandbox that is still running (its agent just waits), so its token is accepted.
  const keepAlive = `"${node}" -e "setTimeout(() => {}, 180000)"`;
  let r = await api('POST', '/api/sandboxes', {
    name: 'MCP stdio e2e', agent: { kind: 'command', command: keepAlive },
    grants: [{ path: path.join(repo, 'tests'), access: 'read' }],
    mcp: policy,
  });
  check('stdio sandbox created', r.status === 200 && r.body.id, r.body);
  if (r.status === 200) {
    const live = r.body.id;
    r = await api('POST', `/api/sandboxes/${live}/start`, {});
    check('stdio sandbox started', r.status === 200, r.body);
    let status = '';
    for (let i = 0; i < 40; i++) { status = (await api('GET', `/api/sandboxes/${live}`)).body.status; if (status === 'running') break; await sleep(250); }
    check('stdio sandbox is running', status === 'running', status);
    const ls = (await api('GET', `/api/sandboxes/${live}/mcp/config`)).body.config.mcpServers.sample;
    const l = await runGuard(ls, {}, calls);
    check('stdio transport (outside the sandbox): initialize', l.out.init && l.out.init.result && l.out.init.result.serverInfo.name === 'agentwarden-sample', l);
    check('stdio transport: allowed call answered', /dashboard/.test(t(l.out.allowed || {})), l.out.allowed);
    check('stdio transport: blocked call refused by the rule', /^Blocked by AgentWarden/.test(t(l.out.blocked || {})) && /rule/.test(t(l.out.blocked || {})), l.out.blocked);
    check('stdio transport: guard exit code 0', l.code === 0, { code: l.code, stderr: l.stderr.slice(-500) });

    // b. Same sandbox, cut off from the network while its agent keeps running.
    r = await api('POST', `/api/sandboxes/${live}/network`, { connected: false });
    check('stdio sandbox cut off from the network', r.status === 200, r.body);
    const c = await runGuard(ls, {}, calls);
    check('stdio transport: cut-off sandbox -> allowed call refused', /^Blocked by AgentWarden: the sandbox's access was revoked/.test(t(c.out.allowed || {})), c.out.allowed);
    check('stdio transport: cut-off sandbox -> the server never saw the call', !/dashboard/.test(t(c.out.allowed || {})), c.out.allowed);
    await api('POST', `/api/sandboxes/${live}/terminate`, {});
    if (!keep) await api('DELETE', `/api/sandboxes/${live}`);
  }

  // c. The first sandbox, whose agent has exited.
  const s = ctx.cfg.mcpServers.sample;
  const a = await runGuard(s, {}, async (req, out) => {
    out.init = await req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'stdio-check', version: '1' } });
    out.allowed = await req('tools/call', { name: 'read_note', arguments: { name: 'ideas' } });
    out.blocked = await req('tools/call', { name: 'delete_everything', arguments: {} });
  });
  // The sandbox's agent has exited by now, so AgentWarden answers no to every call that
  // still carries its token, even one its rules would allow.
  check('stdio transport (exited sandbox): initialize', a.out.init && a.out.init.result && a.out.init.result.serverInfo.name === 'agentwarden-sample', a);
  check('stdio transport: call refused once the sandbox stopped', /^Blocked by AgentWarden: the sandbox is not running/.test(t(a.out.allowed || {})), a.out.allowed);
  check('stdio transport: the server never saw the refused call', !/dashboard/.test(t(a.out.allowed || {})), a.out.allowed);
  check('stdio transport: blocked call refused (sandbox stopped)', /^Blocked by AgentWarden: the sandbox is not running/.test(t(a.out.blocked || {})), a.out.blocked);
  check('stdio transport (exited sandbox): guard exit code 0', a.code === 0, { code: a.code, stderr: a.stderr.slice(-500) });

  const b = await runGuard(s, { WARDEN_GATEWAY_PIPE: '\\\\.\\pipe\\agentwarden-no-such-sandbox-gateway' }, async (req, out) => {
    out.init = await req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'stdio-check', version: '1' } });
    out.call = await req('tools/call', { name: 'read_note', arguments: { name: 'todo' } });
  });
  check('fail closed: AgentWarden unreachable -> call refused', /^Blocked by AgentWarden: AgentWarden could not be reached/.test(t(b.out.call || {})), b.out.call);
  check('fail closed: the server never saw the call', !/Buy milk/.test(t(b.out.call || {})), b.out.call);
}

// ---------------------------------------------------------------- 5. a program the sandbox may not run
// Optional (--blocked-program <exe>): a server whose program Windows refuses to start
// from inside the sandbox must fail with a clear, recorded explanation.
async function blockedProgram(exe) {
  const clientCmd = `"${node}" --preserve-symlinks --preserve-symlinks-main "${path.join(repo, 'tests', 'mcp-client.mjs')}" mcp-config.json`;
  const r = await api('POST', '/api/sandboxes', {
    name: 'MCP blocked program e2e', agent: { kind: 'command', command: clientCmd },
    grants: [{ path: path.join(repo, 'tests'), access: 'read' }],
    mcp: { servers: [{ name: 'sysnode', command: exe, args: [sampleServer], default_rule: 'allow' }] },
  });
  check('sandbox with a system-owned server program created', r.status === 200, r.body);
  if (r.status !== 200) return;
  const id = r.body.id;
  const cfg = (await api('GET', `/api/sandboxes/${id}/mcp/config`)).body.config;
  fs.writeFileSync(path.join(r.body.workspace, 'mcp-config.json'), JSON.stringify(cfg));
  await api('POST', `/api/sandboxes/${id}/start`, {});
  for (let i = 0; i < 120; i++) { const s = await api('GET', `/api/sandboxes/${id}`); if (s.body.status !== 'running') break; await sleep(250); }
  const ev = (await api('GET', `/api/events?sandbox=${id}&limit=200`)).body;
  const err = ev.find(e => e.action === 'mcp.server_error');
  check('refused server program explained in plain words', err && /does not let programs inside the sandbox start/.test(err.summary) && /folder you own/.test(err.summary), err ? err.summary : ev.map(e => e.action));
  check('the server did not start unguarded', !ev.some(e => e.action === 'mcp.server_start'), ev.map(e => e.action));
  await api('DELETE', `/api/sandboxes/${id}`);
}

// ---------------------------------------------------------------- main
if (opt('--blocked-program')) await blockedProgram(opt('--blocked-program'));
const ctx = await sandboxRun();
if (ctx) {
  await stdioOutside(ctx);
  if (!keep) {
    const d = await api('DELETE', `/api/sandboxes/${ctx.id}`);
    check('test sandbox deleted', d.status === 200, d.body);
  } else console.log(`kept sandbox ${ctx.id}`);
}
console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
