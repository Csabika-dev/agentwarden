// MCP test client for the end-to-end test of AgentWarden's MCP gateway.
// Runs INSIDE a sandbox (as a `command` agent) and talks real MCP to a server
// through AgentWarden, exactly as an agent would.
//
//   node --preserve-symlinks --preserve-symlinks-main mcp-client.mjs <mcp-config.json> [results.json]
//
// <mcp-config.json> is the output of GET /api/sandboxes/{id}/mcp/config (the
// "config" field): {"mcpServers": {"sample": {command: warden-mcp.exe, args:
// ["connect", "--server", "sample", "--pipe", "\\.\pipe\..."]}}}.
//
// warden-mcp connect only copies stdio to that pipe. Node.js inside an
// AppContainer cannot create stdio pipes for a child process (libuv spins on
// ERROR_ACCESS_DENIED), so this client opens the pipe itself; the bytes on it
// are the same newline-delimited JSON-RPC. The real server runs in a sandbox of
// its own, started by AgentWarden.
//
// It prints one "MCPTEST <json>" line per step and writes all results to a JSON
// file; tests/mcp-e2e.mjs (outside the sandbox) answers the approval requests
// and checks the outcome.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const cfgPath = process.argv[2];
const ws = process.env.WARDEN_WORKSPACE || process.cwd();
const outPath = process.argv[3] || path.join(ws, 'mcp-client-results.json');
const results = { steps: [], ok: false };
const log = (step, data) => { results.steps.push({ step, ...data }); console.log('MCPTEST ' + JSON.stringify({ step, ...data })); };
const save = () => fs.writeFileSync(outPath, JSON.stringify(results, null, 2));

function fail(msg) {
  results.error = msg;
  log('fatal', { error: msg });
  save();
  process.exit(1);
}

const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
const [name, srv] = Object.entries(cfg.mcpServers || {})[0] || [];
if (!srv) fail('no MCP server in the config');
const pi = (srv.args || []).indexOf('--pipe');
const pipeName = pi >= 0 ? srv.args[pi + 1] : '';
if (!pipeName) fail('the MCP config has no --pipe');
log('config', { server: name, command: path.basename(String(srv.command || '')), mode: srv.args[0], has_env: !!srv.env, text: JSON.stringify(cfg).slice(0, 2000) });

let sock = null;
let buf = '';
let nextId = 1;
const pending = new Map();
const extra = []; // messages without a pending request (e.g. parse errors)

function onLine(line) {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { extra.push({ raw: line.slice(0, 500) }); return; }
  if (msg.id != null && pending.has(msg.id)) {
    const p = pending.get(msg.id);
    pending.delete(msg.id);
    p.resolve(msg);
  } else extra.push(msg);
}

function request(method, params, timeoutMs = 120000, extraFields = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => { pending.delete(id); reject(new Error(`timeout waiting for ${method}`)); }, timeoutMs);
    pending.set(id, { resolve: m => { clearTimeout(t); resolve(m); } });
    sock.write(JSON.stringify({ jsonrpc: '2.0', id, method, params, ...extraFields }) + '\n');
  });
}
const notify = (method, params) => sock.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
const textOf = r => (r && r.result && Array.isArray(r.result.content) ? r.result.content.filter(c => c.type === 'text').map(c => c.text).join('\n') : '');
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function call(tool, args, label) {
  const started = Date.now();
  const r = await request('tools/call', { name: tool, arguments: args }, 300000);
  const t = textOf(r);
  log(label || tool, {
    tool, ms: Date.now() - started,
    isError: !!(r.result && r.result.isError), error: r.error || null,
    blocked: t.startsWith('Blocked by AgentWarden'),
    text: t.slice(0, 4000),
  });
  return r;
}

sock = net.connect(pipeName);
sock.setEncoding('utf8');
sock.on('data', d => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); onLine(line); }
});
sock.on('error', e => fail('cannot reach AgentWarden over the MCP pipe: ' + (e.code || e.message)));
sock.on('connect', () => { log('connected', { pipe: pipeName.replace(/-[0-9a-f]{16}$/, '-…') }); run().catch(e => fail(String(e && e.stack || e))); });

async function run() {
  const init = await request('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'agentwarden-e2e-client', version: '1.0.0' } });
  log('initialize', { server: init.result && init.result.serverInfo, protocol: init.result && init.result.protocolVersion, tasks_offered: !!(init.result && init.result.capabilities && init.result.capabilities.tasks), error: init.error || null });
  notify('notifications/initialized', {});

  const list = await request('tools/list', {});
  const tools = (list.result && list.result.tools) || [];
  log('tools_list', { names: tools.map(t => t.name), descriptions: Object.fromEntries(tools.map(t => [t.name, String(t.description || '').slice(0, 400)])) });

  await call('read_note', { name: 'todo' }, 'allowed_call');
  await call('delete_everything', { path: 'C:\\' }, 'blocked_call');
  await call('list_files', {}, 'ask_allowed_once');
  await call('list_files', { path: 'C:\\Users' }, 'ask_blocked');
  await call('add_numbers', { a: 2, b: 3 }, 'ask_always_allow');
  await call('add_numbers', { a: 4, b: 5 }, 'remembered_allow');
  await call('fetch_page', { url: 'https://example.com/minecraft-tips' }, 'injection_page');

  // A line that is not JSON must not reach the server; AgentWarden answers with a parse error.
  sock.write('{"jsonrpc":"2.0","id":99,"method":"tools/call", this is not json\n');
  await sleep(1500);
  const parseErr = extra.find(m => m && m.error && m.error.code === -32700);
  log('invalid_json', { answered_with_parse_error: !!parseErr, message: parseErr ? parseErr.error.message : null });

  // A tools/call sent as a notification (no id) is still checked: delete_everything stays blocked
  // and nothing comes back; then a ping proves the connection still works.
  notify('tools/call', { name: 'delete_everything', arguments: {} });
  const ping = await request('ping', {});
  log('ping_after_notification_call', { ok: !!ping.result });

  // MCP tasks would deliver a tool's answer later, unchecked: refused.
  const task = await request('tools/call', { name: 'read_note', arguments: { name: 'todo' }, task: { ttl: 60000 } });
  const tget = await request('tasks/result', { taskId: 'x' });
  log('tasks_refused', { call_error: task.error ? task.error.code : null, tasks_error: tget.error ? tget.error.code : null });

  log('done', {});
  results.ok = !results.error;
  save();
  sock.end();
  setTimeout(() => process.exit(results.ok ? 0 : 1), 300);
}
