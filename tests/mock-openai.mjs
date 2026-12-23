#!/usr/bin/env node
// A tiny stand-in for OpenAI's Responses API as the real Codex CLI uses it (0.180.0), for
// end-to-end tests without an account. No dependencies. Codex is pointed at it in its own
// config.toml:
//
//   model_provider = "mock"
//   [model_providers.mock]
//   name = "Local mock"
//   base_url = "http://127.0.0.1:<port>/v1"
//   wire_api = "responses"
//
//   node tests/mock-openai.mjs [--port 0] [--log requests.ndjson] [--log-text] [--command "echo hello"] [--steps steps.json]
//
// Prints "MOCK_PORT=<port>" once listening. It plays a scripted conversation: one tool call
// after the other, then a short text answer. Without --steps that is one shell command,
// --command. The steps file is read again for every new conversation, so one mock can play
// several, also at the same time. It holds a list of steps, or
//   { "run": "a", "steps": [...], "sub": [...], "final": "All done.", "on_wait": "wait" }
//   run      letters and digits, part of every call's id: a conversation keeps the script it
//            was begun with
//   sub      the steps of a sub-agent (a conversation whose task contains "SUBTASK")
//   on_wait  a script that is still running: "wait" for it as a model does, or "stop" (answer
//            and end the turn)
// Each step is { "tool": ..., "input": ... }:
//   "shell"  { "cmd": "git status", ... }   a command (exec_command and its other arguments)
//   "patch"  "*** Begin Patch\n..."         an edit (apply_patch)
//   "mcp"    {...} with "server", "name"    a tool of a connected MCP server
//   "js"     "text('hi')"                   a script as it is (code mode only)
//   any other name, with an optional "namespace": that tool of Codex
// "$SESSION" as a value in an input is the number of the command that is still running.
// The interactive Codex also asks for a title for each session: it gets one, without steps.
//
// Codex offers its tools in one of two ways, depending on the model's name, and the mock
// answers in the same way:
//   direct     the model calls exec_command and apply_patch itself;
//   code mode  the model has a tool named exec and writes JavaScript that calls them.
//
// Every request is appended to --log as one JSON line (run, model, mode, the tools offered,
// how many results it carries, what the mock answered, and whether it was signed in: never
// the key itself). With --log-text each line also carries `new_text`: everything the model
// is told after its last own turn, that is the tool results and what hooks added.
import http from 'node:http';
import fs from 'node:fs';
import zlib from 'node:zlib';

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : dflt;
};
const PORT = Number(opt('--port', '0'));
const LOG = opt('--log', '');
const LOG_TEXT = args.includes('--log-text');
const STEPS = opt('--steps', '');
const COMMAND = opt('--command', 'echo hello');
const MAX_BODY = 64 * 1024 * 1024;

const scripts = new Map();
let seq = 0;

function log(entry) {
  if (!LOG) return;
  try { fs.appendFileSync(LOG, JSON.stringify(entry) + '\n'); } catch (e) { console.error('log write failed:', e.message); }
}

/** The script a conversation was begun with, or the newest. */
function script(input) {
  const v = STEPS ? JSON.parse(fs.readFileSync(STEPS, 'utf8')) : [{ tool: 'shell', input: { cmd: COMMAND } }];
  const s = { run: 'run', sub: [], final: 'All done.', on_wait: 'wait', ...(Array.isArray(v) ? { steps: v } : v) };
  scripts.set(s.run, s);
  return scripts.get(input.map(i => /^call_([A-Za-z0-9]+)_/.exec(i?.call_id)?.[1]).find(r => scripts.has(r))) || s;
}

const isOutput = i => /_call_output$/.test(i?.type || '');
const isTurn = i => /_call$/.test(i?.type || '') || (i?.type === 'message' && i.role === 'assistant');
/** The text of a message or of a tool's result. A sub-agent's task has a field of its own (plain text here). */
function textOf(item) {
  const c = item?.output ?? item?.content ?? '';
  return typeof c === 'string' ? c : (Array.isArray(c) ? c : []).map(p => p?.text || p?.encrypted_content || '').join('\n');
}

/** What the model is told after its last own turn. */
function newText(input) {
  return input.slice(input.findLastIndex(isTurn) + 1).map(textOf).join('\n').slice(0, 40000);
}

/** The tools of a request: [namespace, name]. In code mode they are inside the conversation. */
function offered(body) {
  const lists = [body.tools || [], ...(body.input || []).filter(i => i?.type === 'additional_tools').map(i => i.tools || [])];
  return lists.flat().flatMap(t => (t.type === 'namespace' ? (t.tools || []).map(x => [t.name, x.name]) : [['', t.name || t.type]]));
}

/** The tool call for one step, the way this model has to make it. */
function call(step, code, tools, running) {
  const input = typeof step.input === 'string' ? step.input : JSON.parse(JSON.stringify(step.input ?? {}).replaceAll('"$SESSION"', running || '0'));
  const show = 'text(typeof r === "string" ? r : r.output ?? JSON.stringify(r));';
  const inScript = name => ({ type: 'custom_tool_call', name: 'exec', input: `const r = await tools.${name}(${JSON.stringify(input)}); ${show}` });
  const plain = (name, namespace) => ({ type: 'function_call', name, ...(namespace ? { namespace } : {}), arguments: JSON.stringify(input) });
  switch (step.tool) {
    case 'js': return { type: 'custom_tool_call', name: 'exec', input };
    case 'shell': return code ? inScript('exec_command') : plain('exec_command');
    case 'patch': return code ? inScript('apply_patch') : { type: 'custom_tool_call', name: 'apply_patch', input };
    case 'mcp': return code ? inScript(`mcp__${step.server}__${step.name}`) : plain(step.name, `mcp__${step.server}`);
    default: return code && !step.namespace && !tools.some(([, name]) => name === step.tool) ? inScript(step.tool) : plain(step.tool, step.namespace);
  }
}

/** Decides the answer: a tool call, or the final text. */
function plan(body, tools) {
  const input = body.input || [];
  const s = script(input);
  const say = text => ({ type: 'message', role: 'assistant', content: [{ type: 'output_text', text }] });
  if (body.text?.format?.schema?.properties?.title) return { run: s.run, reply: 'title', item: say('{"title":"Look around"}') };
  const code = tools.some(([, name]) => name === 'exec');
  const id = n => `call_${s.run}_${n}`;
  const done = input.filter(i => isOutput(i) && String(i.call_id).startsWith(`call_${s.run}_`)).length;
  // A sub-agent's own conversation has the task it was given, but not the call that started it.
  const sub = !input.some(i => i?.name === 'spawn_agent') && input.some(i => !isTurn(i) && /SUBTASK/.test(textOf(i)));
  const base = { run: s.run, mode: code ? 'code' : 'direct', results: done, sub };
  // A script that is still running (code mode gives the model control back after a while).
  const cell = /Script running with cell ID (\S+)/.exec(textOf(input.findLast(isOutput)))?.[1];
  if (cell && s.on_wait !== 'stop') return { ...base, reply: 'wait', item: { type: 'function_call', name: 'wait', arguments: JSON.stringify({ cell_id: cell }), call_id: `wait_${s.run}_${seq}` } };
  const step = cell ? null : (sub ? s.sub : s.steps)[done];
  if (!step) return { ...base, reply: 'final', item: say(s.final) };
  const running = [...input.filter(isOutput).map(textOf).join('\n').matchAll(/session ID (\d+)/g)].at(-1)?.[1];
  return { ...base, reply: 'call', item: { ...call(step, code, tools, running), call_id: id(done) } };
}

function replyStream(res, item, id) {
  const send = ev => res.write(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
  const full = { ...item, id: `item_mock_${id}` };
  res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache' });
  send({ type: 'response.created', response: { id: `resp_mock_${id}` } });
  if (item.type === 'message') {
    send({ type: 'response.output_item.added', output_index: 0, item: { ...full, content: [] } });
    send({ type: 'response.output_text.delta', item_id: full.id, output_index: 0, content_index: 0, delta: item.content[0].text });
  }
  send({ type: 'response.output_item.done', output_index: 0, item: full });
  send({ type: 'response.completed', response: { id: `resp_mock_${id}`, usage: { input_tokens: 10, input_tokens_details: null, output_tokens: 5, output_tokens_details: null, total_tokens: 15 } } });
  res.end();
}

function replyJson(res, status, obj) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(obj));
}

const server = http.createServer((req, res) => {
  const id = ++seq;
  const chunks = [];
  let size = 0;
  req.on('data', c => {
    size += c.length;
    if (size > MAX_BODY) { req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', () => {
    const url = new URL(req.url, 'http://mock');
    const entry = { seq: id, ts: Date.now(), method: req.method, path: url.pathname, signed_in: !!req.headers.authorization };
    if (req.method !== 'POST' || url.pathname !== '/v1/responses') {
      log({ ...entry, reply: 'not_found' });
      return replyJson(res, 404, { error: { message: `mock: no route ${req.method} ${url.pathname}` } });
    }
    let body, p, tools;
    try {
      const raw = Buffer.concat(chunks);
      body = JSON.parse((req.headers['content-encoding'] === 'zstd' ? zlib.zstdDecompressSync(raw) : raw).toString('utf8'));
      tools = offered(body);
      p = plan(body, tools);
    } catch (e) {
      log({ ...entry, reply: 'error', error: String(e) });
      return replyJson(res, 400, { error: { message: `mock: ${e}` } });
    }
    const { item, ...what } = p;
    log({ ...entry, model: body.model, ...what, tools: tools.map(t => t.filter(Boolean).join('.')), ...(LOG_TEXT ? { new_text: newText(body.input || []) } : {}) });
    replyStream(res, item, id);
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`MOCK_PORT=${server.address().port}`);
});
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => server.close(() => process.exit(0)));
