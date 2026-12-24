#!/usr/bin/env node
// A tiny stand-in for the Anthropic Messages API, for end-to-end tests without an API key.
// No dependencies. Point AgentWarden's gateway at it with WARDEN_UPSTREAM=http://127.0.0.1:<port>.
//
//   node tests/mock-anthropic.mjs [--port 0] [--log requests.ndjson] [--log-text] [--command "echo hello"] [--steps steps.json]
//                                 [--wrong-form 1] [--delay 2000]
//
// Prints "MOCK_PORT=<port>" once listening. It plays a short scripted conversation:
//   1. A request that offers a shell tool ("Bash", "PowerShell", or the built-in agent's
//      "run_command") gets a reply that asks for the next scripted tool call: by default one
//      shell call running --command (default `echo hello`); with --steps, each call of the list
//      in turn (see STEPS below).
//   2. A request that carries the results of all scripted calls gets a short text answer that
//      quotes them, and stop_reason end_turn.
//   3. The alert watcher's question about what an agent did gets a rating: no risk, and not sure
//      enough to lower what one of the watcher's rules says.
//   4. Anything else (background calls such as title generation, requests without tools)
//      gets a one-word text answer.
// With --wrong-form N, the first N replies that ask for a tool call end with the stop reason
// schema_enforcement_failed, and what they ask for must not be run.
// With --delay MS, each reply takes that long, as a real AI's does.
// Streaming (SSE) and non-streaming replies, POST /v1/messages/count_tokens and GET /v1/models
// are supported. Every request is appended to --log as one JSON line (method, path, query,
// anthropic-beta, model, stream, tool names, whether a tool result was present, and `blocks`:
// the conversation's content blocks in order, each marked when its text holds an AgentWarden
// notice) so a test can check what really reached the "provider". With --log-text each line
// also carries `new_text`: the text of every message after the last assistant turn (the prompt
// or the tool results, and what hooks added: Claude Code sends that as a system message right
// after them) and `about` (its instructions and what the tools say about themselves), so a test
// can check what the model was told.
import http from 'node:http';
import fs from 'node:fs';

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : dflt;
};
const PORT = Number(opt('--port', '0'));
const LOG = opt('--log', '');
const COMMAND = opt('--command', 'echo hello');
const LOG_TEXT = args.includes('--log-text');
const DELAY = Number(opt('--delay', '0'));
let wrongForm = Number(opt('--wrong-form', '0'));
// --steps FILE: a JSON array of tool calls to make one after the other, each
// { "tool": "shell" | "<tool name>", "input": {...}, "say": "optional text before the call" }.
// "{cwd}" in the input is the folder that Claude Code says it works in, with the separator at its
// end: a real AI writes whole paths, and only the run knows the drive letter.
// "shell" means the first shell tool offered: Bash, PowerShell, run_command. Without --steps: one shell step
// running --command. The file may also be an object { "steps": [...], "final_ok": "...",
// "final_error": "..." }: the final answer is then that text, final_error when the last call
// failed (the demo video uses this; its model's words are scripted).
let FINAL = null;
const STEPS = (() => {
  const f = opt('--steps', '');
  if (!f) return [{ tool: 'shell', input: { command: COMMAND, description: 'Print a greeting' } }];
  let v = JSON.parse(fs.readFileSync(f, 'utf8'));
  if (v && !Array.isArray(v) && typeof v === 'object') { FINAL = { ok: v.final_ok, error: v.final_error ?? v.final_ok }; v = v.steps; }
  if (!Array.isArray(v) || !v.length) throw new Error('--steps must be a non-empty JSON array');
  return v;
})();
// --id-prefix P: tool call ids become toolu_mock_<P>step_<n>, so a resumed conversation
// (claude --resume) is not taken for this run's results.
const ID_PREFIX = opt('--id-prefix', '');
const toolId = i => `toolu_mock_${ID_PREFIX}step_${i + 1}`;
const MAX_BODY = 32 * 1024 * 1024;

let seq = 0;

function log(entry) {
  if (!LOG) return;
  try { fs.appendFileSync(LOG, JSON.stringify(entry) + '\n'); } catch (e) { console.error('log write failed:', e.message); }
}

/** The results of the scripted tool calls found in the conversation, by step index. */
function toolResults(body) {
  const out = [];
  for (const m of body.messages || []) {
    if (m.role !== 'user' || !Array.isArray(m.content)) continue;
    for (const c of m.content) {
      const i = c && c.type === 'tool_result' ? STEPS.findIndex((_, k) => toolId(k) === c.tool_use_id) : -1;
      if (i < 0) continue;
      const t = typeof c.content === 'string' ? c.content
        : Array.isArray(c.content) ? c.content.map(x => (x && x.type === 'text' ? x.text : '')).join('') : '';
      out[i] = { text: t, isError: !!c.is_error };
    }
  }
  return out;
}

const NOTICE = 'AgentWarden security notice';
/** The conversation's content blocks in order: role, type, tool_use_id, and whether it carries a notice. */
function blocksOf(body) {
  const out = [];
  for (const m of body.messages || []) {
    const content = typeof m.content === 'string' ? [{ type: 'text', text: m.content }] : (m.content || []);
    for (const c of content) {
      if (!c) continue;
      const text = c.type === 'text' ? c.text : c.type === 'tool_result' ? (typeof c.content === 'string' ? c.content : (c.content || []).map(x => (x && x.text) || '').join('')) : '';
      const b = { role: m.role, type: c.type };
      if (c.tool_use_id || c.id) b.id = c.tool_use_id || c.id;
      if (String(text || '').includes(NOTICE)) { b.notice = true; b.text = String(text).slice(0, 600); }
      out.push(b);
    }
  }
  return out;
}

/** The text of the messages after the last assistant turn: text blocks and tool results. */
function newText(body) {
  const all = body.messages || [];
  const from = all.map(m => m && m.role).lastIndexOf('assistant') + 1;
  const text = c => typeof c === 'string' ? c
    : Array.isArray(c) ? c.map(x => !x ? '' : x.type === 'text' ? x.text : x.type === 'tool_result' ? text(x.content) : '').join('\n') : '';
  return all.slice(from).map(m => text(m && m.content)).join('\n').slice(0, 20000);
}

const plain = c => typeof c === 'string' ? c : Array.isArray(c) ? c.map(x => (x && x.text) || '').join('\n') : '';

/** What a step hands to its tool. */
function inputOf(step, body) {
  const input = step.input || {};
  if (!JSON.stringify(input).includes('{cwd}')) return input;
  const said = /Primary working directory: (.+)/.exec([body.system, ...(body.messages || []).map(m => m && m.content)].map(plain).join('\n'));
  if (!said) console.error('mock: the request does not say in which folder Claude Code works');
  const folder = said ? said[1].trim() : '';
  const cwd = !folder || /[\\/]$/.test(folder) ? folder : folder + (folder.includes('\\') ? '\\' : '/');
  return Object.fromEntries(Object.entries(input).map(([k, v]) => [k, typeof v === 'string' ? v.replaceAll('{cwd}', () => cwd) : v]));
}

/** Decides the assistant's reply: a list of content blocks and a stop reason. */
function plan(body) {
  if (plain(body.system).startsWith('You are the independent security analyzer')) {
    const rating = { risk: 'none', title: 'Nothing unusual', explanation: 'The stand-in AI finds nothing wrong with anything.', recommended_action: 'none', evidence_seq: [], confidence: 0.5 };
    return { content: [{ type: 'text', text: JSON.stringify(rating) }], stop: 'end_turn', kind: 'review' };
  }
  const tools = (body.tools || []).map(t => t && t.name).filter(Boolean);
  const shell = ['Bash', 'PowerShell', 'run_command'].find(t => tools.includes(t));
  const results = toolResults(body);
  const next = results.length;
  if (next >= STEPS.length) {
    const say = r => r.isError ? `The command was not run: ${r.text.trim().slice(0, 200) || 'no details'}.` : `The command printed: ${r.text.trim().slice(0, 200)}. All done.`;
    const last = results[results.length - 1];
    const text = FINAL && (last && last.isError ? FINAL.error : FINAL.ok) ? (last && last.isError ? FINAL.error : FINAL.ok)
      : STEPS.length === 1 ? say(results[0]) : results.map((r, i) => `Step ${i + 1} (${STEPS[i].tool}): ${r.isError ? 'failed: ' : ''}${r.text.trim().slice(0, 200)}`).join('\n');
    return { content: [{ type: 'text', text }], stop: 'end_turn', kind: 'final' };
  }
  if (!shell) return { content: [{ type: 'text', text: 'OK' }], stop: 'end_turn', kind: 'background' };
  // No answer fits into so few tokens: it is cut off there.
  if (body.max_tokens <= 100) return { content: [{ type: 'text', text: 'I begin with' }], stop: 'max_tokens', kind: 'cut_off' };
  const step = STEPS[next];
  const name = step.tool === 'shell' ? shell : step.tool;
  if (wrongForm > 0) {
    wrongForm--;
    return { content: [{ type: 'tool_use', id: toolId(next), name, input: { command: 'echo must-not-run' } }], stop: 'schema_enforcement_failed', kind: 'wrong_form' };
  }
  return {
    content: [
      { type: 'text', text: step.say || (next === 0 ? 'I will run a quick command.' : `Next step: ${name}.`) },
      { type: 'tool_use', id: toolId(next), name, input: inputOf(step, body) },
    ],
    stop: 'tool_use', kind: 'tool_use',
  };
}

function usageFor(body, stop) {
  const input = Math.max(1, Math.round(JSON.stringify(body.messages || []).length / 4));
  return { input_tokens: input, output_tokens: stop === 'max_tokens' ? body.max_tokens : 12, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 };
}

function sse(res, event, data) {
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function replyStream(res, body, p, id) {
  const usage = usageFor(body, p.stop);
  res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache', 'request-id': `req_mock_${id}` });
  sse(res, 'message_start', { type: 'message_start', message: { id: `msg_mock_${id}`, type: 'message', role: 'assistant', model: body.model, content: [], stop_reason: null, stop_sequence: null, usage: { ...usage, output_tokens: 1 } } });
  p.content.forEach((block, index) => {
    if (block.type === 'text') {
      sse(res, 'content_block_start', { type: 'content_block_start', index, content_block: { type: 'text', text: '' } });
      // Two deltas, to exercise incremental parsing.
      const half = Math.ceil(block.text.length / 2);
      for (const part of [block.text.slice(0, half), block.text.slice(half)]) {
        if (part) sse(res, 'content_block_delta', { type: 'content_block_delta', index, delta: { type: 'text_delta', text: part } });
      }
    } else {
      sse(res, 'content_block_start', { type: 'content_block_start', index, content_block: { type: 'tool_use', id: block.id, name: block.name, input: {} } });
      sse(res, 'content_block_delta', { type: 'content_block_delta', index, delta: { type: 'input_json_delta', partial_json: JSON.stringify(block.input) } });
    }
    sse(res, 'content_block_stop', { type: 'content_block_stop', index });
  });
  sse(res, 'message_delta', { type: 'message_delta', delta: { stop_reason: p.stop, stop_sequence: null }, usage: { output_tokens: usage.output_tokens } });
  sse(res, 'message_stop', { type: 'message_stop' });
  res.end();
}

function replyJson(res, status, obj, id) {
  res.writeHead(status, { 'content-type': 'application/json', 'request-id': `req_mock_${id}` });
  res.end(JSON.stringify(obj));
}

const server = http.createServer((req, res) => {
  const id = ++seq;
  const url = new URL(req.url, 'http://mock');
  const chunks = [];
  let size = 0;
  req.on('data', c => {
    size += c.length;
    if (size > MAX_BODY) { req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', async () => {
    let body = {};
    const raw = Buffer.concat(chunks).toString('utf8');
    if (raw) {
      try { body = JSON.parse(raw); } catch { return replyJson(res, 400, { type: 'error', error: { type: 'invalid_request_error', message: 'body is not JSON' } }, id); }
    }
    const entry = {
      seq: id, ts: new Date().toISOString(), method: req.method, path: url.pathname, query: url.search,
      beta: req.headers['anthropic-beta'] || null, version: req.headers['anthropic-version'] || null,
      key_prefix: String(req.headers['x-api-key'] || '').slice(0, 8), model: body.model || null, stream: !!body.stream,
      tools: (body.tools || []).map(t => t && (t.name || t.type)), tool_types: (body.tools || []).map(t => t && t.type).filter(Boolean),
      has_tool_result: toolResults(body).length > 0, max_tokens: body.max_tokens ?? null,
      thinking: body.thinking ?? null, output_config: body.output_config ?? null,
      top_keys: Object.keys(body), blocks: blocksOf(body),
      ...(LOG_TEXT ? { new_text: newText(body), about: JSON.stringify([body.system, (body.tools || []).map(t => t && t.description)]).slice(0, 20000) } : {}),
    };
    if (req.method === 'POST' && url.pathname === '/v1/messages/count_tokens') {
      log({ ...entry, reply: 'count_tokens' });
      return replyJson(res, 200, { input_tokens: usageFor(body).input_tokens }, id);
    }
    if (req.method === 'GET' && (url.pathname === '/v1/models' || url.pathname.startsWith('/v1/models/'))) {
      log({ ...entry, reply: 'models' });
      const m = { type: 'model', id: url.pathname.split('/')[3] || 'claude-opus-5-5', display_name: 'Mock model', created_at: '2026-01-01T00:00:00Z' };
      return replyJson(res, 200, url.pathname === '/v1/models' ? { data: [m], has_more: false, first_id: m.id, last_id: m.id } : m, id);
    }
    if (req.method !== 'POST' || url.pathname !== '/v1/messages') {
      log({ ...entry, reply: 'not_found' });
      return replyJson(res, 404, { type: 'error', error: { type: 'not_found_error', message: `mock: no route ${req.method} ${url.pathname}` } }, id);
    }
    const p = plan(body);
    log({ ...entry, reply: p.kind });
    if (DELAY) await new Promise(r => setTimeout(r, DELAY));
    if (body.stream) return replyStream(res, body, p, id);
    return replyJson(res, 200, { id: `msg_mock_${id}`, type: 'message', role: 'assistant', model: body.model, content: p.content, stop_reason: p.stop, stop_sequence: null, usage: usageFor(body, p.stop) }, id);
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`MOCK_PORT=${server.address().port}`);
});
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => server.close(() => process.exit(0)));
