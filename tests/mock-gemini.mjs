#!/usr/bin/env node
// A tiny stand-in for the Gemini API, for end-to-end tests of Gemini CLI without an account.
// No dependencies. Point Gemini CLI at it with GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:<port>,
// any GEMINI_API_KEY, and "security": { "auth": { "selectedType": "gemini-api-key" } }.
//
//   node tests/mock-gemini.mjs [--port 0] [--log requests.ndjson] [--log-text] [--log-body] [--steps steps.json]
//
// Prints "MOCK_PORT=<port>" once listening. It plays short scripted conversations:
//   1. A request that offers tools gets a reply that calls the next scripted tool.
//   2. A request that carries the results of all scripted calls gets a short text answer that
//      quotes them.
//   3. Anything else (choosing a model, "who speaks next", summaries: requests without tools)
//      gets "OK", or, when it asks for JSON, a small object that fits the schema it sent.
// --steps FILE: a JSON array of tool calls to make one after the other, each
// { "tool": "<tool name>", "input": {...}, "say": "optional text before the call" }; or an
// object { "<prompt>": [ ...calls ], ... } for a session with several prompts: the script whose
// key is found in the last thing the person typed is played, and the file is read again for
// every request. Without --steps: one run_shell_command that prints hello.
//
// Streaming (:streamGenerateContent, SSE) and plain (:generateContent) replies and :countTokens
// are supported. Every request is appended to --log as one JSON line (method, path, model, the
// tool names, the results it carries); with --log-text also `new_text`: the text of everything
// after the model's last turn (the prompt or the tool results, and what hooks added), so a test
// can check what the model was told; --log-body adds the whole request.
//
// It is also a dead end for everything else: set HTTPS_PROXY to it (and NO_PROXY=127.0.0.1) and
// each attempt to reach another computer is written to the log as { "outside": "host:port" } and
// refused. That way a test can prove that an upload was, or was not, tried, and nothing leaves
// the PC either way.
import http from 'node:http';
import fs from 'node:fs';

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : dflt;
};
const PORT = Number(opt('--port', '0'));
const LOG = opt('--log', '');
const LOG_TEXT = args.includes('--log-text');
const LOG_BODY = args.includes('--log-body');
const STEPS_FILE = opt('--steps', '');
const MAX_BODY = 32 * 1024 * 1024;
const ID = 'mock_step_';

let seq = 0;

function log(entry) {
  if (!LOG) return;
  try { fs.appendFileSync(LOG, JSON.stringify(entry) + '\n'); } catch (e) { console.error('log write failed:', e.message); }
}

/** The scripted calls for this conversation, and where its last prompt stands in it. */
function script(contents) {
  const v = STEPS_FILE ? JSON.parse(fs.readFileSync(STEPS_FILE, 'utf8')) : [{ tool: 'run_shell_command', input: { command: 'echo hello', description: 'Print a greeting' } }];
  if (Array.isArray(v)) return { steps: v, from: 0 };
  for (let i = contents.length - 1; i >= 0; i--) {
    if (contents[i].role !== 'user') continue;
    const said = textOf(contents[i]);
    const key = Object.keys(v).find(k => said.includes(k));
    if (key) return { steps: v[key], from: i };
  }
  return { steps: [], from: 0 };
}

/** Everything a message says: text parts, and what tools answered. */
function textOf(content) {
  return (content?.parts || []).map(p => {
    if (typeof p?.text === 'string') return p.text;
    const r = p?.functionResponse?.response;
    if (!r) return '';
    return typeof r.output === 'string' ? r.output : typeof r.error === 'string' ? r.error : JSON.stringify(r);
  }).join('\n');
}

/** The answers of tools since `from`, in order. */
const results = (contents, from) => contents.slice(from).flatMap(c => (c.parts || []).filter(p => p?.functionResponse).map(p => p.functionResponse));

/** The text of the messages after the model's last turn. */
function newText(contents) {
  const from = contents.map(c => c?.role).lastIndexOf('model') + 1;
  return contents.slice(from).map(textOf).join('\n').slice(0, 20000);
}

const toolNames = body => (body.tools || []).flatMap(t => (t.functionDeclarations || []).map(f => f.name));

/** The smallest value that fits a JSON schema ("user" where the choice is who speaks next). */
function sample(schema) {
  if (!schema || typeof schema !== 'object') return 'mock';
  if (Array.isArray(schema.enum)) return schema.enum.includes('user') ? 'user' : schema.enum[0];
  switch (String(schema.type || (schema.properties ? 'object' : 'string')).toLowerCase()) {
    case 'object': return Object.fromEntries(Object.entries(schema.properties || {}).map(([k, v]) => [k, sample(v)]));
    case 'array': return [];
    case 'number': case 'integer': return schema.minimum ?? 1;
    case 'boolean': return false;
    default: return 'mock';
  }
}

/** Decides the model's reply: a list of parts and what kind of reply it is. */
function plan(body) {
  const contents = body.contents || [];
  const offered = toolNames(body);
  if (!offered.length) {
    const schema = body.generationConfig?.responseJsonSchema || body.generationConfig?.responseSchema;
    return { parts: [{ text: schema ? JSON.stringify(sample(schema)) : 'OK' }], kind: 'background' };
  }
  const { steps, from } = script(contents);
  const done = results(contents, from);
  if (done.length < steps.length) {
    const step = steps[done.length];
    const call = { id: `${ID}${contents.length}_${done.length + 1}`, name: step.tool, args: step.input || {} };
    return { parts: [...(step.say ? [{ text: step.say }] : []), { functionCall: call }], kind: 'tool_use' };
  }
  const say = r => String(r.response?.error ?? r.response?.output ?? '').trim().slice(0, 200);
  return { parts: [{ text: done.map((r, i) => `Step ${i + 1} (${r.name}): ${r.response?.error ? 'failed: ' : ''}${say(r)}`).join('\n') || 'Nothing to do.' }], kind: 'final' };
}

const tokens = body => Math.max(1, Math.round(JSON.stringify(body.contents || []).length / 4));

function reply(body, parts, model, id) {
  const input = tokens(body);
  return {
    candidates: [{ content: { role: 'model', parts }, finishReason: 'STOP', index: 0 }],
    usageMetadata: { promptTokenCount: input, candidatesTokenCount: 12, totalTokenCount: input + 12 },
    modelVersion: model, responseId: `mock-${id}`,
  };
}

function send(res, status, obj) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

const server = http.createServer((req, res) => {
  const id = ++seq;
  const url = new URL(req.url, 'http://mock');
  if (url.host !== 'mock') {
    log({ seq: id, ts: new Date().toISOString(), outside: url.host, method: req.method, path: url.pathname });
    res.writeHead(403); res.end('This is a test: nothing leaves this PC.');
    return;
  }
  const chunks = [];
  let size = 0;
  req.on('data', c => {
    size += c.length;
    if (size > MAX_BODY) { req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', () => {
    let body = {};
    const raw = Buffer.concat(chunks).toString('utf8');
    if (raw) {
      try { body = JSON.parse(raw); } catch { return send(res, 400, { error: { code: 400, message: 'body is not JSON', status: 'INVALID_ARGUMENT' } }); }
    }
    // /v1beta/models/<model>:<method>
    const [, model = '', method = ''] = /\/models\/([^:/]+):(\w+)$/.exec(url.pathname) || [];
    const contents = body.contents || [];
    const entry = {
      seq: id, ts: new Date().toISOString(), method: req.method, path: url.pathname, model, call: method,
      tools: toolNames(body), results: results(contents, 0).map(r => ({ id: r.id, name: r.name, failed: r.response?.error !== undefined })),
      ...(LOG_TEXT ? { new_text: newText(contents) } : {}),
      ...(LOG_BODY ? { body } : {}),
    };
    if (req.method === 'POST' && method === 'countTokens') {
      log({ ...entry, reply: 'count_tokens' });
      return send(res, 200, { totalTokens: tokens(body) });
    }
    if (req.method !== 'POST' || !['streamGenerateContent', 'generateContent'].includes(method)) {
      log({ ...entry, reply: 'not_found' });
      return send(res, 404, { error: { code: 404, message: `mock: no route ${req.method} ${url.pathname}`, status: 'NOT_FOUND' } });
    }
    let p;
    try { p = plan(body); } catch (e) { return send(res, 500, { error: { code: 500, message: `mock: ${e.message}`, status: 'INTERNAL' } }); }
    log({ ...entry, reply: p.kind });
    if (method === 'generateContent') return send(res, 200, reply(body, p.parts, model, id));
    // One event per part, as the real service does; only the last one says that it is over.
    res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache' });
    p.parts.forEach((part, i) => {
      const r = reply(body, [part], model, id);
      if (i < p.parts.length - 1) delete r.candidates[0].finishReason;
      res.write(`data: ${JSON.stringify(r)}\r\n\r\n`);
    });
    res.end();
  });
});
// A program that was told to use this as its proxy asks for a tunnel to another computer.
server.on('connect', (req, socket) => {
  log({ seq: ++seq, ts: new Date().toISOString(), outside: req.url, method: 'CONNECT' });
  socket.on('error', () => {});
  socket.end('HTTP/1.1 403 This is a test: nothing leaves this PC\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`MOCK_PORT=${server.address().port}`);
});
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => server.close(() => process.exit(0)));
