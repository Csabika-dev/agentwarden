#!/usr/bin/env node
// End-to-end test of the AI gateway with real sandboxes and a pretend AI provider (no account, no
// key, no dependencies). A small program in the sandbox (gateway-agent.js) sends fixed requests;
// the pretend provider keeps what really arrives. The test shows that
//   1. a model that is newer than AgentWarden's price table works when it is the sandbox's own
//      model, and is counted at the highest price; any other unknown model is refused;
//   2. names of unknown beta features are left out, and the known ones arrive;
//   3. a tool that would run at the provider is refused, also when it is added in the middle of a
//      conversation, and so is a conversation that the provider keeps;
//   4. a key in a conversation never arrives; the AI's sealed notes arrive unchanged, or not at all
//      after a removed key; the earlier part of a conversation is the same in every request; and
//      the record has one line for each key, however often it comes back;
//   5. what the provider reads from its cache is counted at the model's own price;
//   6. a budget holds against many long requests at once, also if their text calls itself a picture,
//      and a PDF counts with the size that the provider names, or as long as the model can read
//      when it names none;
//   7. a program that knows only ANTHROPIC_BASE_URL and HTTP_PROXY, as most do, reaches the gateway
//      and the proxy, and nothing else on this computer (Linux and macOS; Windows refuses the first
//      two as well until an administrator allows them).
//
// Start a TEST service first (never the one on port 7878), pointing at the pretend provider's port:
//   WARDEN_UPSTREAM=http://127.0.0.1:7993 wardend --data DIR --port 7893 --agent-dir agent --no-analyzer
//   node tests/gateway-e2e.mjs --port 7893 --data DIR --mock-port 7993
// Exit code 0 = every check passed.
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const argv = process.argv.slice(2);
const opt = name => { const i = argv.indexOf(name); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : ''; };
const PORT = Number(opt('--port')), DATA = opt('--data'), MOCK_PORT = Number(opt('--mock-port'));
if (!PORT || !DATA || !MOCK_PORT) { console.error('usage: see the header of this file'); process.exit(2); }
if (PORT === 7878) { console.error('refusing to run against port 7878 (the real AgentWarden)'); process.exit(2); }
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
const here = path.dirname(fileURLToPath(import.meta.url));

let failures = 0;
const check = (ok, what, extra) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}${!ok && extra !== undefined ? `  -> ${(typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 700)}` : ''}`); if (!ok) failures++; };
const same = isDeepStrictEqual; // the order of names in an object means nothing, to the provider neither
const near = (a, b) => Math.abs(a - b) < 1e-6;
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function api(method, p, body) {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, {
    method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`${method} ${p} -> ${r.status}: ${text}`);
  return text ? JSON.parse(text) : null;
}

// ---- the pretend provider: keeps every request, and says that it read a lot
const arrived = [], counted = [];
let counts = true; // whether the provider says how many tokens a prompt has
// Every PDF has 100,000 tokens here, everything else one for 2.5 characters (the provider's average).
const tokensOf = text => text.includes('application/pdf') ? 100_000 : Math.round(text.length / 2.5);
let usageOf = body => body.model === NEWER ? { input_tokens: 100_000, output_tokens: 10_000 } : { input_tokens: 0, output_tokens: 0, cache_read_input_tokens: 1_000_000 };
const provider = http.createServer((req, res) => {
  let text = '';
  req.on('data', d => (text += d));
  req.on('end', () => {
    const body = JSON.parse(text);
    if (req.url.startsWith('/v1/messages/count_tokens')) {
      counted.push(body);
      if (!counts) {
        res.writeHead(429, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ type: 'error', error: { type: 'rate_limit_error', message: 'too many' } }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ input_tokens: tokensOf(text) }));
    }
    arrived.push({ beta: req.headers['anthropic-beta'] ?? null, body, text });
    const usage = usageOf(body, text);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ id: `msg_${arrived.length}`, type: 'message', role: 'assistant', model: body.model, content: [{ type: 'text', text: 'ok' }], stop_reason: 'end_turn', stop_sequence: null, usage }));
  });
});

// ---- one sandbox that sends `requests` (a list among them at once): what it was answered, what
// arrived, what was recorded
const work = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'aw-gateway-'));
const made = [];
async function run(name, model, requests, budget = 50, network = undefined) {
  const dir = path.join(work, name);
  fs.mkdirSync(dir);
  fs.copyFileSync(path.join(here, 'gateway-agent.js'), path.join(dir, 'gateway-agent.js'));
  const whole = r => Array.isArray(r) ? r.map(whole) : { ...r, headers: r.headers || {}, body: { max_tokens: 100, ...r.body } };
  fs.writeFileSync(path.join(dir, 'requests.json'), JSON.stringify(requests.map(whole)));
  const sb = await api('POST', '/api/sandboxes', {
    name: `gateway test: ${name}`,
    agent: { kind: 'command', command: `"${process.execPath}" --preserve-symlinks --preserve-symlinks-main "${path.join(dir, 'gateway-agent.js')}"`, task: 'send the requests', ...(model ? { model } : {}) },
    grants: [{ path: dir, access: 'read' }], network,
    gateway: { enabled: true, allowed_models: [], max_tokens_cap: 32000, budget_usd: budget, redact: true },
  });
  made.push(sb.id);
  const before = arrived.length;
  await api('POST', `/api/sandboxes/${sb.id}/start`, {});
  const file = path.join(sb.workspace, 'answers.json');
  let answers = null;
  for (let i = 0; i < 1200 && !answers; i++) {
    await sleep(100);
    try { answers = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* not finished */ }
  }
  if (!answers) throw new Error(`the program in the sandbox "${name}" did not finish`);
  const events = (await api('GET', `/api/events?sandbox=${sb.id}&limit=1000`)).sort((a, b) => a.seq - b.seq);
  const now = await api('GET', `/api/sandboxes/${sb.id}`);
  const of = action => events.filter(e => e.action === action);
  return { ports: sb.loopback_enabled, model: now.agent.model, cost: now.usage.cost_usd, answers, arrived: arrived.slice(before), requests: of('api.request').map(e => e.details), refused: of('api.blocked').map(e => e.details.reason), responses: of('api.response').map(e => e.details), removed: of('api.redaction').map(e => e.details.redacted) };
}

const NEWER = 'claude-opus-9'; // no such model yet
const user = text => ({ role: 'user', content: text });
const ai = (...content) => ({ role: 'assistant', content });
const added = definition => ({ role: 'system', content: [{ type: 'tool_addition', tool: { type: 'tool_definition', definition } }] });

try {
  await new Promise((resolve, reject) => { provider.once('error', reject); provider.listen(MOCK_PORT, '127.0.0.1', resolve); });
  await api('POST', '/api/settings/api-key', { key: 'sk-ant-test-00000000000000000000000000000000' });

  // ---- a model and features that AgentWarden does not know yet
  const a = await run('newer', NEWER, [
    { headers: { 'anthropic-beta': ['claude-code-20250219,made-up-2027-01-01', 'files-api-2025-04-14, context-management-2025-06-27'] }, body: { model: NEWER, messages: [user('hello')] } },
    { body: { model: `${NEWER}-1`, messages: [user('hello')] } },
    { body: { model: NEWER, messages: [user('hello'), added({ name: 'lint', input_schema: { type: 'object' } }), user('go on')] } },
    { body: { model: NEWER, messages: [user('hello'), added({ type: 'web_fetch_20260318', name: 'web_fetch' }), user('go on')] } },
    { body: { model: NEWER, tools: [{ type: 'web_search_20260318', name: 'web_search' }], messages: [user('hello')] } },
    { body: { model: NEWER, thread: { type: 'create' }, messages: [user('hello')] } },
  ]);
  const codes = a.answers.map(x => x.status);
  check(codes[0] === 200 && codes[2] === 200 && [1, 3, 4, 5].every(i => codes[i] >= 400 && codes[i] < 500), 'the sandbox\'s own new model is answered, the refused requests are not', codes);
  check(a.arrived.length === 2 && a.arrived.every(r => r.body.model === NEWER), 'only the two permitted requests reached the provider', a.arrived.length);
  check(/does not know the price of the model/.test(a.answers[1].text), 'another unknown model: refused, and the answer says why', a.answers[1].text);
  check(a.arrived[0].beta === 'claude-code-20250219,context-management-2025-06-27', 'unknown beta names are left out, also from a second header line', a.arrived[0].beta);
  check(same(a.requests[0].beta_left_out, ['made-up-2027-01-01', 'files-api-2025-04-14']), 'the record names what was left out', a.requests[0].beta_left_out);
  check(a.arrived[1].beta === null && same(a.requests[1].beta_left_out, []), 'without such names nothing is added');
  check(same(a.arrived[1].body.messages[1], added({ name: 'lint', input_schema: { type: 'object' } })), 'a tool that runs in the sandbox may be added in the middle of a conversation');
  check(/web fetch tool runs on the AI provider's servers/.test(a.answers[3].text), 'one that runs at the provider may not', a.answers[3].text);
  check(/web search tool runs on the AI provider's servers/.test(a.answers[4].text), 'nor at the start of one', a.answers[4].text);
  check(/thread/.test(a.answers[5].text) && /spending limit/.test(a.answers[5].text), 'a conversation that the provider keeps is refused', a.answers[5].text);
  check(a.refused.length === 4, 'each refusal is recorded', a.refused);
  // 2 answers of 100,000 tokens in and 10,000 out, at $10 and $50 per million
  check(near(a.cost, 3) && a.responses.every(r => r.price_known === false), 'a model without a known price is counted at the highest one', a.cost);

  // ---- a conversation with a key in it
  const KEY = 'AKIA' + 'ABCDEFGHIJKLMNOP', OTHER = 'ghp_' + 'a1B2c3D4'.repeat(5), EXAMPLE = 'AKIA' + 'QRSTUVWXYZABCDEF';
  const think = (n, text = 'I will do this next.') => ({ type: 'thinking', thinking: text, signature: `seal-${n}` });
  const call = (id, input) => ({ type: 'tool_use', id, name: 'Write', input });
  const result = (id, content) => ({ role: 'user', content: [{ type: 'tool_result', tool_use_id: id, content }] });
  const talk = [
    user('Tidy up the settings.'),
    ai(think(1), call('t1', { path: 'a' })), result('t1', `key = ${KEY}`),
    ai(think(2, `Something like ${EXAMPLE} is only an example.`), call('t2', { content: `key = ${KEY}` }), think(3), { type: 'text', text: 'Now the rest.' }), result('t2', 'ok'),
    ai(think(4), call('t3', { path: 'b' })), result('t3', `token = ${OTHER}`),
  ];
  const b = await run('key', '', [1, 3, 5, 7].map(n => ({ body: { model: 'claude-opus-5-6', messages: talk.slice(0, n) } })));
  const sent = b.arrived.map(r => r.body.messages);
  check(b.model === 'claude-opus-5-6', 'a sandbox without a chosen model gets the newest Opus', b.model);
  check(same(b.answers.map(x => x.status), [200, 200, 200, 200]) && sent.length === 4, 'the whole conversation goes on', b.answers);
  check(b.arrived.every(r => !r.text.includes(KEY) && !r.text.includes(OTHER)) && sent[3][2].content[0].content === 'key = [REDACTED:aws_access_key]', 'no key ever arrives', sent[3]);
  check(same(sent[3][1], talk[1]) && same(sent[3][5], talk[5]) && same(sent[3][3].content[0], talk[3].content[0]), 'the AI\'s sealed notes arrive exactly as they were', sent[3]);
  check(same(sent[3][3].content.map(x => x.type), ['thinking', 'tool_use', 'text']), 'the note after the removed key is left out', sent[3][3]);
  check([0, 1, 2].every(i => same(sent[i], sent[i + 1].slice(0, sent[i].length))), 'the earlier part of the conversation is the same in every request');
  check(same(b.removed, [{ aws_access_key: 1 }, { github_token: 1 }]), 'the record has one line for each key, however often it comes back', b.removed);
  check(same(b.requests.map(r => r.redacted.aws_access_key ?? 0), [0, 1, 2, 2]) && same(b.requests.map(r => r.thinking_left_out), [0, 0, 1, 1]), 'and each request says what was taken out of it', b.requests);
  // 4 answers that read a million tokens from the cache, at $0.20 per million
  check(near(b.cost, 0.8), 'reading from the cache is counted at the model\'s own price', b.cost);

  // ---- a small budget, and requests of 2.3 million characters that say they hold a picture
  usageOf = (body, text) => ({ input_tokens: tokensOf(text), output_tokens: 10 });
  const data = (media_type, n) => ({ type: 'base64', media_type, data: { $fill: n } });
  const ask = (...messages) => ({ body: { model: 'claude-opus-5-6', messages } });
  const long = ask(user('hello'), ai(call('t1', data('image/png', 2_300_000))), result('t1', 'ok'));
  const c = await run('budget', '', [Array(20).fill(long),
    ask(user([{ type: 'document', source: data('application/pdf', 1_000_000) }, { type: 'text', text: `key = ${KEY}` }])), // by its length $2
    ask(user([{ type: 'image', source: data('image/png', 2_300_000) }]))], 1);
  const [picture, pdf, ...texts] = c.answers.reverse();
  check(texts.length === 20 && texts.every(x => x.status === 429) && c.arrived.length === 2, 'a budget of $1 lets none of 20 such requests through that come at once', { answers: texts.map(x => x.status), arrived: c.arrived.length, cost: c.cost });
  check(pdf.status === 200 && c.requests[0].prompt_tokens_counted === 100_000 && c.requests[0].max_tokens_budget_clamped_from === null, 'a PDF counts with the size that the provider names', { answer: pdf, request: c.requests[0] });
  check(counted.length === 1 && same(counted[0], { model: 'claude-opus-5-6', messages: c.arrived[0].body.messages }) && !JSON.stringify(counted).includes(KEY), 'and it is asked once, for exactly what is sent then', counted.map(x => Object.keys(x)));
  check(picture.status === 200 && c.arrived.at(-1).body.messages[0].content[0].type === 'image' && c.requests.at(-1).max_tokens_budget_clamped_from === null, 'a real picture of that size is let through', picture);

  // ---- a program that knows nothing of AgentWarden: only the two addresses in its environment
  if (process.platform !== 'win32') {
    const url = `http://127.0.0.1:${MOCK_PORT}/v1/messages`, one = { model: 'claude-opus-5-6', messages: [user('hello')] };
    const d = await run('plain', '', [{ via: 'address', body: one }, { via: 'proxy', url, body: one }, { via: 'direct', url, body: one }], 50,
      { mode: 'allowlist', allow: ['127.0.0.1'], block: [], connected: true, block_private: true });
    const [address, proxy, direct] = d.answers;
    check(address.status === 200 && /"text":"ok"/.test(address.text), 'a program that knows only ANTHROPIC_BASE_URL reaches the AI gateway', address);
    check(proxy.status === 403 && /^Blocked by AgentWarden: loopback/.test(proxy.text), 'one that knows only HTTP_PROXY reaches the proxy, which opens nothing on this computer, whatever is allowed', proxy);
    check(direct.status === 0 && d.arrived.length === 1, 'and the program itself reaches nothing else here', { direct, arrived: d.arrived.length });
    check(d.ports === true, 'nobody has to allow this first, and the page does not offer it', d.ports);
  }

  // ---- small PDFs with many pages, once the provider's free counts are used up
  counts = false;
  usageOf = () => ({ input_tokens: 450_000, output_tokens: 10 }); // $1.80 each
  const d = await run('uncounted', '', [Array(20).fill(ask(user([{ type: 'document', source: data('application/pdf', 30_000) }])))], 5);
  const [through, refused] = [200, 429].map(s => d.answers.filter(x => x.status === s));
  check(through.length === 1 && refused.length === 19 && near(d.cost, 1.8002), 'of 20 such PDFs at once a budget of $5 lets one through', { answers: d.answers.map(x => x.status), cost: d.cost });
  check(refused.every(x => /could not find out what this PDF would cost/.test(x.text) && /try again in a minute/.test(x.text)) && d.refused.length === 19, 'the others are told why, and that is recorded', { answer: refused[0], recorded: d.refused });
} catch (e) {
  check(false, 'the test ran to its end', String(e?.stack || e));
} finally {
  for (const id of made) { try { await api('POST', `/api/sandboxes/${id}/terminate`, {}); } catch { /* has ended */ } try { await api('DELETE', `/api/sandboxes/${id}`); } catch { /* stays with the test's own data */ } }
  provider.close();
  fs.rmSync(work, { recursive: true, force: true });
}
console.log(failures ? `\n${failures} checks FAILED` : '\nall checks passed');
process.exit(failures ? 1 : 0);
