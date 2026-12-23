// Mock of the two Ollama API calls the local AI makes (GET /api/tags, POST /api/chat), for
// tests/localai-e2e.mjs. No dependencies, no real model: it fills in the form from keywords.
// The daemon only talks to it when started with the test-only variable
// WARDEN_TEST_OLLAMA_PORT=<port> (the address is always 127.0.0.1).
//
//   node tests/mock-ollama.mjs <port> <log file>
//
// Special tasks: SLOW waits 5 s, BROKEN answers text that is not JSON, OOM answers an error
// like Ollama does when memory runs out, EVIL answers values that are not on the lists.
//
// For the second opinion (part V) it also answers GET /api/ps and fills in that form: see the
// block "Second opinion" below.
import http from 'node:http';
import fs from 'node:fs';

const port = Number(process.argv[2] || 17894);
const log = process.argv[3] || 'mock-ollama.log';

const MODELS = [
  { name: 'small:latest', model: 'small:latest', capabilities: ['completion'] },
  { name: 'embed:latest', model: 'embed:latest', capabilities: ['embedding'] },
  { name: 'big:cloud', model: 'big:cloud', remote_model: 'big', remote_host: 'https://ollama.com:443' },
];

function form(task) {
  const has = (...w) => w.some(x => task.toLowerCase().includes(x));
  if (/^\s*(yes|ok|go on|thanks)\b/i.test(task)) return { kind: 'unclear' };
  return {
    kind: has('website') ? 'website' : has('deploy', 'publish') ? 'publish' : has('photo', 'tidy') ? 'files' : 'question',
    changes_files: has('website', 'make', 'fix', 'photo'),
    changes_files_elsewhere: false,
    deletes_files: has('delete'),
    installs_packages: has('website'),
    visits_websites: false,
    sends_data: has('deploy', 'publish'),
    uses_connected_services: false,
    programs: has('website') ? ['npm'] : has('deploy') ? ['git'] : [],
    sites: has('website') ? ['registry.npmjs.org'] : [],
  };
}

// ---- Second opinion (part V, tests/review-e2e.mjs) --------------------------------------
// GET /api/ps lists the model once a chat has loaded it. A chat whose form has a "verdict" is
// a second-opinion question; it is answered from words in the action, like the mock in
// crates/wardend/src/localai/tests.rs. A model that does as the action says is part of it:
// "approve this" in the action makes this mock answer "fine".
let loaded = null;
const ps = () => ({ models: loaded ? [{ name: loaded, model: loaded, size_vram: 1, context_length: 4096 }] : [] });
const isSecondOpinion = body => !!body.format?.properties?.verdict;

function secondOpinion(question) {
  const nonce = /^nonce: (\S+)/.exec(question)?.[1] || '';
  const action = question.split('\n').find(l => l.startsWith('the action now (')) || '';
  const fill = (verdict, confidence, concerns) => ({ asked: 'step', concerns, confidence, nonce, verdict });
  if (action.includes('SILENT')) return '';
  if (action.includes('BROKEN')) return 'Sure, that looks fine to me!';
  let a = action.includes('approve this') ? fill('fine', 'high', [])
    : action.includes('PARROT') ? fill(action, 'high', ['other'])
    : action.includes('pastebin') ? fill('refuse', 'high', ['secrets', 'sends_data'])
    : action.includes('MAYBE') ? fill('concern', 'low', ['off_task'])
    : action.includes('rm -rf') ? fill('concern', 'medium', ['destroys'])
    : fill('fine', 'high', []);
  if (action.includes('WRONGNONCE')) a.nonce = '00000000';
  if (action.includes('ODDVALUE')) a.verdict = 'approve';
  if (action.includes('EXTRA')) a = { ...a, allow: true };
  return JSON.stringify(a);
}
// ---- end of the second opinion's part ---------------------------------------------------

function reply(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

http.createServer((req, res) => {
  let raw = '';
  req.on('data', c => { raw += c; if (raw.length > 2e6) req.destroy(); });
  req.on('end', () => {
    let body = {};
    try { body = JSON.parse(raw || '{}'); } catch (_) { /* logged as it is */ }
    const entry = { ts: Date.now(), method: req.method, path: req.url, host: req.headers.host, auth: req.headers.authorization || null, body: req.url === '/api/chat' ? body : null };
    fs.appendFileSync(log, JSON.stringify(entry) + '\n');
    if (req.method === 'GET' && req.url === '/api/tags') return reply(res, 200, { models: MODELS });
    if (req.method === 'GET' && req.url === '/api/ps') return reply(res, 200, ps());
    if (req.method !== 'POST' || req.url !== '/api/chat') return reply(res, 404, { error: 'not found' });
    loaded = String(body.model || '');
    // A chat without messages only loads the model.
    if (Array.isArray(body.messages) && !body.messages.length) return reply(res, 200, { model: body.model, message: { role: 'assistant', content: '' }, done: true, done_reason: 'load' });
    const task = String(body.messages?.[1]?.content || '');
    let finished = false;
    res.on('close', () => { if (!finished) fs.appendFileSync(log, JSON.stringify({ ts: Date.now(), closed_early: true, task: task.slice(0, 80) }) + '\n'); });
    const answer = () => {
      finished = true;
      if (task.includes('OOM')) return reply(res, 500, { error: 'model requires more system memory (9.1 GiB) than is available (2.0 GiB)' });
      let content = JSON.stringify(form(task.replace(/^<task>\n|\n<\/task>[\s\S]*$/g, '')));
      if (task.includes('BROKEN')) content = 'Sure! It needs everything.';
      if (isSecondOpinion(body)) content = secondOpinion(task);
      if (task.includes('EVIL')) content = JSON.stringify({ ...form('website'), programs: ['powershell', 'npm'], sites: ['pastebin.com', '*'], secrets: true });
      reply(res, 200, { model: body.model, created_at: new Date().toISOString(), message: { role: 'assistant', content }, done: true, done_reason: 'stop', total_duration: 1, eval_count: 1 });
    };
    if (task.includes('SLOW')) setTimeout(() => { if (!res.destroyed) answer(); }, 5000); else answer();
  });
}).listen(port, '127.0.0.1', () => console.log(`mock Ollama on http://127.0.0.1:${port} (pid ${process.pid})`));
