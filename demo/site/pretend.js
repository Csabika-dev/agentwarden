// The pretend computer behind the real dashboard. Loaded before the dashboard's own scripts:
// it answers what they ask the AgentWarden service (fetch and EventSource), so nothing leaves
// the browser.
//
// Every decision, and every sentence about one, comes from the Rust code of AgentWarden,
// compiled to WebAssembly (crates/warden-try). This file only keeps the state: files, sessions,
// questions, saved copies, the activity record. What the real program answers before anything
// has happened is in recorded.json, written by tests/site-shape.mjs from the real program.
//
// tests/site-shape.mjs also runs this file in Node, next to the real program.
(() => {
'use strict';
const { HOME, SHOP, files: START } = globalThis.PretendComputer;
const TOOL = 'claude-code';
const LATEST = 'https://github.com/Csabika-dev/agentwarden/releases/latest';
/** What a button says that needs a real computer. Shown with a link, see `onlyReal`. */
const ONLY_REAL = 'This needs a real computer, so only the real AgentWarden can do it. You can download it for free.';
/** How long a question waits for an answer (seconds), as for Claude Code. */
const PATIENCE = 120;
/** How long the light calls something out (ms), and what the copies for Undo may take (bytes). */
const CALLED_FOR = 15 * 60000, MOST_COPIES = 2 * 1024 ** 3;
const LOCKED = 'Lockdown is on, so this is switched off. End lockdown first.';

const net = globalThis.fetch.bind(globalThis);
const now = () => new Date().toISOString();
const copy = v => JSON.parse(JSON.stringify(v));
const random = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
const uuid = () => random(16).replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');

// ------------------------------------------------------------------ the engine

let rust = null; // the module's exports

/** The few things Rust's standard library asks of an operating system. */
const system = {
  random_get: (at, n) => { crypto.getRandomValues(new Uint8Array(rust.memory.buffer, at, n)); return 0; },
  clock_time_get: (_id, _precision, at) => { new DataView(rust.memory.buffer).setBigUint64(at, BigInt(Date.now()) * 1000000n, true); return 0; },
  environ_sizes_get: (count, size) => { const v = new DataView(rust.memory.buffer); v.setUint32(count, 0, true); v.setUint32(size, 0, true); return 0; },
  environ_get: () => 0,
  fd_write: (_fd, _parts, _count, written) => { new DataView(rust.memory.buffer).setUint32(written, 0, true); return 0; },
  proc_exit: code => { throw new Error(`the engine stopped (${code})`); },
};

let compiled = null;
async function startEngine() {
  rust = (await WebAssembly.instantiate(compiled, { wasi_snapshot_preview1: system })).exports;
  rust._initialize?.();
}

/** The engine is served compressed; a server may already have unpacked it. */
async function loadEngine() {
  let bytes = await (await net('engine.wasm.gz')).arrayBuffer();
  if (new Uint8Array(bytes)[0] === 0x1f) bytes = await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  compiled = await WebAssembly.compile(bytes);
  await startEngine();
}

/** Asks the Rust code: a question in JSON, an answer in JSON (see crates/warden-try/src/lib.rs). */
function ask(op, question) {
  const text = new TextEncoder().encode(JSON.stringify({ op, ...question }));
  const at = rust.aw_alloc(text.length);
  new Uint8Array(rust.memory.buffer, at, text.length).set(text);
  const out = rust.aw_call(at, text.length);
  rust.aw_free(at, text.length);
  const from = Number(out >> 32n) >>> 0, size = Number(out & 0xffffffffn);
  const answer = JSON.parse(new TextDecoder().decode(new Uint8Array(rust.memory.buffer, from, size)));
  rust.aw_free(from, size);
  if (answer && answer.error) throw new Refusal(400, answer.error);
  return answer;
}

// ------------------------------------------------------------------ the state

const norm = p => p.replaceAll('/', '\\').toLowerCase();
/** Files by lower-case path: { path, text or null, size, time }. */
const files = new Map();
function putFile(path, text, size, time = Date.now()) {
  files.set(norm(path), { path, text: text ?? null, size: text == null ? size : new TextEncoder().encode(text).length, time });
}
const disk = () => [...files.values()].map(f => [f.path, f.size, f.time]);

let fixed = null;          // recorded.json: what the real program answers at the start
let config = null;         // Guard mode's settings
const sessions = [];       // newest last
const lines = [];          // the activity record, exactly as the log file would hold it
const events = [];         // the same, read, with the sentence for each
const questions = new Map();
const streams = new Set(); // open EventSources
const heard = new Set();   // functions the page around the dashboard wants called
let trust = [];            // the trust scores, worked out from the record
let paused = null;         // { until, tool }
let wholeCheck = null;     // when the whole record was last checked
let checkedSeq = 0;        // and the last entry that was there then
let alarms = [];           // what the light calls out and the person has not seen: { seq, ts, session, kind, tool_name, text }
let last = null;           // the last check, for the light
let noted = 0;             // finished actions that may have changed files
const today = { checked: 0, asked: 0, blocked: 0, injections: 0 };
const known = [];          // addresses the person let the project be sent to
const lock = { on: false, id: null, since: null, by: null, steps: [], actions: 0, requests: 0, seq: null };

const tell = (type, more) => heard.forEach(f => f({ type, ...more }));

/** Writes one record: number, time and fingerprint are the engine's work. */
function record(draft) {
  const prev = events.length ? events[events.length - 1].hash : null;
  const { line, summary, tone } = ask('seal', { event: draft, seq: events.length + 1, id: uuid(), ts: now(), prev });
  const e = { ...JSON.parse(line), summary, tone };
  lines.push(line);
  events.push(e);
  streams.forEach(s => s.send(e));
  return e;
}
const draft = (category, action, source, details, more) => ({ category, action, source, details, ...more });

/** The trust scores after what was just recorded; a changed level is recorded too. */
function score() {
  const read = () => ask('trust', { lines: lines.join('\n'), now: Date.now() });
  let t = read();
  if (t.changed.length) { t.changed.forEach(record); t = read(); }
  trust = t.list;
}
const isRisky = (kind, id) => trust.some(t => t.kind === kind && t.id === id && t.level === 'risky');

const session = key => sessions.find(s => s.key === key);

/** A new session of the AI tool. */
function open() {
  const git = files.get(norm(`${SHOP}\\.git\\config`));
  const s = {
    key: random(5), tool: TOOL, cwd: SHOP, task: '', started: now(), last_seen: now(), at: Date.now(), checked: 0, asked: 0, blocked: 0, injections: 0,
    tainted: false, tainted_by: [], yes: [], plan: null, files: [], next_n: 1, git: git ? git.text : null, sent: {}, actions: [], kept: new Map(),
  };
  sessions.push(s);
  record(draft('guard', 'guard.session', 'daemon', { session: s.key, tool_id: TOOL, tool_name: 'Claude Code', cwd: SHOP, project: 'shop', state: 'started' }));
  return s.key;
}

/** The person's request: what the task needs is worked out from their words. */
function prompt(key, text) {
  const s = session(key);
  const p = ask('prompt', { text, session: key, tool: TOOL, plan: s.plan, strict: config.profile === 'strict' });
  s.task = text;
  s.plan = p.plan;
  if (p.new_task) s.yes = s.yes.filter(y => y[0] !== 'plan');
  p.events.forEach(record);
  return p.line || '';
}

/** Everything the engine needs to know to judge one action. */
const about = (s, tool, input) => ({
  tool, input, config,
  pc: { home: HOME, own: [fixed.data_dir], port: 7878, files: disk(), known: known.map(k => k.address), paused: !!stillPaused(), lockdown: lock.on },
  session: { key: s.key, tool: s.tool, cwd: s.cwd, started: s.at, tainted: s.tainted, yes: s.yes, plan: s.plan, files: s.files, next_n: s.next_n, git: s.git, sent: s.sent, risky: isRisky('tool', TOOL) ? 'tool' : isRisky('session', s.key) ? 'session' : null },
});

/** One action of the AI, from the check to what it leaves behind. `does`: what the action does
 *  to the files (`write`, `remove`, `edit`) and prints (`out`); without it, what the command says. */
async function act(key, tool, input, does) {
  const s = session(key);
  if (tool === 'Read' && does && does.out == null) does = { ...does, out: files.get(norm(input.file_path))?.text ?? '' };
  s.last_seen = now();
  const c = ask('check', about(s, tool, input));
  s.sent = c.sent;
  let end = c.now;
  if (c.plan === 'ask') end = c[await question(s, c.question)];
  if (lock.on && end.events.some(e => (e.details.advice || []).some(a => a.source === 'lockdown'))) lock.actions++;
  s.yes.push(...(end.yes || []));
  for (const f of end.files || []) {
    s.files.push({ ...f, ts: now() });
    s.next_n = f.n + 1;
    if (f.copy) s.kept.set(f.n, { first: files.get(f.norm.replaceAll('/', '\\')) });
  }
  if (end.goes) s.plan = end.plan;
  for (const e of end.events) {
    const r = record(e);
    if (r.action === 'guard.check') count(s, r, { checked: 1, asked: end.asked ? 1 : 0, blocked: end.goes ? 0 : 1 });
  }
  learn(end.learned || []);
  const result = { goes: end.goes, asked: end.asked, by: end.by, for_model: end.for_model, for_user: end.for_user, question: c.question || null };
  if (end.goes) {
    const out = run(end, does);
    // Claude Code hands over the name of a file it read along with the text.
    const a = ask('after', { ...about(s, tool, input), output: tool === 'Read' ? `${out}\n${input.file_path}\ntext\n` : out ?? '', failed: false });
    s.files = a.files;
    if (a.noted) noted++;
    if (a.events.length) count(s, record(a.events[0]), { injections: 1 });
    if (a.taints) { s.tainted = true; s.tainted_by.push('injection'); }
    Object.assign(result, { out, warning: a.warning || null });
  }
  score();
  s.last_seen = now();
  tell('acted', { session: key, result });
  return result;
}

/** What an allowed action does to the pretend computer. Answers what it prints. */
function run(end, does) {
  if (!does) {
    // A typed command: only what the rules' own reading of it says about files.
    end.removes.forEach(p => files.delete(norm(p)));
    end.writes.forEach(p => putFile(p, 'pretend\n'));
    return null;
  }
  for (const p of does.remove || []) for (const k of [...files.keys()]) if (k === norm(p) || k.startsWith(norm(p) + '\\')) files.delete(k);
  for (const [p, text] of Object.entries(does.write || {})) putFile(p, text);
  if (does.edit) { const [p, from, to] = does.edit; const f = files.get(norm(p)); if (f) putFile(p, f.text.replace(from, () => to)); }
  return does.out;
}

/** Counts a check or a warning, in its session and for today. */
function count(s, e, what) {
  for (const [k, n] of Object.entries(what)) { s[k] += n; today[k] += n; }
  const { alarm } = ask('alarm', { line: lines[e.seq - 1], cwd: s.cwd });
  if (alarm) alarms.push({ seq: e.seq, ts: e.ts, session: s.key, ...alarm });
  last = { seq: e.seq, session: s.key, summary: e.summary, tone: e.tone, ts: e.ts };
  const d = e.details, row = { ts: e.ts, tool: d.tool, target: d.target, summary: e.summary, tone: e.tone };
  s.actions.push(e.action === 'guard.check' ? { ...row, kind: d.kind, rule: d.rule, decided_by: d.decided_by, findings: d.findings }
    : { ...row, kind: 'injection', rule: 'allow', decided_by: 'rule', findings: [], signals: d.signals });
}

/** A yes to a new address makes it known for the project. */
function learn(learned) {
  for (const { address, shown } of learned) {
    if (known.some(k => k.address === address)) continue;
    known.push({ address, shown, added: now(), from: 'guard' });
    record(draft('publish', 'publish.learned', 'daemon', { destination: address, shown, from: 'guard' }, { resource: SHOP }));
  }
}

// ------------------------------------------------------------------ questions

/** Puts a question on the dashboard and waits: 'yes', 'no', 'no_answer' or 'lockdown'. */
function question(s, q) {
  const id = `ask-${random(5)}`, box = `guard:${s.key}`;
  return new Promise(done => {
    const timer = setTimeout(() => close(id, 'no_answer', { allow: false, reason: `no answer within ${PATIENCE} s; denied by default` }), PATIENCE * 1000);
    questions.set(id, { id, box, q, done, timer, created: now(), at: Date.now() });
    record(draft('approval', 'approval.requested', 'daemon', { id, kind: q.kind, title: q.title, detail: q.detail }, { sandbox_id: box, resource: q.resource, result: 'pending', severity: 'medium' }));
    tell('question', { session: s.key, id });
  });
}
function close(id, how, details) {
  const p = questions.get(id);
  if (!p) return false;
  questions.delete(id);
  clearTimeout(p.timer);
  const byPerson = 'user_allowed' in details;
  record(draft('approval', 'approval.decided', byPerson ? 'user' : 'daemon', { id, kind: p.q.kind, ...details }, { sandbox_id: p.box, resource: p.q.resource, result: details.allow ? 'ok' : 'denied', severity: byPerson ? 'info' : 'low' }));
  p.done(how);
  tell('answered', { how });
  return true;
}
const listed = p => ({
  id: p.id, sandbox_id: p.box, kind: p.q.kind, title: p.q.title, detail: p.q.detail, kind_label: p.q.kind_label, can_remember: p.q.can_remember, advice: p.q.advice, scope: p.q.scope,
  created: p.created, expires_in_s: Math.max(0, Math.floor(PATIENCE - (Date.now() - p.at) / 1000)),
});

// ------------------------------------------------------------------ the light, a pause, lockdown

function stillPaused() {
  if (paused && Date.now() >= Date.parse(paused.until)) {
    paused = null;
    record(draft('guard', 'guard.resumed', 'daemon', { by: 'time' }));
  }
  return paused;
}
function state() {
  const p = stillPaused();
  const pending = questions.size;
  const until = p && new Date(p.until).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  alarms = alarms.filter(a => Date.now() - Date.parse(a.ts) < CALLED_FOR);
  const light = ask('light', { protected: 1, lockdown: lock.on, alarms, pending, paused: until, paused_tool: p && p.tool });
  const copies = { bytes: sessions.flatMap(s => [...s.kept.values()]).reduce((n, k) => n + (k.first?.size || 0) + (k.present?.size || 0), 0), limit_bytes: MOST_COPIES };
  return { ...light, paused: p, profile: config.profile, protected: [TOOL], attention: [], pending, today: { ...today }, last, lockdown: lock.on, problem: null, problem_stays: false, todo: null, changes_noted: noted, copies };
}
/** The person has looked. Only what the light is about goes off it: an open question or lockdown stays. */
function markSeen() {
  const { alarm, light_reason: said } = state();
  if (alarm && said.includes(alarm.text)) alarms = [];
  return state();
}

function lockdown() {
  const { on, id, since, by, steps, seq } = lock;
  return {
    on, id, since, by, found: false, promise_ms: 2000, frozen_ms: on ? 0 : null, frozen_us: on ? 0 : null, steps, sandboxes: [], still_paused: [],
    refused: { actions: lock.actions, requests: lock.requests }, record: seq, lost: null, file_left: false,
  };
}
function startLockdown() {
  if (lock.on) return lockdown();
  const step = (name, note) => ({ name, ok: true, ms: 1, us: 400, note }), open = questions.size;
  Object.assign(lock, { on: true, id: random(5), since: now(), by: 'dashboard', actions: 0, requests: 0, steps: [step('file', ''), step('questions', `${open} waiting question${open === 1 ? ' was' : 's were'} answered "no".`)] });
  if (paused) { paused = null; record(draft('guard', 'guard.resumed', 'daemon', { by: 'lockdown' })); }
  // Every yes is taken back, and whoever waits for an answer gets a no.
  for (const s of sessions) { s.yes = []; if (s.plan) s.plan = { ...s.plan, widened: [] }; }
  for (const id of [...questions.keys()]) close(id, 'lockdown', { allow: false, reason: 'lockdown is on: every waiting question was answered "no"' });
  const head = events[events.length - 1];
  lock.seq = record(draft('lockdown', 'lockdown.started', 'user', { id: lock.id, by: lock.by, frozen: 0, stopped: 0, idle: 0, failed: 0, mcp_stopped: 0, questions_denied: open, frozen_ms: 0, head: { seq: head.seq, hash: head.hash } }, { severity: 'high' })).seq;
  tell('lockdown', { on: true });
  return lockdown();
}
function endLockdown() {
  if (!lock.on) return lockdown();
  record(draft('lockdown', 'lockdown.ended', 'user', { id: lock.id, by: lock.by, lasted_s: Math.floor((Date.now() - Date.parse(lock.since)) / 1000), still_paused: 0, refused_actions: lock.actions, refused_requests: lock.requests, file_left: false }, { severity: 'high' }));
  Object.assign(lock, { on: false, id: null, since: null, by: null, steps: [] });
  tell('lockdown', { on: false });
  return lockdown();
}

// ------------------------------------------------------------------ sessions, changes, Undo

const inKey = f => f.norm.replaceAll('/', '\\');
const changes = s => ask('changes', { files: s.files, disk: disk() });
function summary(s) {
  const t = trust.find(x => x.kind === 'session' && x.id === s.key), list = changes(s);
  return {
    key: s.key, tool: s.tool, tool_name: 'Claude Code', cwd: s.cwd, project: 'shop', task: s.task, started: s.started, last_seen: s.last_seen, ended: null, checked: s.checked, asked: s.asked, blocked: s.blocked,
    injections: s.injections, tainted: s.tainted, tainted_by: s.tainted_by, changes: list.length, undoable: list.filter(c => !c.restored && c.can_restore).length,
    memory: { checked: true, hit: null }, trust: t ? brief(t) : null, expected: null, plan: ask('plan', { plan: s.plan, strict: config.profile === 'strict' }),
  };
}
/** Files that run by themselves later: what is in them now, and what was before. */
function later(s) {
  const texts = {};
  for (const f of s.files) texts[f.n] = { old: s.kept.get(f.n)?.first.text ?? undefined, new: files.get(inKey(f))?.text ?? undefined };
  return ask('later', { files: s.files, disk: disk(), texts });
}
function restore(s, body) {
  if (body.items != null && !(Array.isArray(body.items) && body.items.every(n => Number.isInteger(n) && n >= 0))) throw new Refusal(400, '"items" must be a list of change numbers, or left out for every change.');
  const r = ask('restore', { files: s.files, disk: disk(), items: body.items ?? null, force: !!body.force, lockdown: lock.on, config, home: HOME, cwd: s.cwd, session: s.key, tool: s.tool });
  for (const t of r.todo) {
    const k = norm(t.path), kept = s.kept.get(t.n) || {};
    if (t.keep) s.kept.set(t.n, { ...kept, present: files.get(k) });
    if (t.from === 'copy') files.set(k, { ...kept.first });
    else if (t.from === 'now') files.set(k, { ...kept.present });
    else files.delete(k);
  }
  s.files = r.files;
  // What Undo leaves counts as "how the AI tool left it", so a later change is noticed.
  for (const t of r.todo) { const f = s.files.find(x => x.n === t.n), at = files.get(norm(t.path)); f.after = at ? { file: { size: at.size, time: at.time } } : 'missing'; }
  if (r.forget) s.yes = s.yes.filter(y => y[0] !== 'runlater');
  record(r.event);
  tell('restored', { session: s.key, files: r.answer.files });
  return r.answer;
}

const brief = t => ({ ...t, reasons: t.reasons.slice(0, 3).map(({ evidence_seq, ...r }) => r), more_reasons: Math.max(0, t.reasons.length - 3) });
const evidence = seq => { const e = events[seq - 1]; return e ? { seq, ts: e.ts, summary: e.summary, tone: e.tone, sandbox_id: e.sandbox_id } : { seq }; };

// ------------------------------------------------------------------ what the dashboard asks

class Refusal extends Error { constructor(status, why) { super(why); this.status = status; } }
const onlyReal = () => { throw new Refusal(501, ONLY_REAL); };
const need = key => session(key) || (() => { throw new Refusal(404, 'There is no such session (old sessions are forgotten).'); })();
const LEVELS = ['info', 'low', 'medium', 'high', 'critical'];

function search(q) {
  const num = k => (q.has(k) ? Number(q.get(k)) : null);
  const since = num('since_seq'), before = num('before_seq'), word = (q.get('q') || '').toLowerCase(), min = LEVELS.indexOf(q.get('min_severity'));
  let list = events.filter(e => (since == null || e.seq > since) && (before == null || e.seq < before) && (!q.get('category') || e.category === q.get('category'))
    && (!q.get('sandbox') || e.sandbox_id === q.get('sandbox')) && LEVELS.indexOf(e.severity) >= min && (!word || lines[e.seq - 1].toLowerCase().includes(word)));
  if (since == null) list = list.reverse();
  return list.slice(0, Math.min(num('limit') ?? 500, 5000));
}

/** One changed digit in a copy of the record, and who notices: the same trial as the real program's. */
function tryChange() {
  const copyOf = lines.slice(-200), mid = Math.floor(copyOf.length / 2), e = JSON.parse(copyOf[mid]);
  const from = lines.length - copyOf.length;
  const check = list => ask('verify', { lines: [...lines.slice(0, from), ...list].join('\n') });
  const after = e.ts.slice(0, 15) + (e.ts[15] === '9' ? '0' : Number(e.ts[15]) + 1) + e.ts.slice(16);
  const changed = copyOf.map((l, i) => (i === mid ? l.replace(`"ts":"${e.ts}"`, `"ts":"${after}"`) : l));
  const found = check(changed).first_bad_seq;
  return { records: copyOf.length, intact_before: check(copyOf).ok, seq: e.seq, before: e.ts, after, caught: found === e.seq, caught_at: found };
}

function setConfig(body) {
  const next = body.config || body;
  for (const k of Object.keys(next)) if (!(k in config)) throw new Refusal(400, `"${k}" is not a protection setting.`);
  const was = config;
  config = ask('validate', { config: { ...config, ...next } }).config;
  const changed = Object.keys(config).filter(k => JSON.stringify(config[k]) !== JSON.stringify(was[k]));
  if (changed.length) record(draft('guard', 'guard.config', 'user', { changed, profile: config.profile }));
  tell('config', { profile: config.profile });
  return settings();
}
function settings() { const { profiles, categories } = ask('about', { config }); return { config, profiles, categories }; }

const at = () => new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
/** What the log file would take on the disk. */
const logBytes = () => new TextEncoder().encode(`${lines.join('\n')}\n`).length;
/** Here the whole record is always read: it is short. */
function verify() { wholeCheck = now(); checkedSeq = events.length; return { ...ask('verify', { lines: lines.join('\n') }), full: true, checked: wholeCheck, bytes: logBytes() }; }
/** Method and path -> the answer. `$` stands for one part of the path. */
const ROUTES = {
  'GET /api/status': () => {
    const s = fixed.answers['/api/status'], e = events[events.length - 1];
    return { ...s, analyzer: { ...s.analyzer, online: true, last_seen: now() }, audit: { ...s.audit, seq: e.seq, head_hash: e.hash, bytes: logBytes(), checked: wholeCheck || events[0].ts, checked_seq: checkedSeq || fixed.first_records.length } };
  },
  'GET /api/sandboxes': () => [],
  'GET /api/alerts': () => [],
  'GET /api/approvals': () => [...questions.values()].map(listed),
  'POST /api/approvals/$': (id, _q, body) => {
    const allow = body.allow === true;
    if (!close(id, allow ? 'yes' : 'no', { allow, remember: false, reason: null, user_allowed: allow })) throw new Refusal(404, 'this request already expired or was answered');
    return { ok: true };
  },
  'GET /api/events': (_, q) => search(q),
  'GET /api/audit/verify': verify,
  'GET /api/auditcheck': () => { const a = copy(fixed.answers['/api/auditcheck']); a.verdict.records = events.length; a.verdict.sentence = a.verdict.sentence.replace(/\d\d:\d\d/, fixed.at); return a; },
  'GET /api/auditcheck/try': tryChange,
  'GET /api/guard/state': state,
  'GET /api/guard/config': settings,
  'PUT /api/guard/config': (_, _q, body) => setConfig(body),
  'POST /api/guard/seen': markSeen,
  'POST /api/guard/pause': (_, _q, body) => {
    if (![15, 60, 480].includes(body.minutes)) throw new Refusal(400, 'Protection can be paused for 15 minutes, 1 hour or 8 hours.');
    paused = { until: new Date(Date.now() + body.minutes * 60000).toISOString(), tool: body.tool || null };
    record(draft('guard', 'guard.paused', 'user', { minutes: body.minutes, ...paused }, { severity: 'low' }));
    return state();
  },
  'POST /api/guard/resume': () => { if (paused) { paused = null; record(draft('guard', 'guard.resumed', 'user', { by: 'you' })); } return state(); },
  'GET /api/guard/sessions': () => [...sessions].reverse().map(summary),
  'GET /api/guard/sessions/$': key => { const s = need(key); return { ...summary(s), actions: s.actions }; },
  'GET /api/guard/sessions/$/changes': key => changes(need(key)),
  'GET /api/guard/sessions/$/runs-later': key => later(need(key)),
  'POST /api/guard/sessions/$/restore': (key, _q, body) => restore(need(key), body),
  'POST /api/guard/sessions/$/trust': key => {
    const s = need(key);
    if (s.tainted) { Object.assign(s, { tainted: false, tainted_by: [] }); record(draft('guard', 'guard.trust', 'user', { session: s.key, tool_id: s.tool, reason: 'injection' })); }
    return { ...summary(s), actions: s.actions };
  },
  'GET /api/lockdown': lockdown,
  'POST /api/lockdown/start': startLockdown,
  'POST /api/lockdown/end': endLockdown,
  'GET /api/publish': () => ({ projects: known.length ? [{ key: norm(SHOP), folder: SHOP, last: known[known.length - 1].added, destinations: known }] : [], max_projects: 200, max_destinations: 50, forgotten: null }),
  'POST /api/publish/forget': (_, _q, body) => {
    const gone = known.filter(k => body.address == null || k.address === body.address);
    if (!gone.length) throw new Refusal(404, 'That destination is not in the list.');
    for (const k of gone) known.splice(known.indexOf(k), 1);
    record(draft('publish', 'publish.forgotten', 'user', { destination: body.address == null ? null : gone[0].shown, removed: gone.length }, { resource: SHOP }));
    return { removed: gone.length };
  },
  'GET /api/trust': () => trust.map(brief),
  'GET /api/trust/$/$': (kind, id) => {
    const t = trust.find(x => x.kind === kind && x.id === id);
    if (!t) throw new Refusal(404, 'There is no trust score for this yet. A score appears once AgentWarden has seen it do something.');
    return { ...brief(t), reasons: t.reasons.map(r => ({ ...r, evidence: r.evidence_seq.map(evidence) })) };
  },
};
/** While lockdown is on, only what makes things safer may be changed. */
const FINE = /^POST \/api\/(lockdown\/(start|end)|guard\/seen|approvals\/[^/]+|guard\/sessions\/[^/]+\/restore)$/;

function answer(method, url, body) {
  const { pathname, searchParams } = new URL(url, 'http://pretend');
  const asked = `${method} ${pathname}`;
  if (lock.on && method !== 'GET' && !FINE.test(asked)) { lock.requests++; throw new Refusal(423, LOCKED); }
  for (const [route, handler] of Object.entries(ROUTES)) {
    const m = asked.match(new RegExp(`^${route.replaceAll('$', '([^/]+)')}$`));
    // A handler gets the parts of the path (or null), then the query and the body.
    if (m) return m.length > 1 ? handler(...m.slice(1).map(decodeURIComponent), searchParams, body) : handler(null, searchParams, body);
  }
  if (method === 'GET' && pathname in fixed.answers) return fixed.answers[pathname];
  if (method === 'GET' && !/^\/api\/(incident|audit\/export)/.test(pathname)) api.unknown.push(asked);
  return onlyReal();
}

async function pretendFetch(url, init = {}) {
  if (!String(url).startsWith('/')) return net(url, init);
  await ready;
  await scripts;
  let status = 200, body;
  try { body = answer((init.method || 'GET').toUpperCase(), String(url), init.body ? JSON.parse(init.body) : {}); } catch (err) {
    if (!(err instanceof Refusal)) { console.error(err); await startEngine(); }
    status = err.status || 500;
    body = { error: err.message };
  }
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

/** The live stream of records. */
class PretendEvents {
  static CONNECTING = 0; static OPEN = 1; static CLOSED = 2;
  constructor(url) {
    this.url = url; this.readyState = 0;
    Promise.all([ready, scripts]).then(() => { if (this.readyState === 2) return; this.readyState = 1; streams.add(this); this.onopen?.({ type: 'open' }); });
  }
  addEventListener() { /* "lagged": never happens here */ }
  send(e) { setTimeout(() => { if (this.readyState === 1) this.onmessage?.({ type: 'message', data: JSON.stringify(e) }); }); }
  close() { this.readyState = 2; streams.delete(this); }
}

// ------------------------------------------------------------------ start

async function start() {
  [fixed] = await Promise.all([net('recorded.json').then(r => r.json()), loadEngine()]);
  fixed.at = at();
  config = ask('about', { config: {} }).config;
  freshFiles();
  fixed.first_records.forEach(record);
}
/** The files as they were when the page was opened. */
function freshFiles() {
  files.clear();
  const old = Date.now() - 40 * 24 * 3600 * 1000;
  for (const f of START) putFile(f.path, f.text, f.size, old);
}
const ready = start();
/** Nothing is answered before the dashboard's scripts have run, as with a real service: its
 *  parts find each other only then. */
const scripts = typeof document === 'undefined' || document.readyState !== 'loading' ? null : new Promise(done => { document.addEventListener('DOMContentLoaded', done, { once: true }); });

const api = globalThis.Pretend = {
  ready, open, prompt, act, fetch: pretendFetch,
  /** Before a story: the files are back, and what happened before counts as seen. */
  fresh() { freshFiles(); alarms = []; },
  /** Whoever asked is gone (another story began): its questions end unanswered. */
  drop() { for (const id of [...questions.keys()]) close(id, 'no_answer', { allow: false, reason: 'the request was withdrawn (the sandbox stopped waiting for the answer)' }); },
  hear(f) { heard.add(f); return () => heard.delete(f); },
  locked: () => lock.on,
  /** Marks the place in the dashboard the visitor should look at (null: none), see `places`. */
  point: () => {}, label: () => '', show: () => {}, home: () => {},
  profile: () => config.profile,
  file: path => files.get(norm(path)) || null,
  counts: key => { const { checked, asked, blocked } = session(key); return { checked, asked, blocked }; },
  /** Routes the dashboard asked for that nobody answers: the check wants this empty. */
  unknown: [],
};

globalThis.fetch = pretendFetch;
globalThis.EventSource = PretendEvents;

// ------------------------------------------------------------------ in the page
if (typeof document === 'undefined') return;

const $ = selector => document.querySelector(selector);
/** The last main button of an open dialog. */
const confirm = () => [...document.querySelectorAll('#dlg[open] :is(.btn-primary, .btn-danger, .btn-stop)')].pop();
/** The first button in sight whose words start like this. */
const button = words => [...document.querySelectorAll('button')].find(b => words.test(b.textContent.trim()) && b.checkVisibility({ visibilityProperty: true }));
/** Where to look, by what the page around the dashboard says. */
const places = {
  question: () => $('#approvals [data-aid]'),
  undo: key => confirm() || $('[data-fkey="gd-undoall"]') || $(`[data-fkey="gd-su-${key}"]`),
  light: () => $('[data-slot="gd-light"] > *'),
  care: () => $('[data-slot="gd-profiles"] > *'),
  // The red button at the top belongs to the sandboxes in 0.2.1; lockdown has one of its own.
  stop: () => confirm() || button(/^(start )?lockdown\b/i) || $('#stopAll'),
  unlock: () => confirm() || button(/^end lockdown\b/i),
};
let wanted = null, marked = null;
function mark() {
  const el = wanted && places[wanted.what](wanted.key);
  if (marked && marked !== el) delete marked.dataset.awPoint;
  if (el && !('awPoint' in el.dataset)) el.dataset.awPoint = '';
  if (el && el !== marked) el.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  marked = el || null;
}
setInterval(mark, 250); // the dashboard draws its cards again and again
api.point = (what, key) => { wanted = what ? { what, key } : null; mark(); };
/** The words on the button the visitor should press. */
api.label = () => (marked ? marked.textContent.trim() : '');
/** Brings the place into view and puts the keyboard on its first button. */
api.show = () => {
  mark();
  if (!marked) return;
  const first = marked.matches('button, a, input') ? marked : marked.querySelector('button, a, input') || marked;
  marked.scrollIntoView({ block: first === marked ? 'center' : 'start' });
  first.scrollIntoView({ block: 'nearest' }); // a long question on a small screen: its buttons matter most
  first.focus({ preventScroll: true });
};
/** Back to the Protection page, before a story. */
api.home = () => {
  const open = $('#dlg[open]'), back = $('.gd-back');
  if (open) open.close();
  if (back) back.click();
  if (location.hash !== '#protection') location.hash = '#protection';
};
const style = document.createElement('style');
style.textContent = `[data-aw-point] { outline: 3px solid var(--accent-strong) !important; outline-offset: 2px; border-radius: var(--radius); }
#approvals [data-aw-point] { outline-offset: -4px; }
@media (prefers-reduced-motion: no-preference) { [data-aw-point] { animation: aw-point 1.4s ease-in-out infinite; } @keyframes aw-point { 50% { outline-color: transparent; } } }`;
document.head.append(style);

const download = text => Object.assign(document.createElement('a'), { href: LATEST, target: '_blank', rel: 'noopener', textContent: text });
/** In a dialog or on a page the message stays as it is, and its last sentence becomes the link. */
function linked(node) {
  const texts = document.createTreeWalker(node, NodeFilter.SHOW_TEXT), last = 'You can download it for free.';
  for (let t = node.nodeType === 3 ? node : texts.nextNode(); t; t = texts.nextNode()) {
    const at = t.data.indexOf(ONLY_REAL);
    if (at < 0 || !t.parentElement) continue;
    const rest = t.splitText(at + ONLY_REAL.length - last.length);
    rest.data = rest.data.slice(last.length);
    rest.before(download(last));
    return;
  }
}
/** Turns the dashboard's "Couldn't …" message about something only the real program can do
 *  into one friendly sentence with the link. */
function friendly(node) {
  if (![1, 3].includes(node.nodeType) || !node.textContent.includes(ONLY_REAL)) return;
  const inside = node.nodeType === 1 ? node : node.parentElement;
  const box = inside && (inside.closest('.toast') || inside.querySelector('.toast'));
  if (!box) { linked(node); return; }
  if (box.dataset.friendly) return;
  box.dataset.friendly = '1';
  box.className = 'toast warn';
  const close = box.querySelector('button');
  const title = document.createElement('strong'), msg = document.createElement('div');
  title.textContent = 'Only in the real program';
  msg.className = 'msg';
  msg.append('This needs a real computer. ', download('Download AgentWarden'), ' (free, for Windows, Linux and macOS).');
  box.replaceChildren(...[title, close, msg].filter(Boolean));
}
new MutationObserver(all => { for (const m of all) m.addedNodes.forEach(friendly); }).observe(document, { childList: true, subtree: true });

// Links to files the real service makes (the exported record, a printed report).
document.addEventListener('click', ev => {
  const a = ev.target.closest && ev.target.closest('a[href^="/api/"]');
  if (!a) return;
  ev.preventDefault();
  if (globalThis.AW && AW.toast) AW.toast('warn', 'Only in the real program', ONLY_REAL);
}, true);
})();
