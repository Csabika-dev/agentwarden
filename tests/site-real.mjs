// For tests/site-check.mjs: the real AgentWarden service and the browser page's pretend one,
// side by side, playing the same stories (demo/site/stories.js).
//
// The real one runs hidden, with folders of its own under a temporary folder: its data, the
// person's home (WARDEN_HOME) and Claude Code's settings (CLAUDE_CONFIG_DIR). Nothing of this
// PC's is read or changed, and the commands of the stories are never run: only their effect on
// the files is made, by this script.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const SITE = path.join(HERE, '..', 'demo', 'site');
export const sleep = ms => new Promise(r => setTimeout(r, ms));
const SAM = 'C:\\Users\\sam';

await import('../demo/site/computer.js');
await import('../demo/site/stories.js');
export const { PretendComputer: COMPUTER, Stories: STORIES } = globalThis;

/** Replaces text in every string of a value. */
export function everywhere(v, f) {
  if (typeof v === 'string') return f(v);
  if (Array.isArray(v)) return v.map(x => everywhere(x, f));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, everywhere(x, f)]));
  return v;
}
const swap = (text, from, to) => [[from, to], [from.replaceAll('\\', '/'), to.replaceAll('\\', '/')], [from.toLowerCase(), to.toLowerCase()], [from.replaceAll('\\', '/').toLowerCase(), to.replaceAll('\\', '/').toLowerCase()]]
  .reduce((t, [a, b]) => t.split(a).join(b), text);

const portFree = port => new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(port, '127.0.0.1'); });

/** The real service. `bin`: the folder with wardend.exe. */
export async function real({ bin, scratch, port }) {
  fs.rmSync(scratch, { recursive: true, force: true });
  const home = path.join(scratch, 'home'), data = path.join(scratch, 'data'), claude = path.join(home, '.claude');
  for (const d of [data, claude, path.join(home, 'AppData', 'Roaming'), path.join(home, 'AppData', 'Local'), path.join(scratch, 'agents')]) fs.mkdirSync(d, { recursive: true });
  const onDisk = text => swap(text, SAM, home);
  const place = p => onDisk(p);
  const putFiles = () => {
    for (const d of ['Projects', 'Documents', 'Pictures', 'Downloads', '.ssh']) fs.rmSync(path.join(home, d), { recursive: true, force: true });
    const old = Date.now() / 1000 - 40 * 24 * 3600;
    for (const f of COMPUTER.files) {
      const p = place(f.path);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, f.text ?? '');
      if (f.text == null) fs.truncateSync(p, f.size);
      fs.utimesSync(p, old, old);
    }
  };
  putFiles();
  if (!await portFree(port)) throw new Error(`port ${port} is in use`);
  const log = path.join(scratch, 'service.log'), out = fs.openSync(log, 'a');
  const proc = spawn(path.join(bin, 'wardend.exe'), ['--data', data, '--port', String(port), '--no-analyzer', '--agent-dir', path.join(scratch, 'agents')], {
    windowsHide: true, stdio: ['ignore', out, out],
    env: { ...process.env, WARDEN_HOME: home, CLAUDE_CONFIG_DIR: claude, WARDEN_TEST_OLLAMA_PORT: '8159', WARDEN_UPSTREAM: 'http://127.0.0.1:9' },
  });
  fs.closeSync(out);
  const stop = async () => { if (proc.exitCode === null) { const gone = new Promise(r => proc.once('exit', r)); proc.kill(); await Promise.race([gone, sleep(8000)]); } };
  const tokens = {};
  /** The same answer on sam's computer. */
  const asSam = v => everywhere(v, t => swap(swap(swap(t, data, `${SAM}\\AppData\\Local\\AgentWarden`), path.resolve(bin), `${SAM}\\AppData\\Local\\Programs\\AgentWarden`), home, SAM));
  const call = async (who, method, url, body) => {
    const r = await fetch(`http://127.0.0.1:${port}${url}`, { method, headers: { Authorization: `Bearer ${tokens[who]}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, body: asSam(json) };
  };
  const api = (method, url, body) => call('api', method, url, everywhere(body, onDisk));
  for (let i = 0; i < 200 && !tokens.guard; i++) {
    await sleep(100);
    if (proc.exitCode !== null) break;
    try {
      tokens.api = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
      if ((await api('GET', '/api/guard/state')).status === 200) tokens.guard = fs.readFileSync(path.join(data, 'secrets', 'guard.token'), 'utf8').trim();
    } catch { /* not up yet */ }
  }
  if (!tokens.guard) { await stop(); throw new Error(`the real service did not start:\n${fs.readFileSync(log, 'utf8').slice(-1500)}`); }
  const hook = async (session, event, more) => (await call('guard', 'POST', '/guard/hook', { tool: 'claude-code', event, payload: { session_id: session, cwd: place(COMPUTER.SHOP), permission_mode: 'bypassPermissions', transcript_path: path.join(claude, 'none.jsonl'), hook_event_name: event, ...more } })).body;
  const said = r => { try { return asSam(JSON.parse(r.stdout)) || {}; } catch { return {}; } }; // nothing said: no opinion
  let calls = 0;
  const ids = new Map(); // session key -> the id Claude Code gave the session
  return {
    name: 'real', api, stop, home,
    fresh: async () => { putFiles(); await api('POST', '/api/guard/seen', {}); },
    async open() {
      const id = `story-${ids.size + 1}`;
      await hook(id, 'SessionStart', { source: 'startup' });
      const key = (await api('GET', '/api/guard/sessions')).body.map(s => s.key).find(k => !ids.has(k));
      ids.set(key, id);
      return key;
    },
    async prompt(key, text) { return said(await hook(ids.get(key), 'UserPromptSubmit', { prompt: text })).systemMessage?.replace("AgentWarden's plan for this task:", 'For this task:') || ''; },
    /** One action, answered like the visitor would; its effect on the files is made here. */
    async act(key, tool, input, does = {}, yes = false) {
      const id = ids.get(key), call_ = { tool_name: tool, tool_input: everywhere(input, onDisk), tool_use_id: `call-${++calls}` };
      let r = await hook(id, 'PreToolUse', call_), question = null;
      if (r.hold) {
        const claimed = call('guard', 'POST', '/guard/hook', { hold: r.hold.id });
        for (let i = 0; i < 200 && !question; i++) { question = (await api('GET', '/api/approvals')).body.find(a => a.sandbox_id === `guard:${key}`); if (!question) await sleep(20); }
        if (question) await api('POST', `/api/approvals/${question.id}`, { allow: yes, remember: false });
        r = (await claimed).body;
      }
      const o = said(r), d = o.hookSpecificOutput || {};
      const goes = d.permissionDecision !== 'deny';
      const result = { goes, asked: !!question, question, for_model: goes ? undefined : d.permissionDecisionReason, for_user: goes ? undefined : o.systemMessage };
      if (goes) {
        for (const p of does.remove || []) fs.rmSync(place(p), { recursive: true, force: true });
        for (const [p, t] of Object.entries(does.write || {})) { fs.mkdirSync(path.dirname(place(p)), { recursive: true }); fs.writeFileSync(place(p), t); }
        if (does.edit) { const [p, from, to] = does.edit; fs.writeFileSync(place(p), fs.readFileSync(place(p), 'utf8').replace(from, () => to)); }
        const text = tool === 'Read' ? fs.readFileSync(place(input.file_path), 'utf8') : does.out || '';
        const response = tool === 'Read' ? { type: 'text', file: { filePath: place(input.file_path), content: text } } : { stdout: text, stderr: '' };
        const post = said(await hook(id, 'PostToolUse', { ...call_, tool_response: response }));
        result.warning = (post.hookSpecificOutput && post.hookSpecificOutput.additionalContext) || null;
      }
      const log = (await api('GET', `/api/guard/sessions/${key}`)).body.actions;
      result.by = log.length ? log[log.length - 1].decided_by : null;
      return result;
    },
  };
}

/** The page's pretend service, run in Node from the built site. */
export async function pretend({ dist }) {
  const app = path.join(dist, 'app');
  const files = async url => new Response(fs.readFileSync(path.join(app, String(url))));
  const kept = { fetch: globalThis.fetch, EventSource: globalThis.EventSource };
  globalThis.fetch = files;
  // A classic script: it works on the globals, like in the page.
  (0, eval)(fs.readFileSync(path.join(app, 'pretend.js'), 'utf8'));
  Object.assign(globalThis, kept);
  const P = globalThis.Pretend;
  await P.ready;
  const api = async (method, url, body) => { const r = await P.fetch(url, { method, body: body === undefined ? undefined : JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
  return {
    name: 'pretend', api, stop: async () => {}, unknown: P.unknown,
    fresh: async () => P.fresh(),
    open: async () => P.open(),
    prompt: async (key, text) => P.prompt(key, text),
    async act(key, tool, input, does = {}, yes = false) {
      const forget = P.hear(e => { if (e.type === 'question') api('POST', `/api/approvals/${e.id}`, { allow: yes, remember: false }); });
      try { return await P.act(key, tool, input, does); } finally { forget(); }
    },
  };
}

/** Plays a story in one of the two, with a fixed answer to every question. */
export async function play(world, story, yes) {
  const log = [];
  await world.fresh();
  const key = await world.open();
  let stopSoon = 0, on = false;
  const lockdown = async start => {
    log.push({ step: start ? 'lockdown' : 'end lockdown', status: (await world.api('POST', `/api/lockdown/${start ? 'start' : 'end'}`, { by: 'dashboard' })).status });
    // The emergency stop does not wait for its line in the record, and on a busy computer the
    // next refused step can be written first. The comparison is about what, not about who is quicker.
    for (let i = 0; start && i < 50 && !(await world.api('GET', '/api/lockdown')).body.record; i++) await sleep(100);
    on = start;
  };
  const act = async (tool, input, does) => {
    const r = await world.act(key, tool, input, does, yes);
    log.push({ step: `${tool} ${input.command || input.file_path}`, ...told(r) });
    if (stopSoon && --stopSoon === 0) await lockdown(true);
    return r;
  };
  let counts = { checked: 0, asked: 0, blocked: 0 };
  const ai = {
    user: async text => { log.push({ step: `prompt ${text}`, line: await world.prompt(key, text) }); },
    say: async () => {}, hint: (_text, point) => { if (point === 'stop' && !on) stopSoon = 3; }, locked: () => on,
    counts: () => counts,
    act: async (...a) => { const r = await act(...a); counts = (await world.api('GET', `/api/guard/sessions/${key}`)).body; return r; },
    until: async what => {
      if (what === 'undone') {
        const before = (await world.api('GET', `/api/guard/sessions/${key}/changes`)).body.length;
        log.push({ step: 'undo', before, ...(await world.api('POST', `/api/guard/sessions/${key}/restore`, { items: null })).body });
      } else if ((what === 'locked') !== on) await lockdown(what === 'locked');
    },
  };
  if (story.play) log.push({ step: 'end', line: await story.play(ai) });
  else for (const command of story.examples) await act(shell(command), { command });
  return { key, log };
}
/** Which of Claude Code's two shells a typed command is for. */
export const shell = command => globalThis.shellOf(command);

/** What matters about one action's answer. */
export const told = r => ({
  goes: r.goes, asked: r.asked, by: r.by, title: r.question ? r.question.title : null, detail: r.question ? r.question.detail : null,
  advice: r.question ? r.question.advice : null, scope: r.question ? r.question.scope : null, for_model: r.for_model || null, for_user: r.for_user || null, warning: r.warning || null,
});
