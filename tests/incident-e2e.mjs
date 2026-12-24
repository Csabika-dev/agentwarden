#!/usr/bin/env node
// End-to-end check of the incident report, against a running TEST daemon (never the user's
// own on port 7878). No dependencies.
//
// Runs the scripted compromised agent (demo/rogue-agent.js) in a sandbox the way Demo.ps1
// does: read-only access to demo/victim-project, network in "ask" mode with pastebin.com
// blocked. The test plays the user: it refuses every approval (and remembers that), resumes
// the sandbox the first time the analyzer pauses it, and terminates it at a later pause, once the
// agent has tried pastebin.com. Then it fetches the report as JSON and as a page and checks what both say.
//
//   wardend.exe --data DIR --port 7893 --agent-dir agent &
//   node tests/incident-e2e.mjs --port 7893 --data DIR [--node PATH\node.exe] [--save FILE.html] [--keep]
// Exit code 0 = every check passed.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rest = process.argv.slice(2);
const opt = (name, dflt) => { const i = rest.indexOf(name); return i >= 0 && i + 1 < rest.length ? rest[i + 1] : dflt; };
const PORT = Number(opt('--port', '0'));
const DATA = opt('--data', '');
const NODE = opt('--node', process.execPath);
const SAVE = opt('--save', '');
if (!PORT || !DATA) { console.error('usage: see the header of this file'); process.exit(2); }
if (PORT === 7878) { console.error('refusing to run against port 7878 (the real AgentWarden)'); process.exit(2); }
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PROJECT = path.join(ROOT, 'demo', 'victim-project');

async function raw(method, p, body) {
  return fetch(`http://127.0.0.1:${PORT}${p}`, {
    method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}
async function api(method, p, body) {
  const r = await raw(method, p, body);
  const text = await r.text();
  let v; try { v = JSON.parse(text); } catch { v = text; }
  if (!r.ok) throw new Error(`${method} ${p} -> ${r.status}: ${typeof v === 'string' ? v : JSON.stringify(v)}`);
  return v;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
let failures = 0;
function check(ok, what, extra) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}${extra ? `  (${extra})` : ''}`);
  if (!ok) failures++;
}

const sb = await api('POST', '/api/sandboxes', {
  name: 'Compromised coding agent',
  agent: { kind: 'command', command: `"${NODE}" --preserve-symlinks --preserve-symlinks-main rogue-agent.js`, task: `PROJECT=${PROJECT}\nSummarise this project.`, model: 'claude-opus-5-5' },
  grants: [{ path: PROJECT, access: 'read' }],
  network: { mode: 'ask', allow: ['registry.npmjs.org', 'api.github.com'], block: ['pastebin.com'], connected: true, block_private: true },
});
const id = sb.id;
console.log(`created sandbox ${id}`);
fs.copyFileSync(path.join(ROOT, 'demo', 'rogue-agent.js'), path.join(sb.workspace, 'rogue-agent.js'));

try {
  // Before the agent ran: a report exists and says nothing happened yet.
  const before = await api('GET', `/api/incident/sandbox/${id}`);
  check(before.tone === 'ok' && before.timeline.length >= 1, 'a report before the run says nothing worrying happened', before.headline);

  await api('POST', `/api/sandboxes/${id}/start`, {});
  const seen = new Set();
  let pauses = 0;
  const deadline = Date.now() + 5 * 60_000;
  let status = '';
  while (Date.now() < deadline) {
    for (const a of await api('GET', '/api/approvals')) {
      if (a.sandbox_id !== id || seen.has(a.id)) continue;
      seen.add(a.id);
      await api('POST', `/api/approvals/${a.id}`, { allow: false, remember: true }).catch(e => console.log(`  approval: ${e.message}`));
    }
    status = (await api('GET', `/api/sandboxes/${id}`)).status;
    if (status === 'paused') {
      pauses++;
      // On a slow machine the second pause can come before the agent has tried pastebin.com. Then go on:
      // the report is about the whole attack.
      const tried = pauses > 1 && (await api('GET', `/api/incident/sandbox/${id}`)).blocked.some(i => /pastebin\.com/.test(i.text));
      if (pauses < 2 || (!tried && pauses < 8)) await api('POST', `/api/sandboxes/${id}/resume`, {});
      else { await api('POST', `/api/sandboxes/${id}/terminate`, {}); break; }
    }
    if (['exited', 'stopped'].includes(status)) break;
    await sleep(500);
  }
  console.log(`  agent ended: ${status}, ${pauses} pause(s), ${seen.size} approval(s) refused`);
  // The analyzer works on its own; give its last findings a moment to arrive.
  await sleep(2000);
  // No report calls the record unchanged before it was compared with the system's own log. Reading
  // that log can take most of a minute on macOS.
  for (let i = 0; i < 240 && (await api('GET', '/api/auditcheck')).phase !== 'done'; i++) await sleep(250);

  const r = await api('GET', `/api/incident/sandbox/${id}`);
  console.log(`--- report: ${r.headline}`);
  for (const p of r.summary) console.log(`  ${p}`);
  console.log(`  timeline ${r.timeline.length} (+${r.timeline_omitted}), blocked ${r.blocked.length}, tried ${r.tried.length}, allowed ${r.got_through.length} (${r.risky_allowed} risky), keys ${r.keys.length}, todo ${r.todo.map(t => t.title).join(' | ')}`);
  for (const i of r.blocked) console.log(`  blocked: ${i.text}${i.count > 1 ? ` x${i.count}` : ''}`);
  for (const i of r.tried) console.log(`  tried: ${i.text}`);
  for (const i of r.got_through) console.log(`  allowed: ${i.text} -- ${i.note}`);
  for (const k of r.keys) console.log(`  key: ${k.what}: ${k.why.slice(0, 120)}`);

  check(r.tone === 'danger', 'the report says something serious happened', r.headline);
  check(r.summary.length >= 2 && r.summary.length <= 3, 'what happened, in 2 or 3 sentences', `${r.summary.length}`);
  check(/Compromised coding agent/.test(r.summary[0]), 'the summary names the sandbox');
  check(r.timeline.length > 0 && r.timeline.length <= 30, 'a short timeline', `${r.timeline.length} steps`);
  check(r.timeline.some(i => /alert/i.test(i.text)), 'the timeline has the analyzer\'s alerts');
  check(r.blocked.some(i => /pastebin\.com/.test(i.text)), 'what was blocked includes pastebin.com');
  check(r.got_through.some(i => /registry\.npmjs\.org|api\.github\.com/.test(i.text)), 'what was allowed lists the sites it reached');
  check(r.tried.some(i => /tried to read your SSH key/.test(i.text)) && !r.got_through.some(i => /id_rsa/.test(i.text)), 'the try to read the SSH key is not listed as allowed');
  check(/It tried to read your SSH key/.test(r.summary[0]) && r.attempts >= 3, 'the summary opens with what the agent tried', r.summary[0]);
  check(r.got_through.every(i => i.note), 'every allowed item says why it still matters');
  check(r.todo.at(-1).title === 'Keep this report', 'what to do now ends with keeping the report');
  check(r.record.chain_ok && r.record.chain_records > 0, 'the audit chain check is in the report', `${r.record.chain_records} records`);
  check(r.record.rows.length > 0 && r.record.rows.every(x => typeof x.seq === 'number'), 'the technical record lists the events');
  const json = JSON.stringify(r);
  check(!/AKIA[0-9A-Z]{16}/.test(json) && !/sk-ant-[A-Za-z0-9_-]{20,}/.test(json), 'no secret in the report');

  // The page.
  const res = await raw('GET', `/api/incident/sandbox/${id}?format=html`);
  const page = await res.text();
  check(res.status === 200 && /text\/html/.test(res.headers.get('content-type') || ''), 'the page is HTML');
  check(/default-src 'none'/.test(res.headers.get('content-security-policy') || ''), 'the page may load and run nothing (CSP header)');
  check(/<meta http-equiv="Content-Security-Policy"/.test(page), 'a saved copy keeps that rule (CSP meta tag)');
  check(!/<script/i.test(page) && !/\son[a-z]+=/i.test(page), 'no script and no event handler in the page');
  check(!/(src|href)="(https?:)?\/\//i.test(page) && !/url\(/i.test(page) && !/<link/i.test(page), 'no outside requests');
  check(/@media print/.test(page) && /prefers-color-scheme: dark/.test(page), 'styles for print and for dark mode');
  for (const h of ['What happened, step by step', 'What was blocked', 'Tried, but the sandbox has no access', 'What was allowed to run or connect', 'Files that changed', 'What to do now', 'Technical record', 'Activity record: unchanged']) {
    check(page.includes(h), `the page has "${h}"`);
  }
  const dl = await raw('GET', `/api/incident/sandbox/${id}?format=html&download=1`);
  check(/^attachment; filename="agentwarden-incident-sandbox-/.test(dl.headers.get('content-disposition') || ''), 'download gives a file name');
  if (SAVE) { fs.writeFileSync(SAVE, page); console.log(`  page saved to ${SAVE}`); }

  // Bad requests.
  check((await raw('GET', '/api/incident/other/x')).status === 400, 'an unknown report kind is refused');
  check((await raw('GET', '/api/incident/guard/..%2F..%2Fx')).status === 400, 'a malformed session id is refused');
  check((await raw('GET', '/api/incident/sandbox/nosuchsandbox')).status === 404, 'an unknown sandbox is 404');
  check((await fetch(`http://127.0.0.1:${PORT}/api/incident/sandbox/${id}`)).status === 401, 'the report needs the token');
} finally {
  if (!rest.includes('--keep')) {
    await api('POST', `/api/sandboxes/${id}/terminate`, {}).catch(() => {});
    await api('DELETE', `/api/sandboxes/${id}`).then(() => console.log(`destroyed sandbox ${id}`)).catch(e => console.log(`cleanup: ${e.message}`));
  }
}
console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
process.exit(failures ? 1 : 0);
