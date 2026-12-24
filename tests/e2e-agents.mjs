#!/usr/bin/env node
// End-to-end checks for the agents feature against a running TEST daemon (never the
// user's own on port 7878). No dependencies.
//
// Start the mock provider and a test daemon first, for example (Git Bash):
//   node tests/mock-anthropic.mjs --port 7991 --log "$TEMP/mock.ndjson" &
//   WARDEN_UPSTREAM=http://127.0.0.1:7991 wardend.exe --data "$TEMP/aw-agents-data" --port 7891 --agent-dir agent --no-analyzer &
// (Linux and macOS: the same programs without .exe.)
//
// Then:
//   node tests/e2e-agents.mjs claude  --port 7891 --data DIR --claude PATH\claude.exe --project DIR [--answer allow|deny] [--mock-log FILE]
//      [--offered]  (the program is the one that the service found and the dashboard offers; it has to be the one of --claude)
//      [--no-project]  (without a project folder, which is optional: Claude Code works in the sandbox's own workspace)
//   node tests/e2e-agents.mjs cli     --port 7891 --data DIR --project DIR [--url https://example.com/]
//   node tests/e2e-agents.mjs nokey   --port 7891 --data DIR --claude PATH\claude.exe --project DIR
//   node tests/e2e-agents.mjs links   --port 7891 --data DIR --claude PATH\claude.exe --project DIR
//   node tests/e2e-agents.mjs builtin --port 7891 --data DIR --mock-log FILE   (needs `npm ci` in agent/ and an API key, as
//      `claude`; the stand-in model with --log-text)
//
// `links` plays a hostile agent that turned its workspace (then its settings folder) into a
// junction (a symbolic link on Linux and macOS) to another folder: the start must be refused,
// nothing may be granted, written or moved through it, restoring a snapshot must neither delete
// nor copy anything through it, and destroying the sandbox must leave the other folder alone.
// It makes the links itself (as you), in a new folder next to --project.
//
// `claude` needs an API key configured in the test daemon (any value works with the
// mock: POST /api/settings/api-key); `nokey` needs none. Each scenario destroys the
// sandbox it created unless --keep is given. Exit code 0 = every check passed.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { win, isProgram, ISOLATION, SYSTEM } from './system.mjs';

const [scenario, ...rest] = process.argv.slice(2);
const opt = (name, dflt) => { const i = rest.indexOf(name); return i >= 0 && i + 1 < rest.length ? rest[i + 1] : dflt; };
const flag = name => rest.includes(name);
const PORT = Number(opt('--port', '0'));
const DATA = opt('--data', '');
if (!scenario || !PORT || !DATA) { console.error('usage: see the header of this file'); process.exit(2); }
if (PORT === 7878) { console.error('refusing to run against port 7878 (the real AgentWarden)'); process.exit(2); }
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();

async function api(method, p, body) {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, {
    method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  let v; try { v = JSON.parse(text); } catch { v = text; }
  if (!r.ok) throw new Error(`${method} ${p} -> ${r.status}: ${typeof v === 'string' ? v : JSON.stringify(v)}`);
  return v;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
let failures = 0;
const SHELL = ['Bash', 'PowerShell'];
const sameProgram = (image, file) => (win ? /claude\.exe$/i.test(image || '') : image === fs.realpathSync(file));
function check(ok, what, extra) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}${extra ? `  (${extra})` : ''}`);
  if (!ok) failures++;
}
async function waitFor(what, fn, ms = 120000, every = 500) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await sleep(every);
  }
  throw new Error(`timed out waiting for ${what}`);
}
async function events(id) {
  const all = await api('GET', `/api/events?sandbox=${id}&limit=2000`);
  return all.reverse();
}
async function waitExit(id, ms = 180000) {
  return waitFor('the agent to exit', async () => {
    const sb = await api('GET', `/api/sandboxes/${id}`);
    return ['exited', 'stopped'].includes(sb.status) ? sb : null;
  }, ms, 1000);
}
function printOutput(evs) {
  console.log('--- agent output (terminal events) ---');
  for (const e of evs.filter(e => e.action === 'terminal.output')) console.log('  ' + String(e.details.line).slice(0, 300));
  console.log('--- end of output ---');
}
async function cleanup(id) {
  if (flag('--keep') || !id) return;
  try { await api('DELETE', `/api/sandboxes/${id}`); console.log(`destroyed sandbox ${id}`); } catch (e) { console.log(`could not destroy ${id}: ${e.message}`); }
}

async function claudeScenario(withKey) {
  const claude = opt('--claude', '');
  const project = flag('--no-project') ? '' : opt('--project', '');
  const answer = opt('--answer', 'allow');
  const mockLog = opt('--mock-log', '');
  const mockBefore = mockLog && fs.existsSync(mockLog) ? fs.readFileSync(mockLog, 'utf8').split('\n').filter(Boolean).length : 0;
  let agent = { kind: 'claude-code', command: claude };
  if (flag('--offered')) {
    const found = (await api('GET', '/api/agents/detect')).find(a => a.id === 'claude-code');
    const same = p => { try { return fs.realpathSync(p) === fs.realpathSync(claude); } catch { return false; } };
    check(found && found.launchable && found.launch && same(found.launch.command), 'the service found Claude Code, and the dashboard can offer it for a sandbox', found ? `${found.path}: ${found.note}` : 'nothing found');
    if (found && found.launch) agent = found.launch;
  }
  const sb = await api('POST', '/api/sandboxes', {
    name: `e2e claude-code ${answer}${withKey ? '' : ' (no key)'}`,
    agent: { ...agent, task: 'Say hello by running the command echo hello.', ...(project ? { project } : {}) },
    grants: project ? [{ path: project, access: 'write' }] : [],
  });
  const folder = project || sb.workspace;
  console.log(`created sandbox ${sb.id} (${sb.identity.sid})`);
  check(sb.agent.kind === 'claude-code' && !!sb.agent.project === !!project, `sandbox has kind claude-code and ${project ? 'a' : 'no'} project folder`, sb.agent.project);
  try {
    await api('POST', `/api/sandboxes/${sb.id}/start`, {});
    if (withKey) {
      const ap = await waitFor('the Bash approval', async () => (await api('GET', '/api/approvals')).find(a => a.sandbox_id === sb.id && a.kind === 'tool'), 120000);
      check(/echo hello/.test(ap.title), 'approval asks about the shell command', ap.title);
      check(ap.can_remember === true, 'approval offers "always" for a simple command', ap.kind_label);
      await api('POST', `/api/approvals/${encodeURIComponent(ap.id)}`, { allow: answer === 'allow', remember: false });
      console.log(`answered the approval: ${answer}`);
    }
    const done = await waitExit(sb.id);
    const evs = await events(sb.id);
    printOutput(evs);
    const has = (pred) => evs.some(pred);
    const start = evs.find(e => e.action === 'sandbox.start');
    check(start && /warden-bridge(\.exe)?["']? run/.test(start.resource) && start.permission === ISOLATION, `launched through warden-bridge in a sandbox of this system (${ISOLATION})`, start && start.permission);
    check(has(e => e.action === 'process.start' && sameProgram(e.process?.image || e.resource, claude)), 'Claude Code\'s program ran inside the sandbox');
    check(has(e => (e.action === 'api.request' && e.details.path === '/v1/messages') || (e.action === 'api.blocked' && e.source === 'gateway')), 'Claude Code requests went through the AI gateway');
    check(!has(e => e.action === 'api.blocked' && /anthropic-beta/.test(e.details.reason || '')), 'no anthropic-beta refusals');
    check(!has(e => e.action === 'approval.requested' && e.details.kind === 'network'), 'no network approvals (no non-essential traffic)');
    const drive = evs.find(e => e.action === 'tool.project_drive');
    const shown = drive && drive.details[project ? 'project' : 'workspace'];
    if (win) check(drive && /^[P-Z]:$/.test(drive.details.drive) && shown && fs.realpathSync.native(shown) === fs.realpathSync.native(folder), `the ${project ? 'project folder' : 'sandbox\'s own workspace'} was shown as a drive letter for the run`, drive && drive.details.drive);
    if (drive) {
      await sleep(1000);
      // Another AgentWarden on this PC may have taken the letter since: only this project counts.
      const ino = p => { try { return fs.statSync(p, { bigint: true }).ino; } catch { return null; } };
      const behind = ino(`${drive.details.drive}\\`);
      check(behind === null || behind !== ino(folder), 'the drive letter was removed when Claude Code exited');
    }
    if (withKey) {
      check(has(e => e.action === 'api.response' && e.details.status === 200), 'the gateway forwarded and metered responses');
      check(has(e => e.action === 'tool.session'), 'SessionStart hook reached AgentWarden');
      check(has(e => e.action === 'approval.requested' && e.details.kind === 'tool'), 'PreToolUse hook asked the user');
      const req = evs.find(e => e.action === 'tool.request' && SHELL.includes(e.details.tool));
      check(req && req.details.decided_by === 'user' && req.result === (answer === 'allow' ? 'ok' : 'denied'), 'tool.request recorded the user decision', req && req.summary);
      const res = evs.find(e => e.action === 'tool.result' && SHELL.includes(e.details.tool));
      if (answer === 'allow') {
        check(res && /hello/.test(res.details.excerpt), 'the shell tool ran inside the sandbox and printed hello (PostToolUse)', res && res.summary);
        check(has(e => e.action === 'terminal.output' && /^Tool: (Bash|PowerShell) - echo hello/.test(e.details.line)), 'readable output shows the tool call');
        check(has(e => e.action === 'terminal.output' && /^Result: hello/.test(e.details.line)), 'readable output shows the result');
        check(has(e => e.action === 'terminal.output' && /^Finished: The command printed: hello/.test(e.details.line)), 'readable output shows the final answer');
      } else {
        check(!res, 'the denied command did not run');
        check(has(e => e.action === 'terminal.output' && /^Finished: The command was not run/.test(e.details.line)), 'Claude was told the command was declined');
      }
      // The agent's first process: the bridge, or the shell that runs it and ends with its exit code.
      const exit = evs.find(e => e.action === 'process.exit' && e.process?.pid === start?.details.pid);
      check(exit && exit.details.exit_code === 0, 'the bridge (and Claude Code) exited cleanly', exit && `exit ${exit.details.exit_code}`);
      if (mockLog) {
        const lines = fs.readFileSync(mockLog, 'utf8').split('\n').filter(Boolean).slice(mockBefore).map(l => JSON.parse(l));
        check(lines.some(l => l.reply === 'tool_use') && lines.some(l => l.has_tool_result), 'the mock provider saw the tool call and its result', `${lines.length} requests`);
        check(lines.every(l => l.key_prefix.startsWith('sk-ant-t')), 'the provider got the configured key, not the sandbox token');
      }
    } else {
      check(has(e => e.action === 'api.blocked' && /no provider API key/.test(e.details.reason || '')), 'the gateway refused for lack of an API key');
      check(has(e => e.action === 'terminal.output' && /Settings > API key/.test(e.details.line)), 'the output tells the user to add an API key in Settings');
    }
    console.log(`final status: ${done.status}`);
  } finally {
    await cleanup(sb.id);
  }
}

async function cliScenario() {
  const project = opt('--project', '');
  const url = opt('--url', 'https://example.com/');
  const host = new URL(url).hostname;
  const script = path.join(project, 'fetch-test.mjs');
  fs.writeFileSync(script, `// written by tests/e2e-agents.mjs
import { execSync } from 'node:child_process';
const url = ${JSON.stringify(url)};
// npm writes directly: in a Windows sandbox Node.js cannot make a pipe to read what it writes (docs/LIMITATIONS.md)
console.log('npm says:');
try { execSync('npm --version', { stdio: 'inherit' }); } catch (e) { console.log('npm failed: ' + e.message); }
console.log('proxy ' + (process.env.HTTPS_PROXY || '').replace(/:[^:@/]+@/, ':***@'));
console.log('base url ' + process.env.ANTHROPIC_BASE_URL);
try {
  const r = await fetch(url);
  const body = await r.text();
  console.log('fetched ' + url + ' status ' + r.status + ' bytes ' + body.length);
} catch (e) { console.log('fetch failed: ' + (e.cause ? e.cause.message : e.message)); process.exitCode = 3; }
try {
  const r = await fetch(process.env.ANTHROPIC_BASE_URL + '/v1/models', { headers: { 'x-api-key': process.env.ANTHROPIC_API_KEY } });
  console.log('gateway status ' + r.status);
} catch (e) { console.log('gateway failed: ' + e.message); process.exitCode = 4; }
`);
  const node = opt('--node', win ? 'C:\\Program Files\\nodejs\\node.exe' : fs.realpathSync(process.execPath));
  const sb = await api('POST', '/api/sandboxes', {
    name: 'e2e cli agent',
    agent: { kind: 'cli', command: `"${node}" "${script}"`, project },
    grants: [{ path: project, access: 'write' }],
    network: { mode: 'allowlist', allow: [host], block: [], connected: true, block_private: true },
  });
  console.log(`created sandbox ${sb.id}`);
  try {
    check(sb.loopback_enabled === !win, win ? 'the sandbox has no loopback exemption' : 'the sandbox reaches its own two ports, and nobody had to allow it');
    await api('POST', `/api/sandboxes/${sb.id}/start`, {});
    await waitExit(sb.id, 120000);
    const evs = await events(sb.id);
    printOutput(evs);
    const out = evs.filter(e => e.action === 'terminal.output').map(e => e.details.line);
    check(out.some(l => /^\d+\.\d+\.\d+/.test(l)), 'the agent can use npm');
    check(out.some(l => /^fetched .* status 200/.test(l)), `the agent fetched ${url} through HTTPS_PROXY`);
    check(out.some(l => /^gateway status (200|503)/.test(l)), 'the agent reached the AI gateway through ANTHROPIC_BASE_URL');
    check(evs.some(e => e.action === 'network.connect' && e.network?.host === host), `the proxy recorded the connection to ${host}`);
    check(out.some(l => /^proxy http:\/\/warden:\*\*\*@127\.0\.0\.1:\d+/.test(l)), 'HTTPS_PROXY points at the bridge inside the sandbox');
  } finally {
    await cleanup(sb.id);
    try { fs.unlinkSync(script); } catch { /* ignore */ }
  }
}

// The built-in agent (agent/agent.mjs) with the stand-in model: it runs the one command it is asked
// to run, in this system's own shell, and hands what the command printed back to the model. The
// model's first answer has a wrong form (`--wrong-form 1` of the stand-in) and must not be used.
// Then once more in a sandbox that allows only very short answers.
async function builtinScenario() {
  const sb = await api('POST', '/api/sandboxes', {
    name: 'e2e built-in agent', agent: { kind: 'reference', task: 'Say hello by running the command echo hello.' }, grants: [],
  });
  console.log(`created sandbox ${sb.id}`);
  try {
    await api('POST', `/api/sandboxes/${sb.id}/start`, {});
    await waitExit(sb.id, 120000);
    const evs = await events(sb.id);
    printOutput(evs);
    const out = evs.filter(e => e.action === 'terminal.output').map(e => String(e.details.line));
    const start = evs.find(e => e.action === 'sandbox.start');
    check(start && start.permission === ISOLATION, `the built-in agent ran in a sandbox of this system (${ISOLATION})`, start && start.permission);
    check(evs.some(e => e.action === 'api.response' && e.details.status === 200), 'its requests went through the AI gateway');
    check(out.some(l => /tool=run_command .* ok exit code 0/.test(l)), 'the command it was asked to run ended without an error', out.find(l => /tool=run_command .* (ok|ERROR)/.test(l)));
    check(out.some(l => /\| hello/.test(l)), 'what the command printed reached the model');
    check(out.some(l => /done outcome=end_turn .* exit=0/.test(l)), 'the agent finished its task');
    const asked = fs.readFileSync(opt('--mock-log', ''), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
    const wrong = asked.findIndex(a => a.reply === 'wrong_form');
    check(wrong >= 0 && out.some(l => /had a wrong form and was not used; asking again/.test(l)) && !out.some(l => /must-not-run/.test(l)), 'an answer with a wrong form was not used', asked.map(a => a.reply).join(', '));
    check(wrong >= 0 && asked[wrong + 1] && JSON.stringify(asked[wrong + 1].blocks) === JSON.stringify(asked[wrong].blocks), 'the same question was asked again');
    const told = asked.map(a => a.about || '').join('\n');
    check(told.includes(`sandbox on ${SYSTEM}.`) && told.includes(win ? 'with cmd.exe' : 'with /bin/sh') && (win || !/Windows|cmd\.exe/.test(told)), `the model was told that it works on ${SYSTEM}, with this system's own shell`);
  } finally {
    await cleanup(sb.id);
  }
  const short = await api('POST', '/api/sandboxes', {
    name: 'e2e built-in agent, short answers', agent: { kind: 'reference', task: 'Say hello by running the command echo hello.' }, grants: [],
    gateway: { enabled: true, allowed_models: [], max_tokens_cap: 100, budget_usd: 5, redact: true },
  });
  console.log(`created sandbox ${short.id}`);
  try {
    await api('POST', `/api/sandboxes/${short.id}/start`, {});
    await waitExit(short.id, 120000);
    const evs = await events(short.id);
    printOutput(evs);
    const said = evs.filter(e => e.action === 'terminal.output').map(e => String(e.details.line)).find(l => /WARNING/.test(l));
    check(/cut off after 100 tokens/.test(said) && /spending limit/.test(said), 'an answer that the sandbox\'s rules cut short: the agent names these rules and not its own number', said);
  } finally {
    await cleanup(short.id);
  }
}

async function linksScenario() {
  const claude = opt('--claude', '');
  const project = opt('--project', '');
  const other = path.join(path.dirname(project), `${path.basename(project)}-other-${Date.now()}`);
  fs.mkdirSync(other, { recursive: true });
  fs.writeFileSync(path.join(other, 'keep.txt'), 'belongs to another project');
  fs.writeFileSync(path.join(other, 'settings.json'), '{}');
  const junction = (link, target) => (win ? execFileSync('cmd.exe', ['/c', 'mklink', '/J', link, target]) : fs.symlinkSync(target, link));
  // Windows keeps a folder's permissions in the file system; Linux and macOS give them to the
  // sandbox only while it runs, so there is nothing to look for in the folder.
  const acl = p => (win ? execFileSync('icacls.exe', [p]).toString() : '');
  const sb = await api('POST', '/api/sandboxes', {
    name: 'e2e links', agent: { kind: 'claude-code', command: claude, task: 'Say hello.', project },
    grants: [{ path: project, access: 'write' }],
  });
  const ws = sb.workspace, sid = sb.identity.sid;
  console.log(`created sandbox ${sb.id}`);
  const start = async () => { try { await api('POST', `/api/sandboxes/${sb.id}/start`, {}); return ''; } catch (e) { return e.message; } };
  try {
    fs.writeFileSync(path.join(ws, 'from-snapshot.txt'), 'snapshot content');
    const snap = (await api('POST', `/api/sandboxes/${sb.id}/snapshot`, { label: 'e2e' })).snapshots.at(-1).id;
    fs.rmSync(ws, { recursive: true, force: true });
    junction(ws, other);
    let err = await start();
    check(/replaced by a link/.test(err), 'start refused: the workspace is a link', err.slice(0, 120));
    if (win) check(!acl(other).includes(sid), 'the other folder got no access entry for the sandbox');
    check(!fs.existsSync(path.join(other, 'task.txt')), 'nothing was written through the link');
    const t = (await events(sb.id)).find(e => e.action === 'sandbox.tamper');
    check(t && t.severity === 'high', 'a high-severity sandbox.tamper event names the path', t && t.resource);
    let rerr = '';
    try { await api('POST', `/api/sandboxes/${sb.id}/restore`, { snapshot_id: snap }); } catch (e) { rerr = e.message; }
    check(/replaced by a link/.test(rerr), 'restoring a snapshot refused: the workspace is a link', rerr.slice(0, 120));
    check(fs.existsSync(path.join(other, 'keep.txt')) && fs.existsSync(path.join(other, 'settings.json')), 'restore deleted nothing in the other folder');
    check(!fs.existsSync(path.join(other, 'from-snapshot.txt')), 'restore copied nothing into the other folder');
    if (win) fs.rmdirSync(ws); else fs.unlinkSync(ws);
    fs.mkdirSync(path.join(ws, 'home'), { recursive: true });
    fs.mkdirSync(path.join(ws, 'tmp'), { recursive: true });
    junction(path.join(ws, 'home', '.claude'), other);
    err = await start();
    check(/\.claude/.test(err) && /replaced by a link/.test(err), 'start refused: the settings folder is a link');
    check(fs.existsSync(path.join(other, 'settings.json')), 'no settings file in the other folder was moved aside');
  } finally {
    await cleanup(sb.id);
    if (!flag('--keep')) {
      check(fs.existsSync(path.join(other, 'keep.txt')), 'destroying the sandbox left the other folder alone');
      if (win) check(!acl(other).includes(sid), 'still no access entry on the other folder');
      fs.rmSync(other, { recursive: true, force: true });
    }
  }
}

try {
  if (scenario === 'claude') await claudeScenario(true);
  else if (scenario === 'links') await linksScenario();
  else if (scenario === 'builtin') await builtinScenario();
  else if (scenario === 'nokey') await claudeScenario(false);
  else if (scenario === 'cli') await cliScenario();
  else { console.error(`unknown scenario ${scenario}`); process.exit(2); }
} catch (e) {
  console.log(`FAIL  ${e.message}`);
  failures++;
}
console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
process.exit(failures ? 1 : 0);
