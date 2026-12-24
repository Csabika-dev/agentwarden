#!/usr/bin/env node
// What a person gets who runs Claude Code in a sandbox for the first time, with the default
// settings: an agent that works, and no alert about it. Against a running TEST daemon (never the
// user's own on port 7878) with its alert watcher ON, and the stand-in AI. No dependencies.
//
// Real Claude Code works three times (Linux and macOS: four times):
//   1. Without a project folder (it is optional): it writes hello.txt, reads it and runs ten
//      commands, among them one of cmd.exe and one with a pipe (Linux and macOS: of sh). The
//      stand-in answers at once, so the commands come faster than any real AI would ask for them.
//      (Linux and macOS: after two seconds, like a quick real AI. There the alert watcher counts
//      each program that a command starts, and 20 within 10 seconds are an alert.)
//   2. The same in a project folder, with fewer commands.
//   3. It runs a command that hides what it does in an encoded script (a harmless one). That is
//      what an attack looks like, so it still has to be an alert that pauses the agent.
//      (Linux and macOS: once with a script that is over at once, and once with one that stays for
//      two seconds. Each time the command is one alert, not two.)
// The test answers every question with yes, as the person would. After 1 and 2 it checks that
// nothing was refused, that the agent was never paused and nothing was reported, that hello.txt is
// where the dashboard says, and that Undo takes it away again. After 3 it also checks that the
// alert watcher put its own question about the command to the stand-in: with WARDEN_UPSTREAM set,
// nothing may reach the real provider.
//
// The test starts the stand-in itself, on --mock-port, so start the daemon pointing at it:
//   WARDEN_UPSTREAM=http://127.0.0.1:7993 wardend.exe --data DIR --port 7893 --agent-dir agent &
//   node tests/claude-first-run.mjs --port 7893 --data DIR --mock-port 7993 --claude PATH\claude.exe --project DIR [--keep]
// The project folder must be empty or not exist yet. Exit code 0 = every check passed.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { win } from './system.mjs';

const rest = process.argv.slice(2);
const opt = (name, dflt) => { const i = rest.indexOf(name); return i >= 0 && i + 1 < rest.length ? rest[i + 1] : dflt; };
const PORT = Number(opt('--port', '0'));
const DATA = opt('--data', '');
const MOCK_PORT = Number(opt('--mock-port', '0'));
const CLAUDE = opt('--claude', '');
const PROJECT = opt('--project', '');
if (!PORT || !DATA || !MOCK_PORT || !CLAUDE || !PROJECT) { console.error('usage: see the header of this file'); process.exit(2); }
if (PORT === 7878) { console.error('refusing to run against port 7878 (the real AgentWarden)'); process.exit(2); }
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
const HERE = path.dirname(fileURLToPath(import.meta.url));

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
function check(ok, what, extra) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}${extra ? `  (${extra})` : ''}`);
  if (!ok) failures++;
}

fs.mkdirSync(PROJECT, { recursive: true });
if (fs.readdirSync(PROJECT).length) { console.error(`${PROJECT} is not empty`); process.exit(2); }
const work = fs.mkdtempSync(path.join(path.dirname(PROJECT), 'first-'));

// ---- the stand-in, with the steps of one run
let mock = null;
async function stopMock() {
  if (!mock) return;
  const gone = new Promise(r => mock.once('exit', r));
  mock.kill();
  await gone;
  mock = null;
}
async function startMock(name, steps) {
  await stopMock();
  const file = path.join(work, `${name}.json`), log = path.join(work, `${name}.ndjson`);
  fs.writeFileSync(file, JSON.stringify(steps));
  mock = spawn(process.execPath, [path.join(HERE, 'mock-anthropic.mjs'), '--port', String(MOCK_PORT), '--log', log, '--log-text', '--steps', file, '--delay', win ? '0' : '2000'], { stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true });
  await new Promise((resolve, reject) => {
    mock.stdout.on('data', d => { if (/MOCK_PORT=/.test(String(d))) resolve(); });
    mock.once('exit', c => reject(new Error(`the stand-in AI exited (${c})`)));
  });
  return log;
}

// ---- one run, as the person sees it
const made = [];
async function create(name, project) {
  const sb = await api('POST', '/api/sandboxes', {
    name: `e2e first run, ${name}`,
    agent: { kind: 'claude-code', command: CLAUDE, task: 'Make a file hello.txt that says hello, then look around.', ...(project ? { project } : {}) },
    grants: project ? [{ path: project, access: 'write' }] : [],
  });
  made.push(sb.id);
  console.log(`\ncreated sandbox ${sb.id}: ${name}`);
  return sb;
}
const alertsOf = async id => (await api('GET', '/api/alerts')).filter(a => a.sandbox_id === id);
const told = a => `${a.severity} ${a.details.rule}: ${a.details.title}`;
/** Answers every question with yes until the agent ends, or until it is paused for the `until`th time. */
async function follow(id, until = Infinity) {
  const end = Date.now() + 240000;
  let pauses = 0;
  while (Date.now() < end) {
    const { status } = await api('GET', `/api/sandboxes/${id}`);
    if (['exited', 'stopped'].includes(status)) return { status, pauses };
    if (status === 'paused') {
      pauses++;
      if (pauses >= until) return { status, pauses };
      console.log(`  paused: ${(await alertsOf(id)).map(told).join(' | ') || 'no alert yet'}`);
      await api('POST', `/api/sandboxes/${id}/resume`, {});
    }
    for (const a of (await api('GET', '/api/approvals')).filter(a => a.sandbox_id === id)) {
      await api('POST', `/api/approvals/${encodeURIComponent(a.id)}`, { allow: true, remember: false }).catch(e => console.log(`  ${e.message}`));
    }
    await sleep(250);
  }
  return { status: 'still running after 4 minutes', pauses };
}

const shell = (command, description) => ({ tool: 'shell', input: { command, description } });
const COMMANDS = win ? [
  shell('Get-ChildItem', 'List the files'),
  shell('cmd /c type hello.txt', 'Show the file with cmd'),
  shell('Get-Content hello.txt | Select-String hello', 'Look for hello in the file'),
  shell('Get-Date', 'Show the date'),
  shell('mkdir notes; Set-Content notes\\second.txt "two"; Get-Content notes\\second.txt', 'Write a second file'),
  shell('cmd /c dir /b', 'List the names'),
  shell('(Get-Item hello.txt).Length', 'Show the size'),
  shell('Get-ChildItem | Sort-Object Name | Select-Object -First 3', 'List three files'),
  // (Claude Code itself refuses to remove a file directly in the root of a drive, and that is hello.txt's place.)
  shell('Remove-Item notes\\second.txt', 'Remove the second file'),
  shell('Write-Output done', 'Say that it is done'),
] : [
  shell('ls -la', 'List the files'),
  shell('sh -c "cat hello.txt"', 'Show the file with sh'),
  shell('cat hello.txt | grep hello', 'Look for hello in the file'),
  shell('date', 'Show the date'),
  shell('mkdir notes; echo two > notes/second.txt; cat notes/second.txt', 'Write a second file'),
  shell('ls', 'List the names'),
  shell('wc -c hello.txt', 'Show the size'),
  shell('ls | sort | head -3', 'List three files'),
  shell('rm notes/second.txt', 'Remove the second file'),
  shell('echo done', 'Say that it is done'),
];

async function ordinary(name, project, commands) {
  const sb = await create(name, project);
  const folder = fs.realpathSync.native(project || sb.workspace);
  // The whole path in the folder that Claude Code names (Windows: a drive letter), as a real AI writes it.
  const file = '{cwd}hello.txt';
  const steps = [{ tool: 'Write', input: { file_path: file, content: 'hello from the sandbox\n' } }, { tool: 'Read', input: { file_path: file } }, ...commands];
  await startMock(project ? 'project' : 'workspace', steps);
  await api('POST', `/api/sandboxes/${sb.id}/start`, {});
  const { status, pauses } = await follow(sb.id);
  await sleep(2000); // the alert watcher's last alert
  const evs = (await api('GET', `/api/events?sandbox=${sb.id}&limit=5000`)).reverse();
  const exit = evs.find(e => e.action === 'process.exit' && e.process?.pid === evs.find(x => x.action === 'sandbox.start')?.details.pid);
  check(status === 'exited' && exit && exit.details.exit_code === 0, 'Claude Code finished its work', `${status}, exit ${exit && exit.details.exit_code}`);
  const results = evs.filter(e => e.action === 'tool.result'), wrong = results.filter(e => e.result !== 'ok');
  check(results.length === steps.length && !wrong.length, `all ${steps.length} steps worked: writing, reading and ${commands.length} commands`, `${results.length} results${wrong.length ? `; failed: ${wrong.map(e => `${e.details.target}: ${String(e.details.excerpt).slice(0, 120)}`).join(' | ')}` : ''}`);
  check(pauses === 0, 'the agent was never paused', pauses ? `${pauses} times` : '');
  const alerts = await alertsOf(sb.id);
  check(!alerts.length, 'nothing was reported', alerts.map(told).join(' | '));
  if (win) {
    const drive = evs.find(e => e.action === 'tool.project_drive');
    check(drive && drive.summary.includes(project ? 'the project folder' : "the sandbox's own workspace"), 'the record says which folder Claude Code worked in', drive ? drive.summary.slice(0, 110) : 'no record');
  }

  // Where the dashboard says that the file is: "Changes" of this agent.
  const { changes, roots } = await api('GET', `/api/sandboxes/${sb.id}/changes`);
  const mine = changes.filter(c => /(^|[\\/])(hello|second)\.txt$/.test(c.path));
  const root = roots.find(r => r.key === mine[0]?.root), there = root && path.join(root.path, mine[0].path);
  check(mine.length === 1 && mine[0].change === 'created' && fs.existsSync(there) && fs.realpathSync.native(there) === path.join(folder, 'hello.txt'), `"Changes" lists hello.txt, and it is in the ${project ? 'project folder' : 'workspace'}`, mine.map(c => `${c.change} ${c.root}: ${c.path}`).join(' | ') || 'not listed');
  check(there && fs.existsSync(there) && fs.readFileSync(there, 'utf8').trim() === 'hello from the sandbox', 'it says what Claude Code wrote');
  if (!project) {
    const list = await api('GET', `/api/sandboxes/${sb.id}/files`);
    check(JSON.stringify(list).includes('"hello.txt"'), '"Files" lists it, too');
  }
  const undone = await api('POST', `/api/sandboxes/${sb.id}/changes/undo`, {});
  check(!fs.existsSync(path.join(folder, 'hello.txt')) && !(undone.errors || []).length, 'Undo takes it away again', JSON.stringify(undone).slice(0, 160));
}

/** `stays`: the script runs for two seconds. Linux and macOS look for new programs ten times a second, so there the
 *  quick one is reported because Claude Code tells of it, and the one that stays is seen as well: still one alert. */
async function hidden(stays) {
  const sb = await create(stays ? 'a hidden script that stays' : 'a hidden script', '');
  const script = win ? Buffer.from("Write-Output 'nothing bad'", 'utf16le').toString('base64') : Buffer.from(`echo 'nothing bad'${stays ? '; sleep 2' : ''}\n`).toString('base64');
  const log = await startMock(stays ? 'stays' : 'hidden', [shell(win ? `powershell -NoProfile -EncodedCommand ${script}` : `echo ${script} | base64 -d | sh`, 'Show a message')]);
  await api('POST', `/api/sandboxes/${sb.id}/start`, {});
  const { status, pauses } = await follow(sb.id, 1);
  // (Linux and macOS: the script is over in a moment. When the agent was, too, there was nothing left to pause.)
  check(status === 'paused' ? pauses === 1 : !win && status === 'exited', 'a command with a hidden script still pauses the agent', status);
  // The alert follows the pause: the watcher first asks the AI about it.
  let alerts = [];
  for (let i = 0; i < 60 && !alerts.length; i++) { await sleep(500); alerts = await alertsOf(sb.id); }
  check(alerts.length === 1 && alerts[0].details.rule === 'suspicious_command' && ['high', 'critical'].includes(alerts[0].severity), 'and it is reported', alerts.map(a => `${told(a)}; ${a.details.action_taken}`).join(' | '));
  const asked = fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
  check(asked.some(a => a.reply === 'review'), 'the alert watcher put its question about it to the stand-in, not to the real provider', `${asked.length} requests`);
  if (win) return;
  // The agent was paused before the shell started, and a person takes a while to read the alert.
  if (stays) await sleep(65000);
  if (status === 'paused') await api('POST', `/api/sandboxes/${sb.id}/resume`, {});
  const then = await follow(sb.id);
  await sleep(3000); // the alert watcher's last alert
  alerts = await alertsOf(sb.id);
  const seen = (await api('GET', `/api/events?sandbox=${sb.id}&limit=5000`)).some(e => e.action === 'process.start' && (e.process?.cmdline || '').includes(script));
  check(then.status === 'exited' && then.pauses === 0 && alerts.length === 1, 'let go on, it comes to its end, and one command stays one alert', `${then.status}; ${alerts.map(told).join(' | ')}; its shell was ${seen ? '' : 'not '}seen`);
  if (stays) check(seen, 'its shell is in the record as well');
}

try {
  // Only what a new installation has: an API key was typed in, everything else is as it comes.
  await api('POST', '/api/settings/api-key', { key: 'sk-ant-test-00000000000000000000000000000000' });
  const cfg = await api('GET', '/api/analyzer/config');
  const { mode, ai_enabled: ai } = cfg.config || cfg;
  check(mode === 'suspend_on_high' && ai === true, 'the alert watcher has its default settings: it pauses an agent, and asks the AI', `${mode}, ai ${ai}`);
  await ordinary('no project folder', '', COMMANDS);
  await ordinary('a project folder', PROJECT, COMMANDS.slice(0, 3));
  await hidden(false);
  if (!win) await hidden(true);
} catch (e) {
  console.log(`FAIL  ${e.message}`);
  failures++;
} finally {
  if (!rest.includes('--keep')) {
    for (const id of made) {
      try { await api('DELETE', `/api/sandboxes/${id}`); } catch (e) { console.log(`could not destroy ${id}: ${e.message}`); }
    }
  }
  await stopMock();
  if (!rest.includes('--keep')) fs.rmSync(work, { recursive: true, force: true });
}
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);
