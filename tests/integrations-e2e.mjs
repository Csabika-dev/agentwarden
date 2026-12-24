// End-to-end test of the integrations (feature I) against a running test daemon.
//
//   node tests/integrations-e2e.mjs <data dir> <port> <home dir>
//
// The daemon must have been started with WARDEN_HOME=<home dir> (a temporary folder) and
// with a warden-guard next to wardend (on Windows any program will do: it is never started
// here; elsewhere AgentWarden tries once whether it starts). The script makes up tool folders inside <home dir>, protects and unprotects
// them through the API and looks at the files and the events. Before it changes
// anything it checks that the daemon really works in <home dir>, so it can never touch
// the real settings of the AI tools on this PC.
import fs from 'node:fs';
import path from 'node:path';
import { exe, win } from './system.mjs';

const [data, port, home] = process.argv.slice(2);
if (!data || !port || !home) {
  console.error('usage: node tests/integrations-e2e.mjs <data dir> <port> <home dir>');
  process.exit(2);
}
const base = `http://127.0.0.1:${port}`;
const token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
const analyzerToken = fs.readFileSync(path.join(data, 'secrets', 'analyzer.token'), 'utf8').trim();

let failures = 0, passes = 0;
function check(cond, what, extra) {
  if (cond) { passes++; console.log('  ok   ' + what); }
  else { failures++; console.log('  FAIL ' + what + (extra !== undefined ? ' :: ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 700) : '')); }
}
async function call(method, p, body, opts = {}) {
  const headers = { Authorization: 'Bearer ' + (opts.token || token) };
  if (method !== 'GET') { headers['Content-Type'] = 'application/json'; if (!opts.noWarden) headers['X-Warden'] = '1'; }
  const res = await fetch(base + p, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch (_) { /* not json */ }
  return { status: res.status, json, text };
}
const list = async () => (await call('GET', '/api/integrations')).json;
const tool = async id => (await list()).find(t => t.id === id);
const protect = (id, skill = false) => call('POST', `/api/integrations/${id}/protect`, { skill });
const unprotect = (id, skill = true) => call('POST', `/api/integrations/${id}/unprotect`, { skill });
const read = file => fs.readFileSync(file, 'utf8');
const exists = file => fs.existsSync(file);
const under = (...parts) => path.join(home, ...parts);
// The integration events of this run (the daemon may have been used before).
const logged = () => read(path.join(data, 'audit', 'audit.jsonl')).split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(e => e.category === 'integration');
const earlier = logged().length;
const events = action => logged().slice(earlier).filter(e => e.action === action);
const backupDir = path.join(data, 'integrations', 'backups');
const oldBackups = exists(backupDir) ? fs.readdirSync(backupDir) : [];
const inside = file => path.resolve(file).toLowerCase().startsWith(path.resolve(home).toLowerCase() + path.sep);

// ---------------------------------------------------------------- safety first
console.log('The daemon works in the temporary home folder');
const first = await list();
check(Array.isArray(first) && first.length === 9, 'the list has nine tools', first && first.length);
const everyFile = (first || []).flatMap(t => t.files || []);
if (!everyFile.length || !everyFile.every(inside)) {
  console.error(`STOP: the daemon does not work in ${home}. It must be started with WARDEN_HOME set to that folder.`);
  process.exit(2);
}
check(true, 'every file the daemon would write is inside the temporary home folder');
check(first.every(t => ['not_installed', 'not_supported'].includes(t.status)), 'nothing is installed in an empty home folder', first.map(t => t.status));

// ---------------------------------------------------------------- made-up tools
const CLAUDE = '{\r\n  "model": "opus",\r\n  "env": { "ANTHROPIC_API_KEY": "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789", "DATABASE_URL": "postgres://admin:hunter2secret@db.example.com/app" },\r\n  "hooks": {}\r\n}\r\n';
const COMMENT = '  // my settings\r\n';
const COMMENTED = CLAUDE.replace('{\r\n', '{\r\n' + COMMENT);
const files = {
  claude: under('.claude', 'settings.json'),
  codex: under('.codex', 'hooks.json'),
  codexConfig: under('.codex', 'config.toml'),
  gemini: under('.gemini', 'settings.json'),
  cursor: under('.cursor', 'hooks.json'),
  copilot: under('.copilot', 'hooks', 'agentwarden.json'),
  grok: under('.grok', 'hooks', 'agentwarden.json'),
};
for (const dir of ['.claude', '.codex', '.copilot', '.gemini', '.cursor', '.grok']) fs.mkdirSync(under(dir), { recursive: true });
fs.writeFileSync(files.claude, CLAUDE);
fs.writeFileSync(files.gemini, '{}\n');

console.log('Preview shows the change and hides secrets');
{
  const r = await call('POST', '/api/integrations/claude-code/preview', { skill: true });
  check(r.status === 200 && r.json.files.length === 2, 'two files are shown (settings and skill)', r.text);
  const shown = JSON.stringify(r.json);
  check(!shown.includes('sk-ant-api03') && !shown.includes('hunter2secret'), 'neither the key nor the password in the address is shown');
  check(shown.includes('postgres://admin:[hidden]@db.example.com'), 'the address keeps its host');
  check(r.json.files[0].after.includes(exe('warden-guard')) && r.json.files[0].after.includes('"model": "opus"'), 'the new entries are shown inside the person\'s file');
  check(read(files.claude) === CLAUDE && !exists(under('.claude', 'skills')), 'looking changed nothing');
  const denied = await call('POST', '/api/integrations/claude-code/preview', {}, { token: analyzerToken });
  check(denied.status === 403, 'another token than the dashboard user\'s is refused', denied.status);
  const noHeader = await call('POST', '/api/integrations/claude-code/protect', {}, { noWarden: true });
  check(noHeader.status >= 400 && read(files.claude) === CLAUDE, 'a request without the X-Warden header changes nothing', noHeader.status);
}

console.log('Protect, twice, then remove gives back the file byte for byte');
{
  const r = await protect('claude-code', true);
  check(r.status === 200 && r.json.status === 'protected' && r.json.level === 'full' && r.json.skill === true, 'Claude Code is protected', r.text);
  const text = read(files.claude);
  check(text.startsWith(CLAUDE.slice(0, CLAUDE.indexOf('"hooks"'))) && !/[^\r]\n/.test(text) && text.includes('"claude-code"'), 'what the person wrote and the line endings are kept');
  check(exists(under('.claude', 'skills', 'agentwarden-safety', 'SKILL.md')), 'the safety skill is installed');
  const again = await protect('claude-code', true);
  check(again.status === 200 && read(files.claude) === text && events('integration.protected').length === 1, 'a second time changes nothing and records nothing');
  const backups = fs.readdirSync(backupDir).filter(b => !oldBackups.includes(b));
  check(backups.length === 1 && read(path.join(backupDir, backups[0], '0-settings.json')) === CLAUDE, 'the file as it was is in the backup');
  const gone = await unprotect('claude-code');
  check(gone.status === 200 && gone.json.status === 'off', 'protection removed', gone.text);
  check(read(files.claude) === CLAUDE, 'the file is back byte for byte, with the empty "hooks": {} the person had');
  check(!exists(under('.claude', 'skills', 'agentwarden-safety')), 'the skill and its folder are gone');
}

// Claude Code goes on as if a settings file with a comment was not there, AgentWarden's check included.
console.log('A comment in the settings is kept, and the row says that Claude Code ignores the file');
{
  fs.writeFileSync(files.claude, COMMENTED);
  const r = await protect('claude-code');
  const text = read(files.claude);
  check(text.startsWith(COMMENTED.slice(0, COMMENTED.indexOf('"hooks"'))) && text.includes('"claude-code"'), 'the check is written, and the comment is kept');
  check(r.json.status === 'needs_attention' && r.json.level === 'none' && r.json.checks.some(c => c.includes('it ignores its settings file, because line 2 has a comment')) && r.json.next_step.includes('remove the comments in it (line 2)'), 'not shown as protected: why, and what to do', r.text);
  fs.writeFileSync(files.claude, text.replace(COMMENT, ''));
  const t = await tool('claude-code');
  check(t.status === 'protected' && t.level === 'full', 'without the comment it is protected', [t.status, t.level, t.checks]);
  fs.writeFileSync(files.claude, text);
  await unprotect('claude-code');
  check(read(files.claude) === COMMENTED, 'the file with its comment is back byte for byte');
  fs.writeFileSync(files.claude, CLAUDE);
}

console.log('A changed entry is not shown as protected');
{
  await protect('gemini');
  const good = read(files.gemini);
  fs.writeFileSync(files.gemini, good.replace('"matcher": "*"', '"matcher": "^activate_skill$"'));
  let t = await tool('gemini');
  check(t.status === 'needs_attention' && t.level === 'none', 'another matcher: needs attention, nothing in effect', [t.status, t.level]);
  check(t.checks.some(c => c.includes('is not as AgentWarden wrote it')) && /Click Protect/.test(t.next_step), 'the row says what happened and what to do', t.checks);
  fs.writeFileSync(files.gemini, good.replace(' BeforeTool"', win ? ' BeforeTool | Out-Null"' : ' BeforeTool | cat"'));
  check(read(files.gemini) !== good, '(the command was changed)');
  t = await tool('gemini');
  check(t.status === 'needs_attention', 'a word added after the command: needs attention', t.status);
  const broken = events('integration.broken').filter(e => e.details.tool_id === 'gemini');
  check(broken.length >= 1 && /not as AgentWarden wrote it/.test(broken[0].details.problem), 'recorded as integration.broken', broken.length);
  const r = await protect('gemini');
  const back = read(files.gemini);
  check(r.json.status === 'protected' && back.includes('"matcher": "*"') && !/ \| (Out-Null|cat)"/.test(back) && !back.includes('activate_skill'), 'Protect puts it back', r.text);
}

console.log('A check that vanished is reported, not shown as off');
{
  fs.writeFileSync(files.gemini, '{}\n');
  let t = await tool('gemini');
  check(t.status === 'needs_attention' && t.checks.some(c => c.includes('is no longer in')), 'entries gone: needs attention', [t.status, t.checks]);
  fs.rmSync(files.gemini);
  t = await tool('gemini');
  check(t.installed === false && t.status === 'needs_attention', 'settings file deleted: still needs attention', [t.installed, t.status]);
  const r = await protect('gemini');
  check(r.status === 200 && r.json.status === 'protected', 'Protect works although the tool looks uninstalled', r.text);
  await unprotect('gemini');
  t = await tool('gemini');
  check(t.status === 'not_installed' && !exists(files.gemini), 'Remove protection: the file AgentWarden made is gone and nothing is reported', t.status);
}

console.log('Codex: approval per entry, and again after a change');
{
  const own = '{\n  "hooks": {\n    "PreToolUse": [\n      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "lint.exe" }] }\n    ]\n  }\n}\n';
  fs.writeFileSync(files.codex, own);
  const state = (name, hash) => `[hooks.state.'${files.codex}:${name}']\ntrusted_hash = "${hash}"\n\n`;
  fs.writeFileSync(files.codexConfig, 'model = "gpt"\n\n' + state('pre_tool_use:0:0', 'own'));
  let r = await protect('codex');
  check(r.status === 200 && r.json.status === 'needs_attention' && /\/hooks/.test(r.json.next_step), 'protected, waiting for the approval in Codex', r.text);
  check(r.json.checks.some(c => c.includes('has not approved')), 'the person\'s own approved hook does not count as approval of the check', r.json.checks);
  check(events('integration.broken').every(e => e.details.tool_id !== 'codex'), 'waiting is not recorded as broken');
  const names = ['session_start:0:0', 'pre_tool_use:1:0', 'post_tool_use:0:0', 'user_prompt_submit:0:0', 'session_end:0:0'];
  fs.writeFileSync(files.codexConfig, state('pre_tool_use:0:0', 'own') + names.map(n => state(n, 'h1')).join(''));
  let t = await tool('codex');
  check(t.status === 'protected' && t.level === 'partial', 'all five entries approved: protected', [t.status, t.checks]);
  fs.writeFileSync(files.codexConfig, state('pre_tool_use:0:0', 'own') + names.slice(0, 2).map(n => state(n, 'h1')).join(''));
  t = await tool('codex');
  check(t.status === 'needs_attention' && t.checks.some(c => c.includes('2 of the 5')), 'two of five approved: needs attention', t.checks);
  const managed = read(files.codexConfig);
  check(!managed.includes('warden'), 'AgentWarden never wrote Codex\'s settings');
  await unprotect('codex');
  check(read(files.codex) === own, 'the person\'s hooks.json is back byte for byte');
  fs.rmSync(files.codex);
}

console.log('A change of profile shows until Protect is clicked again');
{
  let r = await protect('cursor');
  check(r.json.status === 'protected', 'Cursor is protected', r.text);
  const before = read(files.cursor);
  const guard = path.join(data, 'guard.json');
  const had = exists(guard) ? read(guard) : null;
  fs.writeFileSync(guard, '{ "profile": "strict" }');
  let t = await tool('cursor');
  check(t.status === 'needs_attention' && t.level === 'partial' && t.next_step === 'Click Protect to apply the Strict profile.', 'out of date, still checked', [t.status, t.level, t.next_step]);
  check(/still checks this tool, but the check was written for another level/.test(t.why), 'the entry says what that means', t.why);
  // STOP ALL and lockdown count these: a tool that is still checked must be among them.
  let st = (await call('GET', '/api/guard/state')).json;
  check(st.protected.includes('cursor') && st.attention.includes('cursor'), 'the state counts it as protected, and as waiting for you', [st.protected, st.attention]);
  r = await protect('cursor');
  check(r.json.status === 'protected' && read(files.cursor) !== before && read(files.cursor).includes('failClosed'), 'Protect writes the Strict entries');
  st = (await call('GET', '/api/guard/state')).json;
  check(st.protected.includes('cursor') && !st.attention.includes('cursor') && r.json.why === null, 'then nothing waits any more', [st.protected, st.attention, r.json.why]);
  if (had === null) fs.rmSync(guard); else fs.writeFileSync(guard, had);
  t = await tool('cursor');
  check(t.status === 'needs_attention' && t.checks.some(c => c.includes('written for the Strict profile')), 'and back', t.checks);
  await unprotect('cursor');
  check(!exists(files.cursor), 'the file AgentWarden made is gone');
}

console.log('A failure halfway is recorded and shown');
{
  // A file sits where Claude Code's skills folder would be, so the skill cannot be written.
  const blocked = under('.claude', 'skills');
  fs.rmSync(blocked, { recursive: true, force: true });
  fs.writeFileSync(blocked, 'not a folder');
  const before = events('integration.protected').length;
  const r = await protect('claude-code', true);
  check(r.status === 500 && /SKILL\.md/.test(r.text), 'the request fails and says which file', r.text);
  const recorded = events('integration.protected').slice(before);
  check(recorded.length === 1 && recorded[0].details.files.length === 1 && /SKILL\.md/.test(recorded[0].details.failed || ''), 'the file that was written is recorded with what failed', recorded);
  const t = await tool('claude-code');
  check(t.status === 'protected' && t.skill === false, 'the list shows the result: checked, no skill', [t.status, t.skill]);
  await unprotect('claude-code');
  fs.rmSync(blocked);
  check(read(files.claude) === CLAUDE, 'removed again: the file is as it was');
}

console.log('A file that cannot be read, or is far too large, is left alone');
{
  const damaged = '{ "hooks": { "PreToolUse": [ ';
  fs.writeFileSync(files.cursor, damaged);
  let r = await protect('cursor');
  check(r.status === 409 && read(files.cursor) === damaged, 'a damaged file is refused and not touched', r.text);
  const huge = `{ "version": 1, "hooks": {}, "x": "${'a'.repeat(3 << 20)}" }`;
  fs.writeFileSync(files.cursor, huge);
  const started = Date.now();
  r = await protect('cursor');
  check(r.status === 409 && /larger than 1 MB/.test(r.text) && fs.statSync(files.cursor).size === huge.length, 'a 3 MB file is refused and not touched', r.text.slice(0, 200));
  const t = await tool('cursor');
  check(t.status === 'off' && t.checks.some(c => c.includes('could not be read')), 'the list says why', t.checks);
  check(Date.now() - started < 5000, 'and answers quickly');
  fs.rmSync(files.cursor);
}

console.log('Protect all, files that can switch a check off, and remove all');
{
  fs.writeFileSync(files.gemini, '{}\n');
  const r = await call('POST', '/api/integrations/protect', { skill: true });
  check(r.status === 200 && r.json.length === 6 && r.json.every(x => x.ok), 'six installed tools protected at once', r.text);
  const now = await list();
  const by = id => now.find(t => t.id === id);
  check(['claude-code', 'copilot', 'gemini', 'cursor', 'grok'].every(id => by(id).status === 'protected') && by('codex').status === 'needs_attention', 'five protected, Codex waits for approval', now.map(t => `${t.id}=${t.status}`));
  check(by('antigravity').status === 'not_installed' && by('chatgpt').status === 'not_supported', 'the others are untouched');
  check(now.every(t => !/cannot be bypassed|fully protected/i.test(JSON.stringify(t))), 'no promise that the protection cannot be got around');
  const limits = by('cursor').limits.join('\n');
  if (win) check(limits.includes('refuse every step') && limits.includes('garbled'), 'Cursor\'s limits name the missing program and the garbled letters');
  else check(/is missing or takes too long, Cursor may go on without it/.test(limits) && !/garbled|Windows|\.exe/.test(limits), 'Cursor\'s limits name the missing program, and nothing that is so on Windows only', limits);
  for (const id of ['claude-code', 'codex', 'copilot', 'gemini', 'cursor', 'grok']) {
    const gone = await unprotect(id);
    check(gone.status === 200 && ['off', 'not_installed'].includes(gone.json.status), `${id}: protection removed`, gone.text);
  }
  check(read(files.claude) === CLAUDE && read(files.gemini) === '{}\n', 'the person\'s files are back byte for byte');
  check(![files.codex, files.cursor, files.copilot, files.grok].some(exists), 'the files AgentWarden made are gone', [files.codex, files.cursor, files.copilot, files.grok].filter(exists));
  check(!exists(under('.agents', 'skills', 'agentwarden-safety')) && !exists(under('.claude', 'skills', 'agentwarden-safety')), 'no skill is left');
  const created = path.join(data, 'integrations', 'created.txt');
  check(!exists(created) || read(created).trim() === '', 'nothing is left in the list of what AgentWarden created');
  const after = await list();
  check(after.every(t => t.status !== 'needs_attention'), 'nothing needs attention afterwards', after.map(t => `${t.id}=${t.status}`));
}

console.log('Unknown tools and tools that cannot be protected');
{
  check((await protect('chatgpt')).status === 409, 'ChatGPT: refused with a reason');
  check((await protect('no-such-tool')).status === 404, 'an unknown id: not found');
  check((await protect('antigravity')).status === 409, 'a tool that is not installed: refused');
}

console.log(`\n${passes} checks passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
