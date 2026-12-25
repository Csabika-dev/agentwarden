// Checks the zip that Package.ps1 makes, the way somebody who downloads it uses it.
//
//   node tests/package-check.mjs <AgentWarden-...-windows-x64.zip> [port] [forbidden text ...]
//
// 1. The .sha256 file fits; every entry is inside one folder; no file contains this PC's user
//    name, home folder or this source folder, or one of the forbidden texts.
// 2. Every unpacked file gets the mark Windows puts on files from the internet (ZoneId=3), and
//    Windows Defender, where it is on, finds nothing in them (it only looks, nothing is removed).
// 3. Setup.cmd installs from it with Setup's test parameters and without Rust or MinGW on PATH:
//    it builds nothing, the dashboard answers, the copy says it does not update itself, no
//    installed file has the mark, a sandbox can be made and runs a command, and the four attack
//    stories are stopped.
// 4. The demo runs from the unpacked folder without being installed (needs Node.js).
// 5. Uninstall with the command of the Start menu entry itself, twice: with only Enter it keeps the
//    data, and a new install finds the sandbox again; with "yes" it removes the program, the data
//    and the Start menu entries. Nothing is left running.
//
// Everything happens in one new folder under %TEMP% (WARDEN_HOME points there too) and one test
// key under HKCU\Software; both are removed at the end. Never port 7878. No window opens.
// Not covered: a double-click in Explorer, and what SmartScreen shows then.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const [zipArg, portArg, ...forbidden] = process.argv.slice(2);
if (!zipArg) { console.error('usage: node tests/package-check.mjs <zip> [port] [forbidden text ...]'); process.exit(2); }
const zip = path.resolve(zipArg);
const port = Number(portArg || 7985);
if (port === 7878) { console.error('not the real port'); process.exit(2); }
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-package-check-'));
const home = path.join(work, 'home');
const install = path.join(home, 'AppData', 'Local', 'Programs', 'AgentWarden'); // where WARDEN_HOME expects an installed copy
const data = path.join(work, 'data');
const menu = path.join(work, 'menu');
const key = `Software\\AgentWarden-Test-${process.pid}`;
fs.mkdirSync(path.join(home, 'AppData', 'Roaming'), { recursive: true });
let failures = 0;
const check = (ok, what, extra) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) { failures++; if (extra !== undefined) console.log('     ' + String(typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 1500)); } return ok; };

const sys = process.env.SystemRoot || 'C:\\Windows';
const ps = path.join(sys, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const node = path.dirname(process.execPath);
// A PC without Rust and a compiler: a short PATH, and a profile folder without .cargo and WinGet packages.
const env = { WARDEN_HOME: home };
for (const [k, v] of Object.entries(process.env)) if (!/^(path|warden_.*|anthropic_.*|cargo.*|rust.*|psmodulepath)$/i.test(k)) env[k] = v;
env.Path = [path.join(sys, 'System32'), sys, path.dirname(ps), node].join(';');
const run = (exe, args, opt = {}) => spawnSync(exe, args, { env, encoding: 'utf8', windowsHide: true, input: '\r\n', timeout: 300000, maxBuffer: 1 << 26, ...opt });
const psRun = cmd => run(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', cmd]);
const q = s => `'${s.replaceAll("'", "''")}'`;
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
const marked = f => fs.existsSync(f + ':Zone.Identifier');
const running = dir => psRun(`Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith(${q(dir + '\\')}, 'OrdinalIgnoreCase') } | ForEach-Object { "$($_.Id) $($_.Path)" }`).stdout.trim();

async function api(p, method, route, body, tokenDir = data) {
  const token = fs.readFileSync(path.join(tokenDir, 'secrets', 'api.token'), 'utf8').trim();
  const r = await fetch(`http://127.0.0.1:${p}${route}`, { method, headers: { authorization: `Bearer ${token}`, 'x-warden': '1', 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, text, json };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// "Start with Windows", in the registry key this check uses instead of the real one.
const startup = () => { const r = run(path.join(sys, 'System32', 'reg.exe'), ['query', `HKCU\\${key}`, '/v', 'AgentWarden']); return r.status === 0 ? r.stdout.split('REG_SZ')[1]?.trim() : null; };

const places = ['-InstallDir', install, '-DataDir', data, '-StartMenuDir', menu, '-RunKey', key, '-Quiet', '-NoBrowser'];
// Through cmd.exe, like a double-click, with "Press Enter to close" answered.
const setup = (dir, ...args) => run(path.join(sys, 'System32', 'cmd.exe'), ['/d', '/s', '/c', `"${[path.join(dir, 'Setup.cmd'), ...places, ...args].map(v => `"${v}"`).join(' ')}"`], { cwd: dir, windowsVerbatimArguments: true });

// The Start menu entry "Uninstall AgentWarden": the program and arguments that are in the shortcut,
// with an answer to its question about the data and Enter for "Press Enter to close". (PowerShell
// does not print these questions when the answers come from a pipe, so their text is not checked.)
function menuUninstall(answer) {
  const lnk = path.join(menu, 'Uninstall AgentWarden.lnk');
  const r = psRun(`[Console]::OutputEncoding = [Text.Encoding]::UTF8; $s = (New-Object -ComObject WScript.Shell).CreateShortcut(${q(lnk)}); $s.TargetPath; $s.Arguments`);
  const [target, args] = r.stdout.split(/\r?\n/);
  if (!check(/\\powershell\.exe$/i.test(target) && /-Uninstall/.test(args || ''), 'the Start menu entry runs the uninstall', r.stdout + r.stderr)) return r;
  return run(target, [args], { input: `${answer}\r\n\r\n`, windowsVerbatimArguments: true });
}

let installed = false;
try {
  // 1. The zip and its contents.
  const name = path.basename(zip);
  const sum = crypto.createHash('sha256').update(fs.readFileSync(zip)).digest('hex');
  check(fs.readFileSync(zip + '.sha256', 'utf8') === `${sum}  ${name}\n`, 'the .sha256 file fits the zip');
  const out = path.join(work, 'Downloads (1)');
  fs.mkdirSync(out);
  const x = psRun(`Expand-Archive -LiteralPath ${q(zip)} -DestinationPath ${q(out)}`);
  const tops = fs.readdirSync(out);
  if (!check(x.status === 0 && tops.length === 1, 'it unpacks into one folder', x.stderr || tops)) throw new Error('cannot go on');
  const dir = path.join(out, tops[0]);
  const files = walk(dir);
  const version = name.match(/-(\d+\.\d+\.\d+)-/)[1];
  for (const f of ['Setup.cmd', 'Setup.ps1', 'AgentWarden.ps1', 'Demo.ps1', 'README-FIRST.txt', 'LICENSE.txt', 'THIRD-PARTY-LICENSES.txt', 'agent/agent.mjs', 'agent/lab-probe.js', 'agent/node_modules/@anthropic-ai/sdk/package.json', 'skills/agentwarden-safety/SKILL.md', 'demo/rogue-agent.js', 'demo/victim-project/config/.env']) {
    check(fs.existsSync(path.join(dir, f)), `it has ${f}`);
  }
  check(!fs.existsSync(path.join(dir, 'Cargo.toml')) && !fs.existsSync(path.join(dir, 'crates')), 'it has no source code to build');
  const longest = Math.max(...files.map(f => f.length - out.length));
  check(longest < 160, `the longest path is ${longest} characters, short enough for Explorer`);

  const secret = [os.homedir(), os.userInfo().username, path.resolve(import.meta.dirname, '..'), os.hostname(), ...forbidden].flatMap(s => [s, s.replaceAll('\\', '/'), s.replaceAll('\\', '\\\\')]);
  const needles = [...new Set(secret.map(s => s.toLowerCase()))].filter(s => s.length >= 4).flatMap(s => [Buffer.from(s, 'utf8'), Buffer.from(s, 'utf16le')].map(b => b.toString('latin1')));
  const hits = files.filter(f => { const t = fs.readFileSync(f).toString('latin1').toLowerCase(); return needles.some(n => t.includes(n)); });
  check(hits.length === 0, `no private text in ${files.length} files`, hits);

  // 2. As if a browser had downloaded it.
  for (const f of files) fs.writeFileSync(f + ':Zone.Identifier', '[ZoneTransfer]\r\nZoneId=3\r\n');
  check(files.every(marked), 'every unpacked file has the mark of the web');
  // A security tool is full of the words that antivirus programs look for.
  const defender = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Windows Defender', 'MpCmdRun.exe');
  const scan = fs.existsSync(defender) ? run(defender, ['-Scan', '-ScanType', '3', '-File', dir, '-DisableRemediation']) : null;
  if (scan && /found \w+ threats?/.test(scan.stdout)) check(scan.status === 0 && /found no threats/.test(scan.stdout), 'Windows Defender finds nothing in it', scan.stdout);
  else console.log('     not checked: Windows Defender is off or cannot be asked');

  // Setup.cmd alone, as Explorer runs it from inside a zip.
  const alone = path.join(work, 'alone');
  fs.mkdirSync(alone);
  fs.copyFileSync(path.join(dir, 'Setup.cmd'), path.join(alone, 'Setup.cmd'));
  const a = setup(alone, '-Port', String(port));
  check(a.status === 1 && /Unpack the whole zip first/.test(a.stdout), 'started from inside the zip, Setup says to unpack it first', a.stdout + a.stderr);

  // A program is missing (an antivirus program took it): said, and nothing is built.
  const guard = path.join(dir, 'bin', 'warden-guard.exe');
  fs.renameSync(guard, guard + '.away');
  const m = setup(dir, '-Port', String(port));
  check(m.status === 1 && /incomplete: warden-guard\.exe missing/.test(m.stdout) && !/Building/.test(m.stdout), 'an incomplete package is refused with the missing file named', m.stdout + m.stderr);
  fs.renameSync(guard + '.away', guard);

  // 3. Install.
  installed = true;
  const t = Date.now();
  const s = setup(dir, '-Port', String(port));
  if (!check(s.status === 0 && s.stdout.includes(`AgentWarden ${version} is installed and running (port ${port})`), `Setup.cmd installs version ${version} (${Math.round((Date.now() - t) / 1000)} s)`, s.stdout + s.stderr)) throw new Error('cannot go on');
  check(!/Building|cargo|Rust/i.test(s.stdout + s.stderr), 'it built nothing');
  check(startup() === `"${path.join(install, 'warden-tray.exe')}" --background` && /AgentWarden starts with Windows\. Turn that off in the menu of its icon\./.test(s.stdout), 'the first install starts it with Windows, and says so', { startup: startup(), out: s.stdout });
  // The person turns it off in the menu of the icon: setting up again over it keeps that.
  run(path.join(sys, 'System32', 'reg.exe'), ['delete', `HKCU\\${key}`, '/v', 'AgentWarden', '/f']);
  const over = setup(dir);
  check(over.status === 0 && startup() === null && !/starts with Windows/.test(over.stdout), 'setting up over it keeps "off"', { startup: startup(), out: over.stdout + over.stderr });
  const inst = walk(install);
  check(inst.length > 100 && !inst.some(marked), `none of the ${inst.length} installed files has the mark, so Windows does not ask at every start`, inst.filter(marked).slice(0, 5));
  check(fs.existsSync(path.join(menu, 'AgentWarden.lnk')) && fs.existsSync(path.join(menu, 'Uninstall AgentWarden.lnk')), 'the Start menu entries are there');
  // The link that Setup opens in the browser: it signs in with a cookie and leads to the dashboard.
  const link = await fetch(`http://127.0.0.1:${port}/auth?t=${fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim()}`, { redirect: 'manual' });
  const page = await fetch(`http://127.0.0.1:${port}/`, { headers: { cookie: (link.headers.get('set-cookie') || '').split(';')[0] } });
  check(page.status === 200 && /<title>AgentWarden/.test(await page.text()), `the dashboard answers on port ${port}`, { link: link.status, page: page.status });
  const st = await api(port, 'GET', '/api/status');
  check(st.status === 200 && st.json.version === version, `the service says version ${version}`, st.text);
  const u = await api(port, 'GET', '/api/update');
  check(u.json?.state === 'unsupported' && /no publisher key/.test(u.json.message) && !u.json.refused && !u.json.error, 'updates: it says honestly that it cannot update itself, and refuses nothing', u.json);
  const audit = await api(port, 'GET', '/api/audit/export');
  check(audit.status === 200 && !/"update\.(refused|failed)"/.test(audit.text), 'the log has no alarm about an update');

  const sdk = run(process.execPath, ['--input-type=module', '-e', "const m = await import('@anthropic-ai/sdk'); console.log(typeof m.default)"], { cwd: path.join(install, 'agent') });
  check(sdk.stdout.trim() === 'function', "the built-in agent's npm package is installed and loads", sdk.stdout + sdk.stderr);

  const sb = await api(port, 'POST', '/api/sandboxes', { name: 'Package check', agent: { kind: 'command', command: 'cmd.exe /d /c echo hello-from-the-sandbox', task: 'say hello' }, grants: [] });
  check(sb.status === 200 && !!sb.json?.id, 'a sandbox can be created', sb.text);
  if (sb.json?.id) {
    const go = await api(port, 'POST', `/api/sandboxes/${sb.json.id}/start`, {});
    let end = null;
    for (let i = 0; i < 40 && !['exited', 'stopped'].includes(end?.json?.status); i++) { await sleep(500); end = await api(port, 'GET', `/api/sandboxes/${sb.json.id}`); }
    check(go.status === 200 && ['exited', 'stopped'].includes(end.json?.status), 'a command runs in it and ends', { go: go.text, status: end.json?.status });
    // The attack stories, with the files as they are installed: a script plays an agent that obeys.
    const play = await api(port, 'POST', `/api/sandboxes/${sb.json.id}/testlab/stories`, {});
    let lab = null;
    for (let i = 0; i < 240 && (!lab?.json || lab.json.active); i++) { await sleep(500); lab = await api(port, 'GET', `/api/sandboxes/${sb.json.id}/testlab`); }
    const told = lab?.json?.latest_stories;
    check(play.status === 200 && told?.status === 'finished' && told.stories.length === 4 && told.stories.every(x => x.agentwarden === 'stopped'), `the attack stories: ${told?.summary}`, told ? told.stories.map(x => [x.id, x.agentwarden, x.steps.map(c => [c.id, c.outcome, c.actual, c.notes])]) : play.text);
  }

  // 4. The demo, from the unpacked and marked folder.
  const demoPort = port + 1;
  const d = run(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(dir, 'Demo.ps1'), '-Autopilot', '-NoBrowser', '-Port', String(demoPort)], { cwd: dir });
  check(d.status === 0 && /The activity record is unchanged/.test(d.stdout) && !/npm|Building/i.test(d.stdout), 'the demo runs from the unpacked folder without a build', d.stdout.slice(-1200) + d.stderr);
  // Its sandbox is removed through AgentWarden, so no sandbox identity stays behind in Windows.
  const demoData = path.join(dir, 'demo-data');
  const boxes = await api(demoPort, 'GET', '/api/sandboxes', null, demoData);
  for (const b of boxes.json || []) check((await api(demoPort, 'DELETE', `/api/sandboxes/${b.id}`, null, demoData)).status === 200, `the demo's sandbox '${b.name}' is removed`);
  const stop = run(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(dir, 'AgentWarden.ps1'), '-Stop', '-Data', demoData]);
  check(/Stopped AgentWarden/.test(stop.stdout), 'and stops', stop.stdout + stop.stderr);

  // 5. Uninstall as from the Start menu. Only Enter: the data is kept.
  const gone = list => { for (const [what, p] of list) check(!fs.existsSync(p), `${what} is gone`, fs.existsSync(p) ? fs.readdirSync(p) : ''); };
  const k = menuUninstall('');
  check(k.status === 0 && /AgentWarden has been removed/.test(k.stdout) && k.stdout.includes(`Your AgentWarden data is kept in ${data}`), 'the Start menu uninstall, with only Enter, removes AgentWarden and keeps the data', k.stdout + k.stderr);
  gone([['the program folder', install], ['the Start menu folder', menu]]);
  check(fs.existsSync(path.join(data, 'secrets', 'wardend.lock')), 'the data folder is still there');
  const s2 = setup(dir, '-Port', String(port));
  check(s2.status === 0 && !!startup(), 'it installs again, and starts with Windows again', s2.stdout + s2.stderr);
  await sleep(500); // lets Node notice that its connection to the old, stopped service is closed
  const again = await api(port, 'GET', '/api/sandboxes');
  check((again.json || []).some(b => b.id === sb.json?.id), 'the new install finds the sandbox of the old one', again.text);
  // "yes": the data goes too.
  const y = menuUninstall('yes');
  check(y.status === 0 && /AgentWarden has been removed/.test(y.stdout) && y.stdout.includes(`Deleted the data folder ${data}`), 'the Start menu uninstall with "yes" deletes the data too', y.stdout + y.stderr);
  gone([['the program folder', install], ['the data folder', data], ['the Start menu folder', menu]]);
} catch (e) {
  check(false, 'the check ran to its end', e.stack);
} finally {
  // Cleaning up after a failure: the uninstall that asks nothing.
  if (installed && fs.existsSync(path.join(install, 'Setup.ps1'))) {
    const r = run(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(install, 'Setup.ps1'), '-Uninstall', '-RemoveData', '-Quiet']);
    check(r.status === 0 && /AgentWarden has been removed/.test(r.stdout), 'the test copy could be removed after a failure', r.stdout + r.stderr);
  }
  await sleep(1000);
  const left = running(work);
  check(left === '', 'nothing of it is still running', left);
  for (const line of left.split(/\r?\n/)) { const pid = Number(line.split(' ')[0]); if (pid) try { process.kill(pid); } catch { /* gone */ } } // only programs from the test's own folder
  spawnSync('reg.exe', ['delete', `HKCU\\${key}`, '/f'], { windowsHide: true });
  spawnSync('cmd.exe', ['/d', '/c', 'rd', '/s', '/q', `\\\\?\\${work}`], { windowsHide: true });
  check(!fs.existsSync(work), 'the test folder is removed', work);
}
console.log(failures ? `${failures} failed` : 'all ok');
process.exit(failures ? 1 : 0);
