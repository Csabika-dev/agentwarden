#!/usr/bin/env node
// What Windows does to AgentWarden when the person signs out or shuts down, without a sign-out. Windows tells
// programs with a window, so it tells the tray, and ends the service without a word. The activity record still has
// to end in order: with its closing entry, and with the fingerprint of that entry in the log of Windows.
//
//   node tests/signout-e2e.mjs <folder with wardend.exe and warden-tray.exe> [--port 8390]
//
// 1. A tray of the test's own starts a service of the test's own. Its hidden window gets the two messages of a
//    sign-out, and no other window does: its class name and its process number are both compared before.
// 2. The same service without a tray, in a hidden console of its own, gets Ctrl+Break.
// Own data folder, home folder and entry for the start with Windows; nothing of the AgentWarden on this PC is used.
// No dependencies. Exit code 0 = every check passed.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const argv = process.argv.slice(2), at = argv.indexOf('--port');
const port = Number(at >= 0 ? argv[at + 1] : 8390), bin = argv[0] && path.resolve(argv[0]);
if (process.platform !== 'win32' || !bin || !fs.existsSync(path.join(bin, 'warden-tray.exe')) || !port || port === 7878) { console.error('usage (Windows): node tests/signout-e2e.mjs <folder with wardend.exe and warden-tray.exe> [--port 8390]'); process.exit(2); }

const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'aw-signout-')));
const sleep = ms => new Promise(r => setTimeout(r, ms));
let failed = 0;
const check = (ok, what, more = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'} ${what}${more ? ` (${more})` : ''}`); return ok; };
const powershell = (script, args = []) => {
  const file = path.join(root, 'run.ps1');
  fs.writeFileSync(file, '\ufeff' + script);
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file, ...args], { encoding: 'utf8', windowsHide: true, timeout: 60000 });
  return (r.stdout + r.stderr).trim();
};
const alive = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };
const free = () => new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(port, '127.0.0.1'); });

/** A data folder and a home folder of their own. */
function place(name) {
  const dir = path.join(root, name), data = path.join(dir, 'data'), home = path.join(dir, 'home');
  for (const d of [data, home, path.join(dir, 'claude'), path.join(dir, 'agent')]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(data, 'update.json'), '{"mode":"off"}');
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(WARDEN_|ANTHROPIC_|CLAUDE_CODE_)/i.test(k)));
  Object.assign(env, { WARDEN_HOME: home, CLAUDE_CONFIG_DIR: path.join(dir, 'claude'), WARDEN_TEST_OLLAMA_PORT: '9' });
  const args = ['--data', data, '--port', String(port), '--agent-dir', path.join(dir, 'agent')];
  const token = () => fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
  const get = async route => (await fetch(`http://127.0.0.1:${port}${route}`, { headers: { Authorization: `Bearer ${token()}` } })).json();
  const last = () => JSON.parse(fs.readFileSync(path.join(data, 'audit', 'audit.jsonl'), 'utf8').trim().split('\n').at(-1));
  const up = async () => {
    for (let i = 0; i < 900; i++) { try { if ((await get('/api/auditcheck')).phase === 'done') return true; } catch { /* not yet */ } await sleep(100); }
    throw new Error('the service did not answer within 90 s');
  };
  return { dir, data, env, args, last, up };
}

/** What the record ends with, and whether the log of Windows has the fingerprint of exactly that entry. */
function endsInOrder(p, who) {
  const e = p.last();
  check(e.action === 'daemon.stop', `${who}: the record ends with "AgentWarden stopped"`, `#${e.seq} ${e.action}`);
  const found = powershell(`Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='AgentWarden'] and TimeCreated[timediff(@SystemTime) <= 600000]]]" | ForEach-Object { if ($_.Message) { $_.Message } else { ($_.Properties | ForEach-Object { $_.Value }) -join ' ' } } | Select-String -SimpleMatch '${e.hash}'`);
  check(/\(shutdown\)/.test(found), `${who}: the log of Windows has the fingerprint of this entry`);
}

try {
  if (!(await free())) throw new Error(`port ${port} is taken`);
  { // ---- the tray
    const p = place('tray'), tray = path.join(bin, 'warden-tray.exe'), args = [...p.args, '--run-key', `Software\\AgentWarden-test-${process.pid}`];
    const t = spawn(tray, [...args, '--background', '--quiet'], { stdio: 'ignore', windowsHide: true, env: p.env, cwd: p.dir });
    const gone = new Promise(r => t.once('exit', () => r(true)));
    let service = 0;
    try {
      await p.up();
      service = JSON.parse(fs.readFileSync(path.join(p.data, 'wardend.run.json'), 'utf8')).pid;
      await sleep(3500); // the tray asks every 3 seconds: now it knows that the service runs
      // The name of its window, as crates/warden-tray/src/main.rs makes it of the data folder.
      let h = 0xcbf29ce484222325n;
      for (const b of Buffer.from(p.data.toLowerCase())) h = BigInt.asUintN(64, (h ^ BigInt(b)) * 0x100000001b3n);
      const said = powershell(`param([string]$Class, [uint32]$ProcId)
Add-Type -Namespace W -Name U -MemberDefinition '
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
[DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, IntPtr l, uint flags, uint ms, out IntPtr result);'
$h = [W.U]::FindWindow($Class, [NullString]::Value); $p = [uint32]0; $r = [IntPtr]::Zero
if ($h -eq [IntPtr]::Zero) { "no window $Class"; exit 1 }
[W.U]::GetWindowThreadProcessId($h, [ref]$p) | Out-Null
if ($p -ne $ProcId) { "the window belongs to process $p, not to $ProcId"; exit 1 }
$signout = [IntPtr]::new(-2147483648)   # ENDSESSION_LOGOFF
[W.U]::SendMessageTimeout($h, 0x11, [IntPtr]::Zero, $signout, 0, 10000, [ref]$r) | Out-Null   # WM_QUERYENDSESSION
"agrees: $r"
$t = [Diagnostics.Stopwatch]::StartNew()
[W.U]::SendMessageTimeout($h, 0x16, [IntPtr]1, $signout, 0, 10000, [ref]$r) | Out-Null   # WM_ENDSESSION
"ready after $($t.ElapsedMilliseconds) ms"`, [`AgentWardenTray-${h.toString(16).padStart(16, '0')}`, String(t.pid)]);
      // Windows may end both programs from here on, so everything has to be on the disk already.
      const ms = Number(/ready after (\d+) ms/.exec(said)?.[1] ?? NaN);
      check(/agrees: 1/.test(said) && ms < 3200, 'sign-out: the tray agrees, and holds it up for less than about 3 seconds', said.replace(/\s+/g, ' '));
      endsInOrder(p, 'sign-out');
      check(!alive(service), 'sign-out: the service has ended');
      await sleep(4000);
      check(p.last().action === 'daemon.stop' && (await free()), 'sign-out: the tray does not start it again');
    } finally {
      spawnSync(tray, [...args, '--quit'], { windowsHide: true, env: p.env, cwd: p.dir, timeout: 40000 });
      if (!check(await Promise.race([gone, sleep(8000)]), 'the tray ended')) t.kill();
      if (service && alive(service)) process.kill(service);
    }
  }
  { // ---- the service alone. (Its output goes into a pipe: then it gets a hidden console of its own.)
    const p = place('alone');
    const s = spawn(path.join(bin, 'wardend.exe'), [...p.args, '--no-analyzer'], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, env: p.env, cwd: p.dir });
    for (const o of [s.stdout, s.stderr]) o.resume();
    const gone = new Promise(r => s.once('exit', code => r(`exit code ${code}`)));
    try {
      await p.up();
      powershell(`param([uint32]$ProcId)
Add-Type -Namespace W -Name C -MemberDefinition '
[DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p);
[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
[W.C]::FreeConsole() | Out-Null
if ([W.C]::AttachConsole($ProcId)) { [W.C]::GenerateConsoleCtrlEvent(1, 0) | Out-Null; Start-Sleep -Milliseconds 300 }`, [String(s.pid)]);
      const how = await Promise.race([gone, sleep(5000)]);
      check(how === 'exit code 0', 'Ctrl+Break: the service ends by itself', how || 'it still runs');
      endsInOrder(p, 'Ctrl+Break');
    } finally { if (s.exitCode === null) s.kill(); await gone; }
  }
} catch (e) { check(false, `the check itself failed: ${e.stack || e}`); }
await sleep(300);
try { fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { console.log(`     left behind: ${root} (${e.message})`); }
console.log(failed ? `${failed} FAILED` : 'all passed');
process.exit(failed ? 1 : 0);
