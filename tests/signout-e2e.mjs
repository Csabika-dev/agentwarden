#!/usr/bin/env node
// What Windows does to AgentWarden when the person signs out or shuts down, without a sign-out. Windows tells
// programs with a window, so it tells the tray, and ends the service without a word. The activity record still has
// to end in order: it says that AgentWarden stopped, and the log of Windows has the fingerprint of its last entry.
//
//   node tests/signout-e2e.mjs <folder with wardend.exe and warden-tray.exe> [--port 8390]
//
// The hidden window of the test's own tray gets the two messages of a sign-out, and no other window does: its class
// name and its process number are both compared before. That happens
//   1. in the moment in which the tray's service has just written that it started. The test ends the first one before,
//      so that the tray has to start it again;
//   2. with a tray that finds a running service, one that was started without an ear for Ctrl+C.
// 3. The service without a tray, in a hidden console of its own, gets Ctrl+Break.
// Own data folders, home folders and entries for the start with Windows; nothing of the AgentWarden on this PC is
// used. No dependencies. Exit code 0 = every check passed.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const argv = process.argv.slice(2), at = argv.indexOf('--port');
const port = Number(at >= 0 ? argv[at + 1] : 8390), bin = argv[0] && path.resolve(argv[0]);
const TRAY = path.join(bin || '', 'warden-tray.exe'), SERVICE = path.join(bin || '', 'wardend.exe');
if (process.platform !== 'win32' || !bin || !fs.existsSync(TRAY) || !port || port === 7878) { console.error('usage (Windows): node tests/signout-e2e.mjs <folder with wardend.exe and warden-tray.exe> [--port 8390]'); process.exit(2); }

const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'aw-signout-')));
const sleep = ms => new Promise(r => setTimeout(r, ms));
let failed = 0;
const check = (ok, what, more = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'} ${what}${more ? ` (${more})` : ''}`); return ok; };
const powershell = (script, args = [], more = {}) => {
  const file = path.join(root, 'run.ps1');
  fs.writeFileSync(file, '\ufeff' + script);
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file, ...args], { encoding: 'utf8', windowsHide: true, timeout: 120000, ...more });
  return [r.stdout, r.stderr].join('').trim();
};
const alive = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };
/** Asks again and again until there is an answer. A busy computer may take its time. */
async function until(what, ask) {
  for (const end = Date.now() + 120e3; Date.now() < end; await sleep(50)) { try { const a = await ask(); if (a) return a; } catch { /* not yet */ } }
  throw new Error(`waited 2 minutes for this: ${what}`);
}
const free = () => new Promise(r => { const s = net.createServer().once('error', () => r(false)).once('listening', () => s.close(() => r(true))); s.listen(port, '127.0.0.1'); });

/** A data folder and a home folder of their own, and what can be started there. */
function place(name) {
  const dir = path.join(root, name), data = path.join(dir, 'data'), home = path.join(dir, 'home');
  for (const d of [data, home, path.join(dir, 'claude'), path.join(dir, 'agent')]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(data, 'update.json'), '{"mode":"off"}');
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(WARDEN_|ANTHROPIC_|CLAUDE_CODE_)/i.test(k)));
  Object.assign(env, { WARDEN_HOME: home, CLAUDE_CONFIG_DIR: path.join(dir, 'claude'), WARDEN_TEST_OLLAMA_PORT: '9' });
  const args = ['--data', data, '--port', String(port), '--agent-dir', path.join(dir, 'agent')], run = path.join(data, 'wardend.run.json');
  const start = (file, more, stdio) => {
    const child = spawn(file, [...args, ...more], { stdio, windowsHide: true, env, cwd: dir });
    child.gone = new Promise(r => child.once('exit', code => r(`exit code ${code}`)));
    return child;
  };
  const pid = () => JSON.parse(fs.readFileSync(run, 'utf8')).pid;
  const record = path.join(data, 'audit', 'audit.jsonl');
  const entries = () => fs.readFileSync(record, 'utf8').trim().split('\n').map(l => JSON.parse(l));
  return {
    data, record, run, pid, entries,
    answers: () => until('the service answers', async () => {
      const token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
      return (await fetch(`http://127.0.0.1:${port}/api/status`, { headers: { Authorization: `Bearer ${token}` } })).ok && pid();
    }),
    /** Without a tray. (Its output goes into a pipe: then it gets a hidden console of its own.) */
    alone: () => {
      const s = start(SERVICE, ['--no-analyzer'], ['ignore', 'pipe', 'pipe']);
      for (const o of [s.stdout, s.stderr]) o.resume();
      fs.writeFileSync(run, JSON.stringify({ pid: s.pid, port }));
      return s;
    },
    /** Without a tray, by a program that has switched Ctrl+C off for what it starts, as Git Bash does. */
    deaf: () => powershell(`param([string]$Exe, [string]$Line, [string]$Run, [int]$Port)
Add-Type -Namespace W -Name C -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(IntPtr h, bool add);'
[W.C]::SetConsoleCtrlHandler([IntPtr]::Zero, $true) | Out-Null
$p = Start-Process -FilePath $Exe -ArgumentList $Line -NoNewWindow -PassThru
[IO.File]::WriteAllText($Run, (@{ pid = $p.Id; port = $Port } | ConvertTo-Json -Compress))`,
    [SERVICE, [...args, '--no-analyzer'].map(a => `"${a}"`).join(' '), run, String(port)], { env, cwd: dir, stdio: 'ignore' }),
    async tray(work) {
      const key = ['--run-key', `Software\\AgentWarden-test-${process.pid}`], t = start(TRAY, [...key, '--background', '--quiet'], 'ignore');
      try { await work(t); } finally {
        spawnSync(TRAY, [...args, ...key, '--quit'], { windowsHide: true, env, cwd: dir, timeout: 40000 });
        if (!check(await Promise.race([t.gone, sleep(20000)]), `${name}: the tray ended`)) t.kill();
      }
    },
  };
}

/** The record says that AgentWarden stopped, and the log of Windows has the fingerprint of its last entry. */
function endsInOrder(p, who) {
  const all = p.entries(), last = all.at(-1), run = all.slice(all.findLastIndex(e => e.action === 'daemon.start'));
  check(run.some(e => e.action === 'daemon.stop'), `${who}: the record says that AgentWarden stopped`, run.slice(-3).map(e => `#${e.seq} ${e.action}`).join(', '));
  const found = powershell(`Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='AgentWarden'] and TimeCreated[timediff(@SystemTime) <= 600000]]]" | ForEach-Object { if ($_.Message) { $_.Message } else { ($_.Properties | ForEach-Object { $_.Value }) -join ' ' } } | Select-String -SimpleMatch '${last.hash}'`);
  check(/\(shutdown\)/.test(found), `${who}: the log of Windows has the fingerprint of its last entry`);
}

/** `end`: a service that is ended first. The messages go out as soon as the record has said `starts` times that one started. */
async function signOut(p, who, t, { end = 0, starts = 1 } = {}) {
  // The name of the tray's window, as crates/warden-tray/src/main.rs makes it of the data folder.
  let h = 0xcbf29ce484222325n;
  for (const b of Buffer.from(p.data.toLowerCase())) h = BigInt.asUintN(64, (h ^ BigInt(b)) * 0x100000001b3n);
  const said = powershell(`param([string]$Class, [uint32]$ProcId, [string]$Record, [string]$Run, [int]$End, [int]$Starts)
Add-Type -Namespace W -Name U -MemberDefinition '
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
[DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, IntPtr l, uint flags, uint ms, out IntPtr result);'
$h = [IntPtr]::Zero; $p = [uint32]0; $r = [IntPtr]::Zero
for ($i = 0; $i -lt 300 -and $h -eq [IntPtr]::Zero; $i++) { if ($i) { Start-Sleep -Milliseconds 100 }; $h = [W.U]::FindWindow($Class, [NullString]::Value) }
if ($h -eq [IntPtr]::Zero) { "no window $Class"; exit 1 }
[W.U]::GetWindowThreadProcessId($h, [ref]$p) | Out-Null
if ($p -ne $ProcId) { "the window belongs to process $p, not to $ProcId"; exit 1 }
function Read-Starts {
  $file = [IO.File]::Open($Record, 'Open', 'Read', 'ReadWrite')
  try { [regex]::Matches((New-Object IO.StreamReader $file).ReadToEnd(), '"daemon\\.start"').Count } finally { $file.Dispose() }
}
if ($End) { Stop-Process -Id $End -Force }
$late = (Get-Date).AddMinutes(2)
while ((Read-Starts) -lt $Starts) { if ((Get-Date) -gt $late) { 'no service started'; exit 1 }; Start-Sleep -Milliseconds 5 }
"service $((Get-Content -Raw -LiteralPath $Run | ConvertFrom-Json).pid)"
$signout = [IntPtr]::new(-2147483648)   # ENDSESSION_LOGOFF
[W.U]::SendMessageTimeout($h, 0x11, [IntPtr]::Zero, $signout, 0, 10000, [ref]$r) | Out-Null   # WM_QUERYENDSESSION
"agrees: $r"
$t = [Diagnostics.Stopwatch]::StartNew()
[W.U]::SendMessageTimeout($h, 0x16, [IntPtr]1, $signout, 0, 10000, [ref]$r) | Out-Null   # WM_ENDSESSION
"ready after $($t.ElapsedMilliseconds) ms"`, [`AgentWardenTray-${h.toString(16).padStart(16, '0')}`, t.pid, p.record, p.run, end, starts].map(String));
  // Windows may end both programs from here on, so everything has to be on the disk already.
  const [, service, ms] = (/service (\d+)\s+agrees: 1\s+ready after (\d+) ms/.exec(said) || []).map(Number);
  if (!check(ms < 4000, `${who}: the tray agrees, and holds it up for about 3 seconds at most`, said.replace(/\s+/g, ' ')) && !service) return;
  if (ms >= 2500 && alive(service)) {
    console.log('     (This computer was too busy to end the service in that time. A real sign-out would not wait for it; the test does.)');
    await until('the service ends', () => !alive(service));
  }
  endsInOrder(p, who);
  check(!alive(service), `${who}: the service has ended`);
  await sleep(4000);
  check(await free(), `${who}: the tray does not start it again`);
}

try {
  if (!(await free())) throw new Error(`port ${port} is taken`);
  const first = place('started again');
  await first.tray(async t => signOut(first, 'started again', t, { end: await first.answers(), starts: 2 }));

  const second = place('found');
  second.deaf();
  const running = second.pid();
  try {
    await second.answers();
    await second.tray(async t => {
      await until('the tray finds the service', () => /found the AgentWarden daemon/.test(fs.readFileSync(path.join(second.data, 'tray.log'), 'utf8')));
      await signOut(second, 'found', t);
    });
  } finally { if (alive(running)) process.kill(running); }

  const third = place('alone'), s = third.alone();
  try {
    await third.answers();
    powershell(`param([uint32]$ProcId)
Add-Type -Namespace W -Name C -MemberDefinition '
[DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p);
[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
[W.C]::FreeConsole() | Out-Null
if ([W.C]::AttachConsole($ProcId)) { [W.C]::GenerateConsoleCtrlEvent(1, 0) | Out-Null; Start-Sleep -Milliseconds 300 }`, [String(s.pid)]);
    const how = await Promise.race([s.gone, sleep(30000)]);
    check(how === 'exit code 0', 'Ctrl+Break: the service ends by itself', how || 'it still runs');
    endsInOrder(third, 'Ctrl+Break');
  } finally { if (s.exitCode === null) s.kill(); await s.gone; }
} catch (e) { check(false, `the check itself failed: ${e.stack || e}`); }
const older = fs.statSync(SERVICE).mtimeMs - fs.statSync(TRAY).mtimeMs;
if (failed && older > 600e3) console.log(`warden-tray.exe is ${Math.round(older / 60e3)} minutes older than wardend.exe. Was it built too? (cargo build --workspace)`);
await sleep(300);
try { fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { console.log(`     left behind: ${root} (${e.message})`); }
console.log(failed ? `${failed} FAILED` : 'all passed');
process.exit(failed ? 1 : 0);
