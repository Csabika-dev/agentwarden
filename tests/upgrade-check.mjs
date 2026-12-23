// Installs a new package over an older one that is running, the way somebody who downloads an
// update by hand does it, and checks that nothing they had is lost.
//
//   node tests/upgrade-check.mjs <older AgentWarden-...-windows-x64.zip> <newer zip> [port]
//
// 1. The older package is installed with Setup's test parameters. A sandbox is made and Guard
//    mode is set to "strict".
// 2. The newer Setup.cmd runs while the older service is running. The service then says the new
//    version, the setting and the sandbox are still there, and the activity record is intact:
//    every record from before is still in it.
// 3. Uninstall with "remove the data". Nothing is left running.
//
// Everything happens in one new folder under %TEMP% (WARDEN_HOME points there too) and one test
// key under HKCU\Software; both are removed at the end. Never port 7878. No window opens.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const [oldArg, newArg, portArg] = process.argv.slice(2);
if (!oldArg || !newArg) { console.error('usage: node tests/upgrade-check.mjs <older zip> <newer zip> [port]'); process.exit(2); }
const port = Number(portArg || 7991);
if (port === 7878) { console.error('not the real port'); process.exit(2); }
const versionOf = zip => (path.basename(zip).match(/-(\d+\.\d+\.\d+)-/) || [])[1];
const older = versionOf(oldArg), newer = versionOf(newArg);
if (!older || !newer) { console.error('both files must be named AgentWarden-<version>-windows-x64.zip'); process.exit(2); }

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-upgrade-check-'));
const home = path.join(work, 'home');
const install = path.join(home, 'AppData', 'Local', 'Programs', 'AgentWarden');
const data = path.join(work, 'data');
const menu = path.join(work, 'menu');
const key = `Software\\AgentWarden-Test-${process.pid}`;
fs.mkdirSync(path.join(home, 'AppData', 'Roaming'), { recursive: true });

let bad = 0;
const check = (ok, what, detail) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) { bad++; console.log(String(typeof detail === 'string' ? detail : JSON.stringify(detail)).slice(0, 1500)); }
  return ok;
};

// The environment of a person without Rust or MinGW, and with this test's home folder.
const sys = process.env.SystemRoot;
const powershell = path.join(sys, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const env = { WARDEN_HOME: home };
for (const [k, v] of Object.entries(process.env)) if (!/^(path|warden_.*|anthropic_.*|cargo.*|rust.*|psmodulepath)$/i.test(k)) env[k] = v;
env.Path = [path.join(sys, 'System32'), sys, path.dirname(powershell), path.dirname(process.execPath)].join(';');
const run = (exe, args, more = {}) => spawnSync(exe, args, { env, encoding: 'utf8', windowsHide: true, input: '\r\n', timeout: 300000, maxBuffer: 1 << 26, ...more });

function unpack(zip) {
  const out = path.join(work, path.basename(zip, '.zip'));
  run(powershell, ['-NoProfile', '-NonInteractive', '-Command', `Expand-Archive -LiteralPath '${path.resolve(zip)}' -DestinationPath '${out}'`]);
  return path.join(out, fs.readdirSync(out)[0]);
}
function setup(folder) {
  const args = [path.join(folder, 'Setup.cmd'), '-InstallDir', install, '-DataDir', data, '-StartMenuDir', menu, '-RunKey', key, '-Quiet', '-NoBrowser', '-Port', String(port)];
  return run(path.join(sys, 'System32', 'cmd.exe'), ['/d', '/s', '/c', `"${args.map(a => `"${a}"`).join(' ')}"`], { windowsVerbatimArguments: true });
}
async function api(method, route, body) {
  const token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
  const ask = () => fetch(`http://127.0.0.1:${port}${route}`, {
    method, headers: { authorization: `Bearer ${token}`, 'x-warden': '1', 'content-type': 'application/json' }, body: body && JSON.stringify(body),
  });
  // Node keeps the connection to the older service open; the first request after the update can
  // still go to that closed connection. Asked once more, it must reach the new service at once.
  const r = await ask().catch(e => { if (!['ECONNRESET', 'UND_ERR_SOCKET'].includes(e.cause?.code)) throw e.cause || e; return ask(); });
  const text = await r.text();
  if (!r.ok) throw new Error(`${method} ${route}: ${r.status} ${text.slice(0, 300)}`);
  try { return JSON.parse(text); } catch { return text; }
}

try {
  const first = setup(unpack(oldArg));
  if (first.status !== 0 || !check((await api('GET', '/api/status')).version === older, `${older} is installed and runs`)) throw new Error(first.stdout + first.stderr);
  const box = await api('POST', '/api/sandboxes', { name: 'Before the update', agent: { kind: 'command', command: 'cmd.exe /d /c echo hi', task: 'x' }, grants: [] });
  await api('PUT', '/api/guard/config', { profile: 'strict' });
  const before = await api('GET', '/api/audit/verify');
  check(before.ok === true && before.records > 0, `the record of ${older} is intact (${before.records} records)`, before);

  const second = setup(unpack(newArg));
  check(second.status === 0, `${newer} installs over it while it runs`, second.stdout + second.stderr);
  check((await api('GET', '/api/status')).version === newer, `the service says ${newer}`);
  const state = await api('GET', '/api/guard/state');
  check(state.profile === 'strict', 'the setting made before is kept', state);
  check((await api('GET', '/api/sandboxes')).some(s => s.id === box.id), 'the sandbox made before is still there');
  const after = await api('GET', '/api/audit/verify');
  check(after.ok === true && after.records > before.records, `the record goes on where it was and is intact (${after.records} records)`, after);
  await api('DELETE', `/api/sandboxes/${box.id}`);
} catch (e) {
  check(false, 'ran to its end', e.stack);
}

if (fs.existsSync(path.join(install, 'Setup.ps1'))) {
  const r = run(powershell, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(install, 'Setup.ps1'), '-Uninstall', '-RemoveData', '-Quiet']);
  check(r.status === 0 && !fs.existsSync(install) && !fs.existsSync(data), 'uninstall removes the program and the data', r.stdout + r.stderr);
}
await new Promise(r => setTimeout(r, 1000));
const left = run(powershell, ['-NoProfile', '-Command', `Get-Process | Where-Object { $_.Path -like '${work}\\*' } | ForEach-Object { $_.Path }`]).stdout.trim();
check(!left, 'nothing is left running', left);
spawnSync('reg.exe', ['delete', `HKCU\\${key}`, '/f'], { windowsHide: true });
spawnSync('cmd.exe', ['/d', '/c', 'rd', '/s', '/q', `\\\\?\\${work}`], { windowsHide: true });
console.log(bad ? `${bad} failed` : 'all ok');
process.exit(bad ? 1 : 0);
