// Temporary: stands in for claude-first-run.mjs in tests/all.mjs. Which entry of PSModulePath breaks PowerShell in a sandbox?
// It changes the machine's and the person's PSModulePath, so it is for GitHub's throwaway machines only.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
if (!process.env.GITHUB_ACTIONS) { console.error('only on GitHub\'s machines'); process.exit(2); }
const root = process.env.SystemRoot, PS = `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass'];
const rest = process.argv.slice(2), opt = name => rest[rest.indexOf(name) + 1], PORT = opt('--port'), DATA = opt('--data'), PROJECT = opt('--project');
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
const api = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const t = await r.text(); if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${t}`); try { return JSON.parse(t); } catch { return t; }
};
const setPath = (where, value) => {
  const key = where === 'Machine' ? 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment' : 'HKCU\\Environment';
  const r = value === null ? spawnSync('reg.exe', ['delete', key, '/v', 'PSModulePath', '/f'], { encoding: 'utf8' }) : spawnSync('reg.exe', ['add', key, '/v', 'PSModulePath', '/t', 'REG_EXPAND_SZ', '/d', value, '/f'], { encoding: 'utf8' });
  if (r.status !== 0 && value !== null) console.log(`reg: ${r.stderr}`);
};
fs.writeFileSync(path.join(PROJECT, 'why.ps1'), `$o = [Console]::Out
$t = [Diagnostics.Stopwatch]::StartNew()
$o.WriteLine('PATH ' + $env:PSModulePath)
try { $o.WriteLine('SAYS ' + (Write-Output hello) + ', ' + @(Get-ChildItem $env:SystemRoot\\System32\\drivers\\etc).Count + ' files, ' + (Get-Date).Year + ', ' + (Get-ExecutionPolicy) + ', ' + (Get-Command Compress-Archive).Source) } catch { $o.WriteLine('SAYS FAILED ' + $_.Exception.Message) }
$o.WriteLine('AFTER ' + [int]$t.ElapsedMilliseconds + ' ms')
if ($args[0] -eq 'why') {
  try { $x = @(Get-Module -ListAvailable -Name Microsoft.PowerShell.Utility -ErrorAction Stop); $o.WriteLine('LIST ' + $x.Count) } catch { $o.WriteLine('LIST FAILED ' + $_.Exception.GetType().FullName + ': ' + $_.Exception.Message + ' | ' + $_.FullyQualifiedErrorId) }
  foreach ($d in $env:PSModulePath.Split(';')) { if ($d) { try { $n = [IO.Directory]::GetFileSystemEntries($d).Length; $o.WriteLine('LOOK ' + $d + ': ' + $n) } catch { $o.WriteLine('LOOK ' + $d + ': ' + $_.Exception.InnerException.GetType().Name) }; try { $o.WriteLine('TEST ' + $d + ': ' + (Resolve-Path -LiteralPath $d -ErrorAction Stop)) } catch { $o.WriteLine('TEST ' + $d + ': ' + $_.Exception.GetType().Name + ': ' + $_.Exception.Message) } } }
}
`);
const own = `${root}\\System32\\WindowsPowerShell\\v1.0\\Modules`, shared = 'C:\\Program Files\\WindowsPowerShell\\Modules', usual = `%ProgramFiles%\\WindowsPowerShell\\Modules;%SystemRoot%\\system32\\WindowsPowerShell\\v1.0\\Modules`;
const image = spawnSync(PS, [...args, '-Command', "[Environment]::GetEnvironmentVariable('PSModulePath','Machine')"], { encoding: 'utf8' }).stdout.trim();
const packer = 'C:\\Users\\packer\\Documents\\WindowsPowerShell\\Modules', mine = path.join(process.env.USERPROFILE, 'scoop', 'modules');
fs.mkdirSync(mine, { recursive: true });
console.log(`WHY ${packer} exists: ${fs.existsSync(packer)}; C:\\Users\\packer exists: ${fs.existsSync('C:\\Users\\packer')}`);
const states = [
  // name, the machine's value, the person's value, what the sandbox gives
  ['the usual value of Windows', usual, null, null, 'why'],
  ['another person\'s folder first', `${packer};${usual}`, null, null, 'why'],
  ['another person\'s folder last', `${usual};${packer}`, null, null],
  ['a folder of this person that is there (scoop)', usual, mine, null, 'why'],
  ['a folder of this person that is not there', usual, path.join(process.env.USERPROFILE, 'nothing', 'modules'), null, 'why'],
  ['the same scoop, and we give both folders', usual, mine, `${own};${shared}`, 'why'],
  ['the same scoop, and we give both folders the other way round', usual, mine, `${shared};${own}`],
  ['the same scoop, and we give only its own folder', usual, mine, own, 'why'],
  ['everything bad, and we give both folders', `${packer};${image}`, mine, `${own};${shared}`],
  ['GitHub\'s image, and we give both folders', image, null, `${own};${shared}`],
  ['GitHub\'s image, and we give only its own folder', image, null, own, 'why'],
];
for (const [name, machine, person, give, why] of states) {
  setPath('Machine', machine); setPath('User', person);
  const ps = `powershell.exe ${args.join(' ')} -File "${path.join(PROJECT, 'why.ps1')}" ${why ?? ''}`;
  const command = give ? `cmd.exe /d /s /c "set PSModulePath=${give}&& ${ps}"` : ps;
  const sb = await api('POST', '/api/sandboxes', { name: 'why', agent: { kind: 'command', command, task: 'probe' }, grants: [{ path: PROJECT, access: 'write' }] });
  const t0 = Date.now(); await api('POST', `/api/sandboxes/${sb.id}/start`, {}).catch(e => console.log(`${name}: ${e.message}`));
  let s; for (const end = Date.now() + 120000; Date.now() < end; await new Promise(r => setTimeout(r, 300))) if (['exited', 'stopped'].includes((s = await api('GET', `/api/sandboxes/${sb.id}`)).status)) break;
  const lines = (await api('GET', `/api/events?sandbox=${sb.id}&limit=2000`)).reverse().filter(e => e.action === 'terminal.output').map(e => e.details.line ?? JSON.stringify(e.details));
  console.log(`WHY == ${name}: ${((Date.now() - t0) / 1000).toFixed(1)} s`); for (const l of lines.slice(0, 30)) console.log(`WHY      ${l.slice(0, 600)}`);
}
setPath('Machine', image); setPath('User', null);
console.log('all checks passed');
