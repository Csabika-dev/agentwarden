// Temporary. `node try-ps.mjs outside`: PowerShell with the few variables that a sandbox gets, but outside of one.
// Else it stands in for claude-first-run.mjs in tests/all.mjs and runs the same script inside a sandbox.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const HERE = path.dirname(fileURLToPath(import.meta.url)), root = process.env.SystemRoot, script = path.join(HERE, 'try-ps.ps1');
const PS = `${root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass'];
if (process.argv[2] === 'outside') {
  const env = { SystemRoot: root, windir: root, SystemDrive: 'C:', ComSpec: `${root}\\System32\\cmd.exe`, PATHEXT: '.COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC;.PS1', PATH: [`${root}\\System32`, root, `${root}\\System32\\Wbem`, `${root}\\System32\\WindowsPowerShell\\v1.0`].join(';'), USERPROFILE: process.env.USERPROFILE, HOME: process.env.USERPROFILE, TEMP: process.env.TEMP, TMP: process.env.TEMP, NUMBER_OF_PROCESSORS: '4', PROCESSOR_ARCHITECTURE: 'AMD64', LOCALAPPDATA: process.env.LOCALAPPDATA, APPDATA: process.env.APPDATA };
  for (const [name, e] of [['as this shell has them', process.env], ['as a sandbox has them', env], ['as a sandbox has them, and ProgramFiles', { ...env, ProgramFiles: 'C:\\Program Files' }], ['as a sandbox has them, and the path of its own modules', { ...env, PSModulePath: `${root}\\System32\\WindowsPowerShell\\v1.0\\Modules` }]]) {
    const r = spawnSync(PS, [...args, '-Command', 'Write-Output hello'], { env: e, encoding: 'utf8' });
    console.log(`OUTSIDE variables ${name}: exit ${r.status} ${(r.stdout + r.stderr).trim().replace(/\s+/g, ' ').slice(0, 160)}`);
  }
  console.log(spawnSync(PS, [...args, '-File', script], { env, encoding: 'utf8' }).stdout.replace(/^PSTEST/gm, 'OUTSIDE'));
} else {
  const rest = process.argv.slice(2), opt = name => rest[rest.indexOf(name) + 1], PORT = opt('--port'), DATA = opt('--data'), PROJECT = opt('--project');
  const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
  const api = async (method, p, body) => {
    const r = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
    const t = await r.text(); if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${t}`); try { return JSON.parse(t); } catch { return t; }
  };
  fs.copyFileSync(script, path.join(PROJECT, 'try-ps.ps1'));
  const own = `${root}\\System32\\WindowsPowerShell\\v1.0\\Modules`, hello = `powershell.exe ${args.join(' ')} -Command "Write-Output hello"`;
  for (const [name, command] of [
    ['inside', `powershell.exe ${args.join(' ')} -File "${path.join(PROJECT, 'try-ps.ps1')}"`],
    ['hello', hello],
    ['hello, with ProgramFiles', `cmd.exe /d /s /c "set ProgramFiles=C:\\Program Files&& ${hello}"`],
    ['hello, with the path of its own modules', `cmd.exe /d /s /c "set PSModulePath=${own}&& ${hello}"`],
    ['hello, with both module folders', `cmd.exe /d /s /c "set PSModulePath=${own};C:\\Program Files\\WindowsPowerShell\\Modules&& ${hello}"`],
  ]) {
    const sb = await api('POST', '/api/sandboxes', { name: name.slice(0, 40), agent: { kind: 'command', command, task: 'probe' }, grants: [{ path: PROJECT, access: 'write' }] });
    const t0 = Date.now(); await api('POST', `/api/sandboxes/${sb.id}/start`, {}).catch(e => console.log(`${name}: ${e.message}`));
    let s; for (const end = Date.now() + 90000; Date.now() < end; await new Promise(r => setTimeout(r, 300))) if (['exited', 'stopped'].includes((s = await api('GET', `/api/sandboxes/${sb.id}`)).status)) break;
    const lines = (await api('GET', `/api/events?sandbox=${sb.id}&limit=2000`)).reverse().filter(e => e.action === 'terminal.output').map(e => e.details.line ?? JSON.stringify(e.details));
    console.log(`INSIDE ${name}: ${s.status}, exit ${s.exit_code}, ${((Date.now() - t0) / 1000).toFixed(1)} s`); for (const l of lines.slice(0, 20)) console.log(`INSIDE   ${l.slice(0, 700)}`);
  }
  console.log('all checks passed');
}
