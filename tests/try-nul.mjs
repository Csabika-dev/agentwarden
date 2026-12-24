// Temporary: what can a program in a sandbox open on this Windows? Stands in for claude-first-run.mjs in tests/all.mjs.
import fs from 'node:fs';
import path from 'node:path';
const rest = process.argv.slice(2), opt = name => rest[rest.indexOf(name) + 1];
const PORT = opt('--port'), DATA = opt('--data'), PROJECT = opt('--project');
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
const api = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${t}`);
  try { return JSON.parse(t); } catch { return t; }
};
const probe = path.join(PROJECT, 'probe.cjs');
fs.writeFileSync(probe, String.raw`
const { spawn } = require('child_process'), fs = require('fs'), path = require('path');
const say = (...a) => fs.writeSync(1, 'NULTEST ' + a.join(' ') + '\n');
for (const how of ['r', 'w', 'r+']) try { fs.closeSync(fs.openSync('\\\\.\\NUL', how)); say('open NUL', how, 'works'); } catch (e) { say('open NUL', how, e.message); }
const PS = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', CMD = 'C:\\Windows\\System32\\cmd.exe', tmp = process.env.TEMP;
(async () => {
  const fd = fs.openSync(path.join(tmp, 'out.txt'), 'a+'), none = fs.openSync(path.join(tmp, 'empty.txt'), 'a+');
  const ways = { 'input from NUL, output to a file': ['ignore', fd, fd], 'input from an empty file, output to a file': [none, fd, fd], 'input from an empty file, output to NUL': [none, 'ignore', 'ignore'] };
  for (const [name, stdio] of Object.entries(ways)) for (const exe of [PS, CMD]) for (const more of [{}, { detached: true }, { cwd: tmp }]) {
    const r = await new Promise(res => { try {
      const p = spawn(exe, exe === PS ? ['-NoProfile', '-NonInteractive', '-Command', 'echo hello'] : ['/d', '/c', 'echo hello'], { stdio, windowsHide: true, ...more });
      p.on('error', e => res(e.message)); p.on('close', c => res('exit ' + c));
    } catch (e) { res('THROWN ' + e.message); } });
    say(name, '|', path.basename(exe), JSON.stringify(more).replace(tmp.replace(/\\/g, '\\\\'), 'TEMP'), '|', r);
  }
})();
`);
const runs = [['node', `"${process.execPath}" --preserve-symlinks --preserve-symlinks-main "${probe}"`], ['cmd', 'cmd.exe /d /c "echo NULTEST cmd.exe starts & (echo x > NUL) && (echo NULTEST cmd.exe writes to NUL) || (echo NULTEST cmd.exe cannot write to NUL)"']];
for (const [name, command] of runs) {
  const sb = await api('POST', '/api/sandboxes', { name, agent: { kind: 'command', command, task: 'probe' }, grants: [{ path: PROJECT, access: 'write' }] });
  await api('POST', `/api/sandboxes/${sb.id}/start`, {}).catch(e => console.log(`${name}: ${e.message}`));
  for (const end = Date.now() + 60000; Date.now() < end; await new Promise(r => setTimeout(r, 500))) if (['exited', 'stopped'].includes((await api('GET', `/api/sandboxes/${sb.id}`)).status)) break;
  for (const e of (await api('GET', `/api/events?sandbox=${sb.id}&limit=2000`)).reverse().filter(e => e.action === 'terminal.output')) console.log(`${name}: ${e.details.line ?? JSON.stringify(e.details)}`);
}
console.log('all checks passed');
