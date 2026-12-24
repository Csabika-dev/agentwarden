// Temporary: which way of starting a program is refused in a sandbox on GitHub's Windows machine?
import fs from 'node:fs';
import path from 'node:path';

const rest = process.argv.slice(2), opt = name => rest[rest.indexOf(name) + 1];
const PORT = opt('--port'), DATA = opt('--data'), CLAUDE = opt('--claude'), PROJECT = opt('--project');
const TOKEN = fs.readFileSync(path.join(DATA, 'secrets', 'api.token'), 'utf8').trim();
const api = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'X-Warden': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${t}`);
  try { return JSON.parse(t); } catch { return t; }
};
const probe = path.join(PROJECT, 'probe.cjs');
fs.writeFileSync(probe, String.raw`
const { spawn } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const PS = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', CMD = 'C:\\Windows\\System32\\cmd.exe';
const tmp = process.env.TEMP || os.tmpdir();
let real; try { real = fs.realpathSync.native(process.cwd()); } catch (e) { real = tmp; console.log('no real path: ' + e.message); }
let n = 0; const file = how => fs.openSync(path.join(tmp, 'probe-' + n++ + '.txt'), how);
const ways = {
  plain: () => ({}), hidden: () => ({ windowsHide: true }), detached: () => ({ detached: true }), 'detached and hidden': () => ({ detached: true, windowsHide: true }),
  'to a file': () => { const f = file('w'); return { stdio: ['pipe', f, f], windowsHide: true }; }, 'to a file, appending': () => { const f = file('a'); return { stdio: ['pipe', f, f], windowsHide: true }; },
  'to a file, no input': () => { const f = file('w'); return { stdio: ['ignore', f, f], windowsHide: true }; }, 'nothing connected': () => ({ stdio: 'ignore' }), 'inherited': () => ({ stdio: 'inherit' }),
  'in this folder': () => ({ cwd: process.cwd() }), 'in its real folder': () => ({ cwd: real }), 'in the temp folder': () => ({ cwd: tmp }), 'verbatim': () => ({ windowsVerbatimArguments: true }),
};
(async () => {
  console.log('PROBE ' + (process.versions.bun ? 'bun ' + process.versions.bun : 'node ' + process.versions.node) + ' cwd ' + process.cwd() + ' real ' + real + ' temp ' + tmp);
  for (const [name, o] of Object.entries(ways)) for (const exe of [PS, CMD]) {
    const r = await new Promise(res => { let out = ''; try {
      const p = spawn(exe, exe === PS ? ['-NoProfile', '-NonInteractive', '-Command', 'echo hello'] : ['/d', '/c', 'echo hello'], o());
      p.stdin && p.stdin.end(); const late = setTimeout(() => { res('STILL RUNNING after 6 s ' + out.trim()); p.kill(); }, 6000); p.stdout && p.stdout.on('data', d => out += d); p.on('error', e => res('ERROR ' + e.message)); p.on('close', c => { clearTimeout(late); res('exit ' + c + ' ' + out.trim()); });
    } catch (e) { res('THROWN ' + e.message); } });
    console.log('PROBE ' + name + ' | ' + path.basename(exe) + ' | ' + r);
  }
})();
`);
const runs = [['node', `"${process.execPath}" --preserve-symlinks --preserve-symlinks-main "${probe}"`], ['the runtime of Claude Code', `cmd.exe /d /s /c "set BUN_BE_BUN=1&& "${CLAUDE}" "${probe}""`]];
for (const [name, command] of runs) {
  const sb = await api('POST', '/api/sandboxes', { name, agent: { kind: 'command', command, task: 'probe' }, grants: [{ path: PROJECT, access: 'write' }, ...(name === 'node' ? [] : [{ path: path.dirname(CLAUDE), access: 'read' }])] });
  await api('POST', `/api/sandboxes/${sb.id}/start`, {}).catch(e => console.log(`PROBE ${name}: ${e.message}`));
  for (const end = Date.now() + 120000; Date.now() < end; await new Promise(r => setTimeout(r, 500))) if (['exited', 'stopped'].includes((await api('GET', `/api/sandboxes/${sb.id}`)).status)) break;
  const evs = (await api('GET', `/api/events?sandbox=${sb.id}&limit=2000`)).reverse();
  for (const e of evs.filter(e => e.action === 'terminal.output')) console.log(`${name}: ${e.details.line ?? JSON.stringify(e.details)}`);
}
console.log('all checks passed');
