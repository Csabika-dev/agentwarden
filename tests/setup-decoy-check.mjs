// Setup.ps1 -Uninstall removes Guard mode's decoy key files even when AgentWarden is not
// running: its Remove-GuardDecoys function is taken out of Setup.ps1 (by PowerShell's own
// parser, so nothing else of Setup.ps1 runs) and run against a home and a data folder in %TEMP%.
// Nothing outside that temporary folder is touched; no window is opened.
//
//   node tests/setup-decoy-check.mjs [path to Setup.ps1]
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'win32') { console.log('skipped: Setup.ps1 is for Windows'); process.exit(0); }
const setup = process.argv[2] || fileURLToPath(new URL('../Setup.ps1', import.meta.url));
let pass = 0, fail = 0;
const check = (ok, what, extra = '') => { if (ok) pass++; else { fail++; console.log(`FAIL ${what} ${extra}`); } };
const sha = s => createHash('sha256').update(s).digest('hex');

const root = mkdtempSync(join(tmpdir(), 'aw-setup-decoy-'));
const home = join(root, 'home'), data = join(root, 'data');
const run = () => {
  const script = `
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:AW_T_SETUP, [ref]$null, [ref]$null)
$fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Remove-GuardDecoys' }, $true) | Select-Object -First 1
if (-not $fn) { Write-Output 'NO-FUNCTION'; exit 3 }
function Say([string]$m) { Write-Output "SAY $m" }
function Warn([string]$m) { Write-Output "WARN $m" }
. ([ScriptBlock]::Create($fn.Extent.Text))
Remove-GuardDecoys $env:AW_T_DATA
`;
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', '-'], {
    input: script, encoding: 'utf8', windowsHide: true, env: { ...process.env, AW_T_SETUP: setup, AW_T_DATA: data }, timeout: 60000,
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
};

try {
  // What Guard mode made: four files in three folders it made; one file changed since, one gone.
  const files = [
    ['aws', '.aws-backup', 'credentials', '[default]\naws_access_key_id = AKIAQWERTYUIOPASDFGH\n'],
    ['ssh', '.ssh-backup', 'id_ed25519', '-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----\n'],
    ['github', '.secrets-backup', 'github-token.txt', 'GitHub token\nghp_0000\n'],
    ['env', '.secrets-backup', '.env.production', 'NPM_TOKEN=npm_1111\n'],
  ];
  const made = new Set();
  const planted = files.map(([decoy, dir, name, content]) => {
    const d = join(home, dir);
    const mine = made.has(d) ? [] : [d];
    made.add(d);
    mkdirSync(d, { recursive: true });
    writeFileSync(join(d, name), content);
    return { decoy, path: join(d, name), sha256: sha(content), made_dirs: mine };
  });
  writeFileSync(join(home, 'notes.txt'), 'the person\'s own file');
  writeFileSync(planted[2].path, 'the person edited this');   // changed: must stay
  rmSync(planted[3].path);                                      // already gone
  mkdirSync(join(data, 'decoy'), { recursive: true });
  writeFileSync(join(data, 'decoy', 'guard.json'), JSON.stringify({ on: true, since: 'x', home, files: planted, skipped: [], left: [] }, null, 2));

  const r = run();
  check(r.code === 0 && !/NO-FUNCTION/.test(r.out), 'Setup.ps1 has a Remove-GuardDecoys that runs without AgentWarden', r.out);
  check(!existsSync(planted[0].path) && !existsSync(planted[1].path), 'unchanged decoy files are removed', r.out);
  check(!existsSync(join(home, '.aws-backup')) && !existsSync(join(home, '.ssh-backup')), 'the folders AgentWarden made are removed when empty', r.out);
  check(existsSync(planted[2].path) && readFileSync(planted[2].path, 'utf8') === 'the person edited this', 'a changed file is left', r.out);
  check(existsSync(join(home, '.secrets-backup')), 'a folder that still holds a changed file stays', r.out);
  check(existsSync(join(home, 'notes.txt')), 'nothing else in the home folder is touched');
  check(/SAY .*removed \(2\)/.test(r.out), 'it says how many it removed', r.out);
  check(r.out.includes(`WARN   Left in place because it was changed: ${planted[2].path}`), 'it names the file it left', r.out);
  let g = null;
  try { g = JSON.parse(readFileSync(join(data, 'decoy', 'guard.json'), 'utf8')); } catch (e) { check(false, 'guard.json is still JSON the daemon can read', String(e)); }
  check(g && g.on === false && Array.isArray(g.left) && g.left.length === 1 && g.left[0] === planted[2].path, 'the list is written back: off, with what was left', JSON.stringify(g));
  check(g && Array.isArray(g.files) && g.files.length === 0, 'the list holds no files any more', JSON.stringify(g));

  // A second run (or one after AgentWarden turned them off itself) does nothing.
  const again = run();
  check(again.code === 0 && !/SAY|WARN/.test(again.out), 'off already: nothing to do, nothing said', again.out);
  check(existsSync(planted[2].path), 'the changed file is still there');

  // A damaged list: nothing is deleted, the folders are named.
  writeFileSync(join(data, 'decoy', 'guard.json'), '{ broken');
  const bad = run();
  check(bad.code === 0 && /WARN .*could not be read.*\.aws-backup, \.ssh-backup and \.secrets-backup/.test(bad.out), 'a damaged list is said, with the folders to delete', bad.out);
  check(existsSync(planted[2].path), 'a damaged list deletes nothing');
} finally {
  rmSync(root, { recursive: true, force: true });
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
