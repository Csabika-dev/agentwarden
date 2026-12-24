// setup.sh (Linux and macOS) with stand-ins for cargo, the programs, uname, ps and the system
// packages, so every path of it can be tried in Git Bash on Windows as well as on Linux and
// macOS: install, second run, update, another port, uninstall, a path with a space, missing
// cargo, a missing sandbox helper, a tool that cannot be cleaned up, an uninstall without a
// running AgentWarden, folders that hold the person's own files, two copies, an AgentWarden
// started by hand, one that does not stop, another program on AgentWarden's port, an uninstall that was interrupted, a folder
// with an apostrophe, and a download: ready programs in bin/, for this computer or for another one.
// The real programs are tried by the "setup.sh for real" step of CI, and the real download by
// tests/package-unix-check.mjs.
//
//   node tests/setup-unix-check.mjs [bash program]     (default: bash; port 7912 and 7913)
//
// Everything is in one temporary folder. No real cargo, daemon, autostart or AI tool is used.
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = fileURLToPath(new URL('..', import.meta.url));
const win = process.platform === 'win32';
// On Windows "bash" may be the one of WSL: take Git's.
const bash = process.argv[2] || (win ? [process.env.EXEPATH && join(process.env.EXEPATH, 'bash.exe'), 'C:/Program Files/Git/bin/bash.exe'].find(p => p && existsSync(p)) : 'bash');
let pass = 0, fail = 0;
const check = (ok, what, extra = '') => { if (ok) pass++; else { fail++; console.log(`FAIL ${what}\n${String(extra).split('\n').map(l => '     ' + l).join('\n')}`); } };

const root = realpathSync(mkdtempSync(join(tmpdir(), 'aw-setup-sh-')));
const unix = p => win ? p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`) : p;
const script = (path, text) => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text.replace(/\r\n/g, '\n')); chmodSync(path, 0o755); };

// ---- the source tree: the real setup.sh, agent and skills, and just enough around them
const src = join(root, 'source code');
mkdirSync(join(src, 'crates', 'wardend', 'src', 'bin'), { recursive: true });
writeFileSync(join(src, 'Cargo.toml'), '[workspace.package]\nversion = "0.1.0"\n');
// setup.sh lists the programs itself; a new one must be in that list too.
const unixPrograms = readdirSync(join(repo, 'crates', 'wardend', 'src', 'bin')).map(f => f.replace(/\.rs$/, '')).filter(n => n !== 'warden-release');   // the publisher's own tool
for (const n of unixPrograms) writeFileSync(join(src, 'crates', 'wardend', 'src', 'bin', `${n}.rs`), '');
script(join(src, 'setup.sh'), readFileSync(join(repo, 'setup.sh'), 'utf8'));
for (const d of ['agent', 'skills']) cpSync(join(repo, d), join(src, d), { recursive: true, filter: f => !/node_modules/.test(f) });

// ---- every folder the service makes in its data folder is one that --remove-data deletes. (A run
// of the real programs finds only those it happens to make.)
{
  const deletes = readFileSync(join(repo, 'setup.sh'), 'utf8').match(/^delete_data\(\) \{[^}]*^\}/m)[0].split(/[\s;\\]+/);
  const rust = d => readdirSync(d, { recursive: true }).map(String).filter(f => f.endsWith('.rs') && !/tests?\.rs$|[\\/]tests?[\\/]/.test(f)).map(f => readFileSync(join(d, f), 'utf8').split(/#\[cfg\(test\)\]\s+(?:pub(?:\(\w+\))? )?mod \w+ \{/)[0]);
  const made = new Set();
  for (const code of ['wardend', 'warden-analyzer', 'warden-secrets'].flatMap(c => rust(join(repo, 'crates', c, 'src')))) {
    const names = Object.fromEntries([...code.matchAll(/const (\w+): &str = "([^"]+)";/g)].map(m => [m[1], m[2]]));
    for (const [, name, by] of code.matchAll(/\b(?:data|data_dir)\.join\((?:"([\w.-]+)"|([A-Z]+))\)/g)) made.add(name ?? names[by]);
  }
  // Folders of the unit tests, and the mark of the demo's own folder, which Demo.ps1 makes and removes.
  for (const n of ['agent', 'home', '.agentwarden-demo', undefined]) made.delete(n);
  const forgotten = [...made].filter(n => !deletes.some(d => d === n || (d.endsWith('*') && n.startsWith(d.slice(0, -1)))));
  check(made.size > 20 && forgotten.length === 0, 'setup.sh knows everything that the service puts into its data folder', `${[...made].sort().join(' ')}\nforgotten: ${forgotten.join(' ')}`);
}

// ---- stand-ins
const bin = join(root, 'stand-ins'), state = join(root, 'state');
mkdirSync(join(state, 'ps'), { recursive: true });
script(join(bin, 'uname'), '#!/bin/sh\nprintf "%s\\n" "$AW_T_OS"\n');
script(join(bin, 'cc'), '#!/bin/sh\n');
script(join(bin, 'xcode-select'), '#!/bin/sh\n');
script(join(bin, 'pkg-config'), '#!/bin/sh\n[ -z "$AW_T_NO_OPENSSL" ]\n');
script(join(bin, 'apt-get'), '#!/bin/sh\nexit 1\n');
script(join(bin, 'sudo'), `#!/bin/sh\necho used > "${unix(join(state, 'sudo'))}"\n`);
script(join(bin, 'xdg-open'), `#!/bin/sh\necho "$@" >> "${unix(join(state, 'opened'))}"\n`);
// systemd and launchd: whose process id is in the file "login", that one they started at login.
for (const [name, answer] of [['systemctl', 'MainPID=%s'], ['launchctl', '\\tpid = %s']]) {
  script(join(bin, name), `#!/bin/sh\ncase "$*" in *MainPID*|print*) printf '${answer}\\n' "$(cat "${unix(join(state, 'login'))}" 2>/dev/null)" ;; *) echo "${name} $*" >> "${unix(join(state, 'manager'))}" ;; esac\n`);
}
// The programs this test started and that still run: "PID ARGUMENTS", as ps prints them, or for one
// process (-p) its arguments, or "USER PROGRAM".
script(join(bin, 'ps'), `#!/bin/sh
case "$*" in
  *"-p "*)
    all="$*"; pid=\${all##*-p }
    case "$all" in *args=*) kill -0 "$pid" 2>/dev/null && cat "${unix(join(state, 'ps'))}/$pid" 2>/dev/null; exit ;; esac
    [ -f "${unix(join(state, 'ps'))}/$pid" ] && kill -0 "$pid" 2>/dev/null && printf '%s wardend\\n' "$(id -u)"
    exit ;;
esac
for f in "${unix(join(state, 'ps'))}"/*; do
  [ -f "$f" ] || continue
  pid=\${f##*/}
  kill -0 "$pid" 2>/dev/null && printf '%s %s\\n' "$pid" "$(cat "$f")"
done
`);
script(join(bin, 'cargo'), `#!/bin/sh
if [ "$1" = --version ]; then echo "cargo \${AW_T_CARGO:-1.95.0} (stand-in)"; exit 0; fi
echo "$@" >> "${unix(join(state, 'cargo.log'))}"
[ -z "$AW_T_BUILD_FAILS" ] || { echo "error: stand-in build failure"; exit 101; }
mkdir -p "$CARGO_TARGET_DIR/release"
for p in wardend warden-analyzer warden-sandbox-init ${unixPrograms.join(' ')}; do
  [ "$p" = "$AW_T_MISSING" ] && continue
  [ "$AW_T_OS" = Darwin ] && [ "$p" = warden-sandbox-init ] && continue
  { cat "${unix(join(root, 'program.sh'))}"; echo "# build \${AW_T_BUILD:-1}"; } > "$CARGO_TARGET_DIR/release/$p"
done
`);
// Every program. wardend: its version, the start-at-login commands, or the daemon's API in node.
script(join(root, 'program.sh'), `#!/bin/sh
case $0 in */wardend) ;; *) exit 0 ;; esac
if [ "$1" = --version ]; then
  [ -z "$AW_T_KILLED" ] || kill -9 $$
  [ -z "$AW_T_SAYS" ] || { echo "$AW_T_SAYS" >&2; exit 1; }
  echo "wardend 0.2.0"; exit 0
fi
entry="$HOME/.config/autostart/agentwarden.desktop"
case "$*" in
  *--autostart-entry*) grep -sqF "\\"$0\\"" "$entry" && echo "$entry"; exit 0 ;;
  *--install-autostart*)
    mkdir -p "$HOME/.config/autostart" && { echo "Exec=\\"$0\\" $*"; echo "PATH=$PATH"; } > "$entry"
    echo "AgentWarden starts when your desktop session starts."; exit 0 ;;
  *--uninstall-autostart*)
    # As the real one: only this copy's entry. On macOS, launchd ends what it had started.
    if [ -f "$entry" ] && ! grep -qF "\\"$0\\"" "$entry"; then echo "Left as it is: it starts another copy."; exit 0; fi
    rm -f "$entry"; echo "Removed."
    if [ "$AW_T_OS" = Darwin ]; then for f in "${unix(join(state, 'ps'))}"/*; do kill -TERM "\${f##*/}" 2>/dev/null; done; sleep 1; fi
    exit 0 ;;
esac
[ -z "$AW_T_NO_START" ] || { echo "stand-in: cannot start"; exit 1; }
echo "$0 $*" > "${unix(join(state, 'ps'))}/$$"
${win ? '# Git Bash guesses which arguments are paths, and an apostrophe makes it guess wrong.\nfor a; do shift; case $a in /*) a=$(cygpath -m "$a") ;; esac; set -- "$@" "$a"; done' : ''}
AW_T_PID=$$ exec "${unix(process.execPath)}" "${win ? join(root, 'daemon.mjs').replace(/\\/g, '/') : join(root, 'daemon.mjs')}" "$@"
`);
writeFileSync(join(root, 'daemon.mjs'), `
import { createServer } from 'node:http';
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
const arg = n => process.argv[process.argv.indexOf(n) + 1];
const data = arg('--data'), state = ${JSON.stringify(state)};
if (!resolve(data).toLowerCase().startsWith(${JSON.stringify(root.toLowerCase())})) { console.log('not in the folder of this test: ' + data); process.exit(1); }
const conf = existsSync(join(state, 'daemon.json')) ? JSON.parse(readFileSync(join(state, 'daemon.json'), 'utf8')) : {};
let tools = conf.tools ?? [], lockdown = !!conf.lockdown, decoy = !!conf.decoy, sandboxes = conf.sandboxes ?? [];
const token = Math.random().toString(16).slice(2).padEnd(64, 'a');
// As the real one: one service for a data folder, then its process id, then the port, then a new key.
const secrets = join(data, 'secrets'), lock = join(secrets, 'wardend.lock');
mkdirSync(secrets, { recursive: true });
const holder = existsSync(lock) ? Number(readFileSync(lock, 'utf8')) : 0;
try { if (holder) { process.kill(holder, 0); console.log('another one runs with this data folder'); process.exit(1); } } catch { /* it has ended */ }
writeFileSync(lock, String(process.pid));
writeFileSync(join(secrets, 'wardend.pid'), process.env.AW_T_PID + '\\n');
const caps = [
  { area: 'isolation', name: 'Seccomp filter', status: 'working', detail: 'x' },
  { area: 'isolation', name: 'Linux namespace sandbox', status: conf.sandbox ?? 'working', detail: conf.detail ?? 'fine' }];
const server = createServer((q, r) => {
  let body = '';
  q.on('data', d => body += d).on('end', () => {
    appendFileSync(join(state, 'api.log'), q.method + ' ' + q.url + ' ' + body + '\\n');
    // close: this test blocks while setup.sh runs, and its next request must not go to a kept
    // connection that ended meanwhile (ECONNRESET).
    const send = (code, v) => { r.writeHead(code, { 'content-type': 'application/json', connection: 'close' }); r.end(JSON.stringify(v)); };
    if (q.headers.authorization !== 'Bearer ' + token) return send(401, { error: 'sign in' });
    if (q.method !== 'GET' && !q.headers['x-warden']) return send(403, { error: 'missing X-Warden header' });
    const m = q.url.match(/^\\/api\\/integrations\\/([^/]+)\\/unprotect$/);
    if (q.url === '/api/status') return send(200, { version: '0.1.0', os: 'test', capabilities: caps, data_dir: data, ...conf.status });
    if (q.url === '/api/dashboard/link') return send(200, { code: 'onetimecode' + process.pid, seconds: 60 });
    if (q.url === '/api/integrations') return send(200, tools);
    if (m) {
      const t = tools.find(t => t.id === m[1]);
      if (t.stuck) return send(409, { error: 'its settings file "a" could not be read' });
      t.status = 'off'; t.skill = false; return send(200, t);
    }
    if (q.url === '/api/lockdown') return send(200, { on: lockdown, inner: { on: false } });
    if (q.url === '/api/lockdown/end') { lockdown = false; return send(200, { on: false }); }
    if (q.url === '/api/decoy') return send(200, { sandboxes: { on: true }, guard: { on: decoy, files: [], left: [] } });
    if (q.url === '/api/decoy/guard') { decoy = false; return send(200, { guard: { on: false, left: conf.left ?? [] } }); }
    if (q.url === '/api/sandboxes') return send(200, sandboxes);
    if (q.method === 'DELETE') { if (q.url.startsWith('/api/sandboxes/')) sandboxes = sandboxes.filter(s => !q.url.endsWith(s.id)); return send(200, { ok: true }); }
    send(404, { error: 'not found' });
  });
});
server.on('error', e => { console.log('cannot listen: ' + e.code); process.exit(1); });
server.listen(Number(arg('--port')), '127.0.0.1', () => {
  writeFileSync(join(data, 'guard.json'), '{}');
  mkdirSync(join(data, 'audit'), { recursive: true });
  writeFileSync(join(data, 'audit', 'audit.jsonl'), 'a record');
  writeFileSync(join(data, 'secrets', 'api.token'), token);
  console.log('stand-in daemon on ' + arg('--port'));
});
process.on('SIGTERM', () => { if (!conf.deaf) process.exit(0); });
// Never outlives the test, however long that takes on a busy computer.
setInterval(() => { try { process.kill(${process.pid}, 0); } catch { process.exit(0); } }, 2000);
`);

// Another program on AgentWarden's port: it answers yes to everything, and keeps what it was sent.
writeFileSync(join(root, 'stranger.mjs'), `
import { createServer } from 'node:http';
import { appendFileSync } from 'node:fs';
createServer((q, r) => {
  appendFileSync(${JSON.stringify(join(state, 'stranger.log'))}, q.method + ' ' + q.url + ' ' + (q.headers.authorization ?? 'no key') + '\\n');
  r.writeHead(200, { connection: 'close' }); r.end('[]');
}).listen(Number(process.argv[2]), '127.0.0.1');
setInterval(() => { try { process.kill(${process.pid}, 0); } catch { process.exit(0); } }, 2000);
`);
let stranger = null;
const strangerOn = async port => {
  rmSync(join(state, 'stranger.log'), { force: true });
  stranger = spawn(process.execPath, [join(root, 'stranger.mjs'), String(port)], { stdio: 'ignore', windowsHide: true });
  for (let i = 0; i < 100; i++) { if (await fetch(`http://127.0.0.1:${port}/hello`).then(() => true, () => false)) return; await new Promise(r => setTimeout(r, 100)); }
};
const strangerGone = () => new Promise(done => { stranger.once('exit', done); stranger.kill('SIGKILL'); });
/// What it was sent besides this test's own hello.
const toStranger = () => readFileSync(join(state, 'stranger.log'), 'utf8').split('\n').filter(l => l && !l.includes(' /hello ')).join('\n');

// ---- running it
let home;
const setup = (args, env = {}, from = src) => shell('exec "${BASH:-bash}" "$0" "$@"', [unix(join(from, 'setup.sh')), ...args], env);
/// A command that setup printed, as somebody pastes it into the terminal.
const paste = command => shell(command);
const shell = (command, args = [], env = {}) => {
  const e = { ...process.env, AW_T_OS: 'Linux', HOME: unix(home), CARGO_TARGET_DIR: unix(join(root, 'target dir')), ...env };
  for (const k of ['XDG_DATA_HOME', 'XDG_CONFIG_HOME', 'CARGO_HOME', 'SUDO_USER', 'DISPLAY', 'WAYLAND_DISPLAY', 'OPENSSL_DIR', 'OPENSSL_LIB_DIR']) if (!(k in env)) delete e[k];
  // PATH is set inside bash: on Windows its form is the shell's own.
  const path = env.AW_T_PATH ?? `${unix(bin)}:$PATH`;
  const began = Date.now();
  const r = spawnSync(bash, ['-c', `PATH="${path}"; export PATH; ${command}`, ...args], { encoding: 'utf8', env: e, windowsHide: true, timeout: 400000, input: '' });
  const took = Math.round((Date.now() - began) / 1000);
  if (took >= 45) console.log(`slow: ${took} s for ${args.length ? `setup.sh ${args.slice(1).join(' ')}` : command}`);
  const late = r.error ? `\n[the test ended setup.sh: ${r.error.code}]` : '';
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') + late };
};
const newHome = name => { home = join(root, name); mkdirSync(home, { recursive: true }); };
const daemon = conf => writeFileSync(join(state, 'daemon.json'), JSON.stringify(conf));
const apiLog = () => existsSync(join(state, 'api.log')) ? readFileSync(join(state, 'api.log'), 'utf8') : '';
const clearApi = () => rmSync(join(state, 'api.log'), { force: true });
const tree = dir => existsSync(dir) ? readdirSync(dir, { recursive: true }).map(String).sort() : [];
const stamp = dir => tree(dir).map(f => { const s = statSync(join(dir, f)); return s.isFile() ? `${f} ${s.size} ${s.mtimeMs}` : f; }).join('\n');
const reaches = async (port, data) => {
  try {
    const t = readFileSync(join(data, 'secrets', 'api.token'), 'utf8');
    return (await fetch(`http://127.0.0.1:${port}/api/status`, { headers: { authorization: `Bearer ${t}` } })).ok;
  } catch { return false; }
};
const P = ['--port', '7912', '--no-browser'];
// AgentWarden started by the person: `cd DIR && ./wardend ...`, which ps shows just like that.
const byHand = async (dir, args, port, dataDir) => {
  spawnSync(bash, ['-c', 'cd "$0" && { nohup ./wardend "$@" > /dev/null 2>&1 < /dev/null & }', unix(dir), ...args], { env: { ...process.env, AW_T_OS: 'Linux', HOME: unix(home) }, windowsHide: true, stdio: 'ignore' });
  for (let i = 0; i < 100 && !(await reaches(port, dataDir)); i++) await new Promise(r => setTimeout(r, 100));
  return reaches(port, dataDir);
};
const mine = { 'logs/app.log': 'my log', 'jobs/nightly.sql': 'my job', 'audit/2025.xlsx': 'my audit', 'update.log': 'my notes', 'photos/a.jpg': 'my photo' };
const putMine = dir => { for (const [f, text] of Object.entries(mine)) { mkdirSync(dirname(join(dir, f)), { recursive: true }); writeFileSync(join(dir, f), text); } };
const mineLeft = dir => Object.entries(mine).every(([f, text]) => existsSync(join(dir, f)) && readFileSync(join(dir, f), 'utf8') === text);

try {
  // ---- refusals, before anything is written
  newHome('home a');
  const progs = join(home, '.local', 'share', 'agentwarden', 'bin'), data = join(home, '.local', 'share', 'agentwarden', 'data');
  daemon({});
  let r = setup(P, { AW_T_OS: 'FreeBSD' });
  check(r.code === 1 && /for Linux and macOS/.test(r.out), 'another system is refused', r.out);
  // Only what the script needs before it looks for cargo; no cargo anywhere.
  const few = join(root, 'few');
  for (const t of ['dirname', 'basename', 'id', 'sed', 'awk', 'ls', 'cat']) script(join(few, t), `#!${win ? '/usr/bin/bash' : '/bin/sh'}\nPATH=/usr/bin:/bin exec ${t} "$@"\n`);
  for (const t of ['uname', 'cc', 'pkg-config', 'apt-get']) cpSync(join(bin, t), join(few, t));
  r = setup(P, { AW_T_PATH: unix(few) });
  check(r.code === 1 && /Rust \(cargo\) is not installed.*sudo apt install rustup/.test(r.out) && /Nothing was changed/.test(r.out), 'missing cargo: named, with the command', r.out);
  rmSync(join(few, 'cc'));
  r = setup(P, { AW_T_PATH: unix(few), AW_T_NO_OPENSSL: '1' });
  check(/Missing: a C compiler and linker \(cc\), OpenSSL's development files\. Install with: sudo apt install build-essential libssl-dev$/m.test(r.out), 'missing packages: all in one apt command', r.out);
  r = setup(P, { AW_T_CARGO: '1.75.0' });
  check(r.code === 1 && /Rust 1\.75\.0 is too old/.test(r.out), 'an old Rust is refused', r.out);
  r = setup(P, { AW_T_MISSING: 'warden-sandbox-init' });
  check(r.code === 1 && /did not produce: warden-sandbox-init/.test(r.out), 'a missing sandbox helper stops the install', r.out);
  r = setup(P, { AW_T_BUILD_FAILS: '1' });
  check(r.code === 1 && /build failed/.test(r.out), 'a failed build is said', r.out);
  r = setup(P, { SUDO_USER: 'me' });
  check(r.code === 1 && /without sudo/.test(r.out), 'sudo is refused', r.out);
  r = setup(['--remove-data']);
  check(r.code === 1 && /only goes with --uninstall/.test(r.out), '--remove-data alone is refused', r.out);
  r = setup(['--port', '70000']);
  check(r.code === 1 && /1 to 65535/.test(r.out), 'a wrong port is refused', r.out);
  r = setup(['--uninstall']);
  check(r.code === 1 && /not installed/.test(r.out), 'uninstall with nothing installed', r.out);
  check(tree(home).length === 0, 'none of these wrote anything in the home folder', tree(home).join('\n'));
  mkdirSync(join(home, 'mine'));
  writeFileSync(join(home, 'mine', 'warden-notes'), 'the person\'s own');
  r = setup([...P, '--install-dir', unix(join(home, 'mine'))]);
  check(r.code === 1 && /was not made by AgentWarden's setup/.test(r.out) && readdirSync(join(home, 'mine')).length === 1, 'a folder with other files is refused', r.out);
  rmSync(join(home, 'mine'), { recursive: true });

  // ---- install (the source folder and the home folder have a space in their names)
  r = setup(P);
  check(r.code === 0 && /AgentWarden 0\.1\.0 is installed and running \(port 7912\)/.test(r.out), 'install', r.out);
  check(['wardend', 'warden-analyzer', ...unixPrograms, 'warden-sandbox-init', 'setup.sh', 'agent', 'skills', 'install.conf'].every(f => existsSync(join(progs, f))), 'every program is there, the sandbox helper next to wardend', tree(progs).join('\n'));
  check(!existsSync(join(progs, '.new')) && !existsSync(join(progs, '.old')), 'no staging folder is left');
  check(await reaches(7912, data), 'the dashboard answers');
  const link = r.out.match(/http:\/\/127\.0\.0\.1:7912\/auth\?t=(\w+)/);
  check(link && link[1] === readFileSync(join(data, 'secrets', 'api.token'), 'utf8'), 'the printed address signs in', r.out);
  check(/Sandboxes: this system can run them/.test(r.out), 'the sandbox probe is reported', r.out);
  const noStart = /AgentWarden does not start again after a restart\. Until you start it, nothing your AI tools do is checked\.\nTo start it when you log in: (.+ --autostart)$/m;
  check(r.out.match(noStart)?.[1] === `'${unix(join(progs, 'setup.sh'))}' --autostart`, 'a first install says that nothing starts after a restart, what that means, and the command', r.out);
  check(/--release --locked -p wardend -p warden-analyzer -p warden-platform/.test(readFileSync(join(state, 'cargo.log'), 'utf8')), 'cargo builds what is needed, locked');

  if (r.code !== 0) throw new Error('nothing was installed');   // later runs without --port would take 7878

  // ---- second run
  const before = stamp(join(home, '.local'));
  const pidsBefore = readdirSync(join(state, 'ps')).join();
  r = setup(['--no-browser']);
  check(r.code === 0 && /up to date and running \(port 7912\)\. No program was changed/.test(r.out), 'a second run keeps the port and says so', r.out);
  check(!noStart.test(r.out) && r.out.includes(`\nStart at login: '${unix(join(progs, 'setup.sh'))}' --autostart\n`), 'and names the command for start at login in one line', r.out);
  check(stamp(join(home, '.local')) === before && readdirSync(join(state, 'ps')).join() === pidsBefore, 'a second run changes no file and restarts nothing', r.out);

  // ---- update: a new build, a program that no longer exists, autostart
  writeFileSync(join(progs, 'warden-gone'), 'an older version had this');
  daemon({ sandbox: 'needs_admin', detail: 'Not available: x.\nOne-time fix, as administrator:\nprintf \'a \\n "b"\' | sudo tee /etc/x' });
  r = setup(['--no-browser', '--autostart'], { AW_T_BUILD: '2' });
  check(r.code === 0 && /Stopping the AgentWarden that is running now/.test(r.out) && /# build 2/.test(readFileSync(join(progs, 'wardend'), 'utf8')), 'an update replaces the programs and restarts', r.out);
  check(!existsSync(join(progs, 'warden-gone')), 'a program this version no longer has is gone');
  check(r.out.includes('  One-time fix, as administrator:\n  printf \'a \\n "b"\' | sudo tee /etc/x'), 'the one-time fix is shown exactly, on lines of its own', r.out);
  check(existsSync(join(home, '.config', 'autostart', 'agentwarden.desktop')) && /autostart=yes/.test(readFileSync(join(progs, 'install.conf'), 'utf8')), '--autostart sets it up', r.out);
  // The entry holds the PATH of the terminal that it was made in, where Node.js may be.
  const login = join(home, '.config', 'autostart', 'agentwarden.desktop'), itsPath = () => readFileSync(login, 'utf8').match(/^PATH=(.*)$/m)[1];
  const terminal = folder => ({ AW_T_BUILD: '2', AW_T_PATH: `${unix(bin)}:${folder}:$PATH` });
  r = setup(['--no-browser', '--autostart'], terminal('/node 24/bin'));
  check(r.code === 0 && /already starts when you log in\. From the next log-in on it finds the programs that this terminal finds\./.test(r.out) && /No program was changed/.test(r.out) && itsPath().includes(':/node 24/bin:'), 'once is enough, and again in another terminal it gets the PATH of that one', r.out);
  r = setup(['--no-browser'], terminal('/node 25/bin'));
  check(r.code === 0 && /No program was changed/.test(r.out) && itsPath().includes(':/node 24/bin:'), 'a second run of setup alone leaves the entry as it is', r.out + itsPath());
  r = setup(['--no-browser'], { ...terminal('/node 25/bin'), AW_T_BUILD: '3' });
  check(r.code === 0 && itsPath().includes(':/node 25/bin:') && !/node 24/.test(itsPath()) && !/log in/.test(r.out), 'an update writes it again', r.out + itsPath());

  // ---- another port: the login entry follows
  r = setup(['--no-browser', '--port', '7913'], { AW_T_BUILD: '3' });
  check(r.code === 0 && await reaches(7913, data) && !(await reaches(7912, data)), 'another port: the daemon moves', r.out);
  check(/7913/.test(readFileSync(login, 'utf8')), 'the login entry names the new port');

  // ---- start at login from the installed copy
  const marked = () => readFileSync(join(progs, 'install.conf'), 'utf8').match(/^autostart=(.*)$/m)[1], runs = readFileSync(join(data, 'secrets', 'wardend.pid'), 'utf8');
  r = setup(['--no-autostart'], {}, progs);
  check(r.code === 0 && !existsSync(login) && marked() === 'no', 'the installed copy takes start at login away', r.out);
  r = setup(['--autostart'], {}, progs);
  check(r.code === 0 && existsSync(login) && marked() === 'yes' && /7913/.test(readFileSync(login, 'utf8')) && readFileSync(join(data, 'secrets', 'wardend.pid'), 'utf8') === runs && await reaches(7913, data), 'and sets it up again, while AgentWarden goes on', r.out);
  r = setup(['--autostart', '--port', '7912'], {}, progs);
  check(r.code === 1 && /installed copy of setup/.test(r.out) && /7913/.test(readFileSync(login, 'utf8')), 'but it cannot move the installation', r.out);

  // ---- stop and open, from the installed copy
  r = setup(['--stop'], {}, progs);
  check(r.code === 0 && !(await reaches(7913, data)), '--stop', r.out);
  daemon({ tools: [
    { checks: [], files: ['/home/me/.claude/settings.json'], icon: 'x', id: 'claude-code', installed: true, level: 'full', limits: ['a "quoted" \\ limit, {x}'], name: 'Claude Code', next_step: null, skill: true, status: 'protected' },
    { checks: [], files: ['/home/me/.codex/config.toml'], id: 'codex', name: 'Codex', skill: false, status: 'needs_attention', stuck: true },
    { checks: [], files: [], id: 'gemini', name: 'Gemini', skill: false, status: 'off' }], lockdown: true, decoy: true, left: ['/home/me/.aws-backup/credentials'] });
  r = setup(['--open', '--no-browser'], {}, progs);
  check(r.code === 0 && /auth\?t=/.test(r.out) && await reaches(7913, data), '--open starts it and prints the address', r.out);
  r = setup([], {}, progs);
  check(r.code === 1 && /installed copy of setup/.test(r.out), 'the installed copy does not install itself', r.out);

  // ---- uninstall: refused while a tool cannot be cleaned up
  clearApi();
  r = setup(['--uninstall'], {}, progs);
  check(r.code === 1 && /Claude Code: protection removed/.test(r.out) && /Codex: its settings file "a" could not be read \(settings: \/home\/me\/\.codex\/config\.toml/.test(r.out) && /was NOT removed/.test(r.out), 'a tool that cannot be cleaned up stops the uninstall, with the reason', r.out);
  check(existsSync(join(progs, 'wardend')) && await reaches(7913, data), 'and AgentWarden keeps running');
  check(!/gemini\/unprotect/.test(apiLog()), 'a tool that is not protected is not touched', apiLog());
  r = setup(['--uninstall', '--force'], {}, progs);
  check(r.code === 0 && /Going on because of --force/.test(r.out) && /Lockdown was on; it is ended/.test(r.out) && /decoy key files in your home folder were removed/.test(r.out) && /Left in place because it was changed: \/home\/me\/\.aws-backup\/credentials/.test(r.out), '--force goes on; lockdown and decoys end through AgentWarden', r.out);
  check(!existsSync(progs) && !(await reaches(7913, data)), 'programs gone, daemon stopped', tree(progs).join('\n'));
  check(existsSync(join(data, 'audit', 'audit.jsonl')) && r.out.includes('data is kept in'), 'the data is kept', r.out);
  check(tree(home).every(f => /^\.config([\\/]autostart)?$/.test(f) || /^\.local([\\/]share([\\/]agentwarden([\\/]data.*)?)?)?$/.test(f)), 'nothing else is left in the home folder', tree(home).join('\n'));

  // ---- macOS places; the data deleted on request, the person's own file in it kept
  newHome('home b');
  daemon({ sandboxes: [{ id: 'abc123', name: 'my sandbox', policy: { id: 'inner', name: 'x' } }] });
  r = setup(P, { AW_T_OS: 'Darwin' });
  const app = join(home, 'Library', 'Application Support', 'AgentWarden');
  check(r.code === 0 && existsSync(join(app, 'bin', 'wardend')) && !existsSync(join(app, 'bin', 'warden-sandbox-init')) && await reaches(7912, join(app, 'data')), 'macOS: installed in Library/Application Support', r.out);
  writeFileSync(join(app, 'data', 'my notes.txt'), 'the person\'s own');
  // After an update macOS asks before it gives the saved AI key to the new program.
  const asks = 'macOS asks you in a window. Choose "Always Allow" there.';
  daemon({ sandboxes: [{ id: 'abc123', name: 'my sandbox', policy: { id: 'inner', name: 'x' } }], status: { api_key_problem: asks } });
  r = setup(P, { AW_T_OS: 'Darwin', AW_T_BUILD: '2' });
  check(r.code === 0 && !r.out.includes(asks), 'macOS: nothing about a key when none is saved', r.out);
  writeFileSync(join(app, 'data', 'secrets', 'anthropic.keychain'), 'default-1');
  r = setup(P, { AW_T_OS: 'Darwin', AW_T_BUILD: '3' });
  check(r.code === 0 && r.out.includes(`\n${asks}\n`), 'macOS: after an update setup explains the window about the saved key', r.out);
  clearApi();
  r = setup(['--uninstall', '--remove-data'], { AW_T_OS: 'Darwin' });
  check(r.code === 0 && /DELETE \/api\/sandboxes\/abc123 /.test(apiLog()) && !/inner/.test(apiLog()) && /DELETE \/api\/settings\/api-key/.test(apiLog()), '--remove-data removes the sandboxes and the API key through AgentWarden', r.out + apiLog());
  check(tree(join(app, 'data')).join() === 'my notes.txt' && /also holds: my notes\.txt/.test(r.out), 'only AgentWarden\'s files are deleted from the data folder', r.out + tree(app).join('\n'));

  // ---- without other files the data folder goes too
  newHome('home c');
  daemon({});
  r = setup([...P, '--data-dir', unix(join(home, 'the data'))]);
  check(r.code === 0 && await reaches(7912, join(home, 'the data')), 'a data folder of your choice', r.out);
  r = setup(['--uninstall', '--remove-data']);
  check(!/decoy/.test(r.out), 'decoys that were never turned on are not mentioned', r.out);
  check(r.code === 0 && !existsSync(join(home, 'the data')) && tree(home).filter(f => /agentwarden/i.test(f)).length === 0, 'uninstall with the data leaves nothing', r.out + tree(home).join('\n'));

  // ---- an uninstall when AgentWarden cannot start
  newHome('home d');
  r = setup(P);
  const d = join(home, '.local', 'share', 'agentwarden');
  r = setup(['--stop']);
  const decoy = join(home, '.aws-backup', 'credentials');
  mkdirSync(dirname(decoy)); writeFileSync(decoy, 'a decoy');
  mkdirSync(join(d, 'data', 'decoy'));
  writeFileSync(join(d, 'data', 'decoy', 'guard.json'), JSON.stringify({ on: true, files: [{ decoy: 'aws', path: unix(decoy), sha256: 'x', made_dirs: [] }], left: [] }, null, 2));
  writeFileSync(join(d, 'data', 'lockdown.json'), '{}');
  r = setup(['--uninstall'], { AW_T_NO_START: '1' });
  check(r.code === 1 && /did not start/.test(r.out) && /stand-in: cannot start/.test(r.out) && existsSync(join(d, 'bin', 'wardend')), 'cannot start: not removed, with the end of its log', r.out);
  r = setup(['--uninstall', '--force'], { AW_T_NO_START: '1' });
  check(r.code === 0 && !existsSync(join(d, 'bin')) && !existsSync(join(d, 'data', 'lockdown.json')), '--force removes it, and the lockdown file', r.out);
  check(existsSync(decoy) && r.out.includes(`delete it by hand: ${unix(decoy)}`), 'decoy files it could not remove are named and left', r.out);

  // ---- the person's own folder named "data", next to the program folder of their choice
  newHome('home e');
  daemon({});
  putMine(join(home, 'data'));
  const own = join(home, 'agentwarden'), ownData = join(home, 'agentwarden-data');
  r = setup([...P, '--install-dir', unix(own), '--data-dir', unix(join(home, 'data'))]);
  check(r.code === 1 && /already holds other files/.test(r.out) && !existsSync(own) && tree(join(home, 'data')).length === 9, 'a data folder with other files is refused, before anything is written', r.out);
  r = setup([...P, '--install-dir', unix(own)]);
  check(r.code === 0 && await reaches(7912, ownData) && tree(join(home, 'data')).length === 9, 'another program folder: its data folder is named after it, never a "data" next to it', r.out + tree(home).join('\n'));
  r = setup(['--uninstall', '--remove-data', '--install-dir', unix(own)]);
  check(r.code === 0 && !existsSync(ownData) && !existsSync(own) && mineLeft(join(home, 'data')), 'and the uninstall with its data leaves the person\'s files', r.out + tree(home).join('\n'));

  // A data folder that AgentWarden used but setup did not make: used, never deleted from.
  mkdirSync(join(home, 'data', 'secrets'));
  writeFileSync(join(home, 'data', 'secrets', 'wardend.lock'), '');
  r = setup([...P, '--install-dir', unix(own), '--data-dir', unix(join(home, 'data'))]);
  check(r.code === 0 && /not made by setup/.test(r.out) && await reaches(7912, join(home, 'data')), 'a data folder of an AgentWarden started by hand is taken over, and setup says what that means', r.out);
  r = setup(['--uninstall', '--remove-data', '--install-dir', unix(own)]);
  check(r.code === 0 && mineLeft(join(home, 'data')) && existsSync(join(home, 'data', 'audit', 'audit.jsonl')) && /nothing in it was deleted/.test(r.out), 'nothing in it is deleted, and setup says so', r.out + tree(join(home, 'data')).join('\n'));

  // An empty folder is as good as a new one. Records in it are for this user only.
  mkdirSync(join(home, 'empty'), { mode: 0o755 });
  r = setup([...P, '--install-dir', unix(own), '--data-dir', unix(join(home, 'empty'))]);
  check(r.code === 0 && (win || (statSync(join(home, 'empty')).mode & 0o777) === 0o700), 'an empty folder is taken and closed to other users', r.out);
  r = setup(['--uninstall', '--remove-data', '--install-dir', unix(own)]);
  check(r.code === 0 && !existsSync(join(home, 'empty')), 'and goes with the data', r.out);

  // ---- an AgentWarden the person started by hand, under another spelling of its path
  newHome('home f');
  const f = join(home, '.local', 'share', 'agentwarden');
  r = setup(P);
  r = setup(['--stop']);
  check(await byHand(join(f, 'bin'), ['--data', '../data', '--port', '7913'], 7913, join(f, 'data')), 'started by hand');
  r = setup(['--stop']);
  check(r.code === 0 && /has stopped/.test(r.out) && !(await reaches(7913, join(f, 'data'))), '--stop finds it, on another port too', r.out);
  await byHand(join(f, 'bin'), ['--data', '../data', '--port', '7912'], 7912, join(f, 'data'));
  const hidden = join(f, 'data', 'secrets', 'wardend.pid');
  const pid = readFileSync(hidden, 'utf8'), noted = statSync(hidden).mtime;
  rmSync(hidden);
  r = setup(['--stop']);
  check(r.code === 1 && /still answers on port 7912/.test(r.out) && r.out.includes('./wardend --data ../data --port 7912'), '--stop does not claim to have stopped one it cannot be sure of, and names its command', r.out);
  r = setup(['--uninstall', '--remove-data']);
  check(r.code === 1 && existsSync(join(f, 'bin', 'wardend')) && existsSync(join(f, 'data', 'audit', 'audit.jsonl')) && await reaches(7912, join(f, 'data')), 'and the uninstall deletes nothing under it', r.out);
  writeFileSync(hidden, pid);
  utimesSync(hidden, noted, noted);
  r = setup(['--uninstall', '--remove-data']);
  check(r.code === 0 && !existsSync(f) && !(await reaches(7912, join(f, 'data'))) && await fetch('http://127.0.0.1:7912/').then(() => false, () => true), 'the uninstall stops it before anything is deleted', r.out + tree(home).join('\n'));

  // ---- macOS: taking start at login away ends the AgentWarden that launchd started
  newHome('home g');
  const g = join(home, 'Library', 'Application Support', 'AgentWarden');
  r = setup([...P, '--autostart'], { AW_T_OS: 'Darwin' });
  r = setup([...P, '--no-autostart'], { AW_T_OS: 'Darwin' });
  check(r.code === 0 && /is up to date and running/.test(r.out) && await reaches(7912, join(g, 'data')) && /autostart=no/.test(readFileSync(join(g, 'bin', 'install.conf'), 'utf8')), 'macOS: after --no-autostart AgentWarden runs, as setup says', r.out);
  r = setup([...P, '--autostart'], { AW_T_OS: 'Darwin' });
  r = setup(['--no-autostart'], { AW_T_OS: 'Darwin' }, join(g, 'bin'));
  check(r.code === 0 && await reaches(7912, join(g, 'data')) && /autostart=no/.test(readFileSync(join(g, 'bin', 'install.conf'), 'utf8')), 'and after that of the installed copy too', r.out);
  r = setup(['--uninstall', '--remove-data'], { AW_T_OS: 'Darwin' });

  // ---- one that does not stop is ended. For systemd and launchd that is a crash, after which they
  // start it again: so they are told, if it was theirs. (Git Bash cannot ask a program to stop.)
  if (!win) for (const [os, its, told] of [['Linux', true, /^systemctl --user stop agentwarden\.service$/m], ['Linux', false, /^$/], ['Darwin', true, /^launchctl bootout gui\/\d+\/dev\.agentwarden\.daemon$/m]]) {
    newHome(`home deaf ${os} ${its}`);
    daemon({ deaf: true });
    r = setup(P, { AW_T_OS: os });
    const its_data = os === 'Darwin' ? join(home, 'Library', 'Application Support', 'AgentWarden', 'data') : join(home, '.local', 'share', 'agentwarden', 'data');
    const manager = join(state, 'manager');
    writeFileSync(join(state, 'login'), its ? readFileSync(join(its_data, 'secrets', 'wardend.pid'), 'utf8').trim() : '4');
    rmSync(manager, { force: true });
    r = setup(['--stop'], { AW_T_OS: os });
    const said = existsSync(manager) ? readFileSync(manager, 'utf8') : '';
    check(r.code === 0 && /Ending wardend \(process \d+\), which did not stop by itself/.test(r.out) && told.test(said) && !(await reaches(7912, its_data)), `${os}: one ${its ? 'of the login' : 'opened by hand'} that does not stop is ended${its ? ', and is not started again' : ''}`, `${r.out}\n${said}`);
    rmSync(join(state, 'login'));
    daemon({});
    r = setup(['--uninstall', '--remove-data'], { AW_T_OS: os });
  }

  // ---- two copies: each one's start at login is its own
  newHome('home h');
  const at = c => ['--install-dir', unix(join(home, c, 'bin'))], entry = join(home, '.config', 'autostart', 'agentwarden.desktop');
  r = setup([...P, ...at('a'), '--autostart']);
  r = setup(['--stop', ...at('a')]);
  r = setup(['--port', '7913', '--no-browser', ...at('b'), '--autostart']);
  check(r.code === 0 && /b\/bin\/wardend/.test(readFileSync(entry, 'utf8')), 'the second copy starts at login instead of the first', r.out);
  r = setup(['--uninstall', ...at('a')]);
  check(r.code === 0 && existsSync(entry) && !existsSync(join(home, 'a', 'bin')) && /another copy/.test(r.out), 'uninstalling the first copy leaves the second one\'s start at login, and says so', r.out);
  r = setup(['--uninstall', '--remove-data', ...at('b')]);
  check(r.code === 0 && !existsSync(entry), 'uninstalling the second one takes it away', r.out);

  // ---- the browser is given a code that works once, never the token
  newHome('home i');
  r = setup(['--port', '7912'], { DISPLAY: ':0' });
  const i = join(home, '.local', 'share', 'agentwarden', 'data');
  const openedFile = join(state, 'opened');
  for (let n = 0; n < 50 && !existsSync(openedFile); n++) await new Promise(r => setTimeout(r, 100));
  const opened = existsSync(openedFile) ? readFileSync(openedFile, 'utf8') : '';
  check(r.code === 0 && /^http:\/\/127\.0\.0\.1:7912\/auth\?c=onetimecode\d+$/m.test(opened) && !opened.includes(readFileSync(join(i, 'secrets', 'api.token'), 'utf8')), 'the token is not on the browser\'s command line', opened + r.out);
  r = setup(['--uninstall', '--remove-data']);

  // ---- a download: the programs are ready in bin/, and there is no cargo and nothing to build
  newHome('home j');
  daemon({});
  const down = join(root, 'Downloads (1)', 'AgentWarden-0.2.0'), noCargo = { AW_T_PATH: `${unix(few)}:/usr/bin:/bin` };
  const j = join(home, '.local', 'share', 'agentwarden');
  // An older version is installed from the source code first.
  r = setup(P, { AW_T_BUILD: '1' });
  writeFileSync(join(j, 'data', 'my-setting.json'), 'kept');
  for (const p of ['wardend', 'warden-analyzer', 'warden-sandbox-init', ...unixPrograms]) script(join(down, 'bin', p), readFileSync(join(root, 'program.sh'), 'utf8') + '# the download\n');
  for (const f of ['setup.sh', 'agent', 'skills']) cpSync(join(src, f), join(down, f), { recursive: true });
  for (const t of ['ps']) cpSync(join(bin, t), join(few, t));
  rmSync(join(state, 'cargo.log'), { force: true });
  const untouched = stamp(join(home, '.local'));
  for (const [says, answer, os = 'Linux'] of [
    ['bash: ./wardend: cannot execute binary file: Exec format error', /made for another processor.*\n.*linux-arm64 for aarch64/],
    ['./wardend: Bad CPU type in executable', /made for another processor.*\n.*macos-x64 for one with an Intel chip/, 'Darwin'],
    ['wardend: error while loading shared libraries: libssl.so.3: cannot open shared object file: No such file or directory', /OpenSSL 3 is missing \(libssl\.so\.3\)\.\n.*sudo apt install libssl3/],
    ["wardend: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.35' not found (required by wardend)", /older than they need \(glibc 2\.34/],
    ['something new', /It said: something new \(code 1\)\n.*from its source code/],
  ]) {
    r = setup(P, { ...noCargo, AW_T_OS: os, AW_T_SAYS: says }, down);
    check(r.code === 1 && /do not run here\. Nothing was changed/.test(r.out) && answer.test(r.out), `programs that do not run here: "${says.slice(0, 60)}"`, r.out);
  }
  r = setup(P, { ...noCargo, AW_T_OS: 'Darwin', AW_T_KILLED: '1' }, down);
  check(r.code === 1 && /macOS did not let the programs of this download start\. Nothing was changed\./.test(r.out) && /with curl, as shown here: https:/.test(r.out) && !/xattr|quarantine/.test(r.out), 'programs that macOS ends at once: the reason and the way on, and nobody is told to take the mark off', r.out);
  rmSync(join(down, 'bin', 'warden-bridge')); rmSync(join(down, 'skills'), { recursive: true });
  r = setup(P, noCargo, down);
  check(r.code === 1 && /not complete: bin\/warden-bridge skills missing\. Unpack it again/.test(r.out), 'a download with something missing is refused, and all of it is named', r.out);
  check(stamp(join(home, '.local')) === untouched && !existsSync(join(home, 'Library')) && await reaches(7912, join(j, 'data')), 'the installed version was not touched and still runs');
  cpSync(join(down, 'bin', 'warden-mcp'), join(down, 'bin', 'warden-bridge')); cpSync(join(src, 'skills'), join(down, 'skills'), { recursive: true });
  r = setup(['--no-browser'], noCargo, down);
  check(r.code === 0 && /AgentWarden 0\.2\.0 is installed and running \(port 7912\)/.test(r.out) && !/Building|Rust|cargo/i.test(r.out) && !existsSync(join(state, 'cargo.log')), 'the download updates it without building', r.out);
  check(['wardend', 'warden-bridge', 'warden-sandbox-init'].every(p => /# the download/.test(readFileSync(join(j, 'bin', p), 'utf8'))) && readFileSync(join(j, 'data', 'my-setting.json'), 'utf8') === 'kept' && await reaches(7912, join(j, 'data')), 'its programs run, and the data is kept', r.out);
  const had = stamp(join(home, '.local'));
  r = setup(['--no-browser'], noCargo, down);
  check(r.code === 0 && /AgentWarden 0\.2\.0 is up to date/.test(r.out) && stamp(join(home, '.local')) === had, 'and a second run changes nothing', r.out);
  r = setup(['--uninstall', '--remove-data'], noCargo, down);
  check(r.code === 0 && !existsSync(join(j, 'bin')) && tree(join(j, 'data')).join() === 'my-setting.json', 'the download can remove it too', r.out + tree(home).join('\n'));
  mkdirSync(join(root, 'alone'));
  cpSync(join(src, 'setup.sh'), join(root, 'alone', 'setup.sh'));
  r = setup(P, noCargo, join(root, 'alone'));
  check(r.code === 1 && /Run setup\.sh in the unpacked download or in AgentWarden's source code/.test(r.out), 'setup.sh alone says where to run it', r.out);

  // ---- another program on AgentWarden's port, which says yes to everything
  newHome('home k');
  daemon({ tools: [{ checks: [], files: ['/home/me/.claude/settings.json'], id: 'claude-code', name: 'Claude Code', skill: true, status: 'protected' }] });
  const k = join(home, '.local', 'share', 'agentwarden'), conf = join(k, 'bin', 'install.conf');
  r = setup([...P, '--autostart']);
  check(r.code === 0 && !noStart.test(r.out), 'with --autostart a first install has no such warning', r.out);
  r = setup(['--stop']);
  await strangerOn(7912);
  r = setup(['--open', '--no-browser']);
  check(r.code === 1 && /AgentWarden did not start/.test(r.out) && /cannot listen/.test(r.out) && !/^Dashboard: /m.test(r.out) && toStranger() === '', '--open: the other program is not taken for AgentWarden and is sent nothing', r.out + toStranger());
  r = setup(['--uninstall']);
  check(r.code === 1 && /was NOT removed/.test(r.out) && /^state=installed$/m.test(readFileSync(conf, 'utf8')) && existsSync(join(k, 'bin', 'wardend')) && existsSync(join(home, '.config', 'autostart', 'agentwarden.desktop')) && toStranger() === '', '--uninstall: it does not answer for the AI tools, and nothing is taken away', r.out + toStranger());
  // One of ours runs, on another port: its key is a good one.
  check(await byHand(join(k, 'bin'), ['--data', '../data', '--port', '7913'], 7913, join(k, 'data')), 'one was started by hand on another port');
  r = setup(['--open', '--no-browser']);
  check(r.code === 1 && !/^Dashboard: /m.test(r.out) && toStranger() === '', 'the key of an AgentWarden on another port does not go to the other program', r.out + toStranger());
  r = setup(['--stop']);
  check(r.code === 0 && /has stopped/.test(r.out) && !(await reaches(7913, join(k, 'data'))) && toStranger() === '', 'and --stop stops that one', r.out + toStranger());
  await strangerGone();

  // ---- an uninstall that was interrupted after the AI tools were done
  const isAt = s => writeFileSync(conf, readFileSync(conf, 'utf8').replace(/^state=.*$/m, `state=${s}`));
  isAt('removing');
  r = setup(['--open', '--no-browser']);
  check(r.code === 0 && /^state=installed$/m.test(readFileSync(conf, 'utf8')), 'AgentWarden is opened again: the uninstall is over', r.out);
  r = setup(['--stop']);
  isAt('removing');
  r = setup(['--uninstall'], { AW_T_NO_START: '1' });
  check(r.code === 1 && /was NOT removed/.test(r.out) && !/Already done/.test(r.out) && existsSync(join(k, 'bin', 'wardend')), 'while the programs are there, the AI tools are never taken as done', r.out);
  rmSync(join(k, 'bin', 'wardend'));
  r = setup(['--uninstall']);
  check(r.code === 0 && /Already done by the uninstall that was interrupted/.test(r.out) && !existsSync(join(k, 'bin')), 'when they are gone, the uninstall is completed', r.out);

  // ---- folders with an apostrophe: every command that setup prints can be pasted
  newHome("o'neil's home");
  daemon({ sandbox: 'needs_admin', detail: 'Not available.' });
  const l = join(home, '.local', 'share', 'agentwarden'), source = join(root, "it's new");
  cpSync(src, source, { recursive: true });
  const says = (text, before) => text.split('\n').find(line => line.startsWith(before))?.slice(before.length).trim() ?? `echo "setup did not say: ${before}"; false`;
  r = setup(P, {}, source);
  const printed = r.out;
  check(r.code === 0 && await reaches(7912, join(l, 'data')), 'install', r.out);
  r = paste(`${says(printed, 'To start it when you log in:')} --no-browser`);
  check(r.code === 0 && existsSync(join(home, '.config', 'autostart', 'agentwarden.desktop')), 'the command for start at login', r.out);
  r = paste(printed.match(/open AgentWarden once \((.+ --stop), then --open\)/)?.[1] ?? 'false');
  check(r.code === 0 && /has stopped/.test(r.out) && !(await reaches(7912, join(l, 'data'))), 'the command that stops it', r.out);
  r = paste(`${says(r.out.replace(/^.*start it again:/m, 'start it again:'), 'start it again:')} --no-browser`);
  check(r.code === 0 && await reaches(7912, join(l, 'data')), 'the command that --stop prints', r.out);
  r = paste(`${says(printed, 'Open it again:')} --no-browser`);
  check(r.code === 0 && /^Dashboard: /m.test(r.out), 'the command that opens it', r.out);
  r = paste(`${says(printed, 'Remove it:')} --remove-data`);
  check(r.code === 0 && !existsSync(l) && !(await reaches(7912, join(l, 'data'))), 'the command that removes it', r.out);

  check(!existsSync(join(state, 'sudo')), 'sudo was never run');
} catch (e) {
  check(false, 'the test itself', e.stack);
} finally {
  if (stranger && stranger.exitCode === null) stranger.kill('SIGKILL');
  // Stop what is left of the stand-in daemons, by the process ids they wrote down.
  spawnSync(bash, ['-c', `for f in "$0"/*; do [ -f "$f" ] && kill -KILL "\${f##*/}" 2>/dev/null; done; true`, unix(join(state, 'ps'))], { windowsHide: true });
  try { rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { console.log(`left behind: ${root} (${e.code})`); }
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
