// End-to-end test of automatic updates, with real builds of two versions.
//
//   node tests/update-e2e.mjs <old dir> <old version> <new dir> <new version> <scratch dir> [port] [scenario,...]
//
// <old dir> and <new dir> each hold wardend.exe, warden-analyzer.exe, warden-bridge.exe and
// warden-mcp.exe of one version (see docs/features/updates.md, "Testing", for how to build
// the second version). Everything happens inside <scratch dir>:
//
//   home\AppData\Local\Programs\AgentWarden   a simulated installed copy (WARDEN_HOME = home)
//   data                                      the daemon's data folder (with update-test-mode)
//   releases                                  what tests/mock-release-server.mjs serves
//
// The test never touches the real install folder, the registry or GitHub. It starts its
// own daemon on the given port (default 7898) and stops, by process id, only programs that
// run from <scratch dir>.
//
// warden-guard.exe (the hook program) is built by another part. Unless <old dir> / <new dir>
// contain one, a copy of warden-bridge.exe stands in for it here: what is tested is that
// the file at that path can be started at every moment while it is being replaced.
//
// Scenarios: source, refusals, honest, update, mode-change, hands-off, rollback,
// stuck-rollback, helper-misuse, release-tool (needs warden-release.exe in <old dir>), and
// kill-<step> for every step at which a daemon or the update helper can be stopped half-way.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync, execFileSync } from 'node:child_process';

// ---- the hook-path prober (a second process, so it keeps going while the test waits) ----
if (process.argv[2] === '--probe') {
  const [exe, stopFile, outFile] = process.argv.slice(3);
  let runs = 0, runFailures = 0, looks = 0, missing = 0;
  const firstErrors = [];
  while (!fs.existsSync(stopFile)) {
    for (let i = 0; i < 2000; i++) { looks++; if (!fs.existsSync(exe)) missing++; }
    const r = spawnSync(exe, [], { windowsHide: true, stdio: 'ignore', timeout: 20000 });
    runs++;
    if (r.error) { runFailures++; if (firstErrors.length < 5) firstErrors.push(String(r.error.code || r.error.message)); }
  }
  fs.writeFileSync(outFile, JSON.stringify({ runs, runFailures, looks, missing, firstErrors }));
  process.exit(0);
}

const [oldDirArg, oldVer, newDirArg, newVer, scratchArg, portArg, onlyArg] = process.argv.slice(2);
if (!oldDirArg || !oldVer || !newDirArg || !newVer || !scratchArg) {
  console.error('usage: node tests/update-e2e.mjs <old dir> <old version> <new dir> <new version> <scratch dir> [port] [scenario,...]');
  process.exit(2);
}
// Windows form (backslashes): running programs are recognised by this path.
const [oldDir, newDir, scratch] = [oldDirArg, newDirArg, scratchArg].map(p => path.resolve(p));
const PORT = Number(portArg || 7898);
const only = onlyArg ? onlyArg.split(',') : null;
const REPO = path.resolve(import.meta.dirname, '..');
const HOME = path.join(scratch, 'home');
const INSTALL = path.join(HOME, 'AppData', 'Local', 'Programs', 'AgentWarden');
const UPD = path.join(INSTALL, 'update');
const DATA = path.join(scratch, 'data');
const RELEASES = path.join(scratch, 'releases');
const MOCK_LOG = path.join(scratch, 'mock.log');
const base = `http://127.0.0.1:${PORT}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));

let failures = 0, passes = 0;
function check(cond, what, extra) {
  if (cond) { passes++; console.log('  ok   ' + what); }
  else { failures++; console.log('  FAIL ' + what + (extra !== undefined ? ' :: ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 700) : '')); }
  return !!cond;
}
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  for (;;) {
    let v; try { v = await fn(); } catch { v = null; }
    if (v) return v;
    if (Date.now() > end) { check(false, 'waited ' + ms / 1000 + ' s for: ' + what); return null; }
    await sleep(250);
  }
}

// ---- files of the two versions ----
const shaCache = new Map();
function sha(file) {
  const st = fs.statSync(file), key = file + '|' + st.size + '|' + st.mtimeMs;
  if (!shaCache.has(key)) shaCache.set(key, crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'));
  return shaCache.get(key);
}
const PROGRAMS = ['wardend.exe', 'warden-analyzer.exe', 'warden-bridge.exe', 'warden-mcp.exe'];
// The reference agent's scripts: the new version's differ by one comment line.
const agentNew = path.join(scratch, 'agent-new');
fs.mkdirSync(agentNew, { recursive: true });
for (const f of ['agent.mjs', 'lab-probe.js']) fs.writeFileSync(path.join(agentNew, f), fs.readFileSync(path.join(REPO, 'agent', f), 'utf8') + `\n// ${newVer}\n`);
function filesOf(dir, agentDir) {
  const m = {};
  for (const p of PROGRAMS) m[p] = path.join(dir, p);
  const guard = path.join(dir, 'warden-guard.exe');
  m['warden-guard.exe'] = fs.existsSync(guard) ? guard : path.join(dir, 'warden-bridge.exe');
  m['agent/agent.mjs'] = path.join(agentDir, 'agent.mjs');
  m['agent/lab-probe.js'] = path.join(agentDir, 'lab-probe.js');
  return m;
}
const OLD = filesOf(oldDir, path.join(REPO, 'agent'));
const NEW = filesOf(newDir, agentNew);
for (const f of [...Object.values(OLD), ...Object.values(NEW)]) if (!fs.existsSync(f)) { console.error('missing ' + f); process.exit(2); }

const installedSha = p => { try { return sha(path.join(INSTALL, ...p.split('/'))); } catch { return null; } };
// Which of the given files are installed exactly as in `files`.
const matching = files => Object.keys(files).filter(p => installedSha(p) === sha(files[p]));
const isInstalled = files => matching(files).length === Object.keys(files).length;

// ---- releases and their signatures ----
const SIGN_CONTEXT = Buffer.from('agentwarden release manifest v1\n');
const publisher = crypto.generateKeyPairSync('ed25519');
const stranger = crypto.generateKeyPairSync('ed25519');
const PUBLIC_HEX = publisher.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
const signature = (bytes, key) => crypto.sign(null, Buffer.concat([SIGN_CONTEXT, bytes]), key).toString('hex');

// Writes releases\<name>. o.edit(manifest) changes the manifest before it is signed,
// o.afterSign(bytes) after; o.sign === false leaves the signature out; o.key signs with another key.
function makeRelease(name, version, files, o = {}) {
  const dir = path.join(RELEASES, name);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const list = [];
  for (const [p, src] of Object.entries(files)) {
    fs.copyFileSync(src, path.join(dir, p.split('/').pop()));
    list.push({ path: p, size: fs.statSync(src).size, sha256: sha(src) });
  }
  const manifest = { format: 1, product: 'agentwarden', version, min_version: o.minVersion || '0.0.0', files: list };
  if (o.edit) o.edit(manifest);
  let bytes = Buffer.from(JSON.stringify(manifest, null, 2));
  if (o.sign !== false) fs.writeFileSync(path.join(dir, 'agentwarden-manifest.sig'), signature(bytes, o.key || publisher.privateKey) + '\n');
  if (o.afterSign) bytes = o.afterSign(bytes);
  fs.writeFileSync(path.join(dir, 'agentwarden-manifest.json'), bytes);
  return name;
}

// ---- the mock release server ----
let mockProc, mockBase;
async function startMock() {
  fs.mkdirSync(RELEASES, { recursive: true });
  fs.writeFileSync(MOCK_LOG, '');
  mockProc = spawn(process.execPath, [path.join(REPO, 'tests', 'mock-release-server.mjs'), RELEASES, MOCK_LOG], { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] });
  const port = await new Promise((resolve, reject) => {
    mockProc.stdout.on('data', d => { const m = /listening (\d+)/.exec(String(d)); if (m) resolve(Number(m[1])); });
    mockProc.on('exit', () => reject(new Error('the mock release server stopped')));
  });
  mockBase = `http://127.0.0.1:${port}`;
}
async function mock(settings) {
  const r = await fetch(mockBase + '/_control', { method: 'POST', body: JSON.stringify(settings) });
  if (r.status !== 200) throw new Error('mock control failed');
}
const mockRequests = () => fs.readFileSync(MOCK_LOG, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
// How often the content of a release file was fetched.
const fetched = file => mockRequests().filter(r => r.url.startsWith('/_blob/') && r.url.endsWith('/' + file)).length;

// ---- processes ----
// Programs running from the scratch folder: [{pid, exe}]. Chosen by their full path, never by name.
function running() {
  const script = `Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith('${scratch.replace(/'/g, "''")}', [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { "$($_.ProcessId)|$($_.ExecutablePath)" }`;
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true });
  return out.split(/\r?\n/).filter(Boolean).map(l => { const [pid, exe] = l.split('|'); return { pid: Number(pid), exe }; });
}
const DAEMON_EXE = path.join(INSTALL, 'wardend.exe');
const daemonPids = () => running().filter(p => p.exe.toLowerCase() === DAEMON_EXE.toLowerCase()).map(p => p.pid);
const alive = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };
function kill(pid) { try { process.kill(pid); } catch { /* already gone */ } }
async function stopAll() {
  for (let i = 0; i < 20; i++) {
    const list = running();
    if (!list.length) return;
    for (const p of list) kill(p.pid);
    await sleep(300);
  }
  check(false, 'programs from the scratch folder are still running', running());
}

// ---- the daemon ----
const tokenFile = path.join(DATA, 'secrets', 'api.token');
async function api(method, p, body, token) {
  let t = token;
  if (!t) { try { t = fs.readFileSync(tokenFile, 'utf8').trim(); } catch { return { status: 0, json: null }; } }
  const headers = { Authorization: 'Bearer ' + t };
  if (method !== 'GET') { headers['Content-Type'] = 'application/json'; headers['X-Warden'] = '1'; }
  try {
    const res = await fetch(base + p, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: res.status, json, text };
  } catch { return { status: 0, json: null }; }
}
const version = async () => (await api('GET', '/api/status')).json?.version;
const upd = async () => (await api('GET', '/api/update')).json;
const events = async () => (await api('GET', '/api/events?category=update&limit=500')).json || [];
const lastEvent = async action => (await events()).find(e => e.action === action);
const journal = () => { try { return JSON.parse(fs.readFileSync(path.join(UPD, 'journal.json'), 'utf8')); } catch { return null; } };

// Starts the daemon of the installed copy (or o.exe) the way a launcher would: hidden, detached.
async function startDaemon(o = {}) {
  const env = { ...process.env, WARDEN_HOME: HOME, WARDEN_UPDATE_TEST_SOURCE: mockBase, WARDEN_UPDATE_TEST_KEY: o.key || PUBLIC_HEX };
  delete env.WARDEN_UPDATE_TEST_PAUSE;
  if (o.pause) env.WARDEN_UPDATE_TEST_PAUSE = o.pause;
  const out = fs.openSync(path.join(scratch, 'daemon.log'), 'a');
  const child = spawn(o.exe || DAEMON_EXE, ['--data', DATA, '--port', String(PORT), ...(o.analyzer ? [] : ['--no-analyzer'])], { cwd: scratch, env, detached: true, windowsHide: true, stdio: ['ignore', out, out] });
  child.unref();
  fs.closeSync(out);
  if (o.wait !== false) await waitFor(version, 30000, 'the daemon answers');
  return child.pid;
}
// Stops the daemon the way a crash or a shutdown does, and waits until it is gone.
async function stopDaemon() {
  const pids = daemonPids();
  for (const pid of pids) kill(pid);
  await waitFor(() => pids.every(pid => !alive(pid)) && daemonPids().length === 0, 15000, 'the daemon is gone');
  // The token file of a daemon that is gone answers nothing: wait for the next one's.
  fs.rmSync(tokenFile, { force: true });
}

// A clean installed copy of the old version and an empty data folder.
async function fresh(o = {}) {
  await stopAll();
  fs.rmSync(HOME, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  fs.rmSync(DATA, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  fs.mkdirSync(path.join(INSTALL, 'agent'), { recursive: true });
  for (const [p, src] of Object.entries(OLD)) fs.copyFileSync(src, path.join(INSTALL, ...p.split('/')));
  fs.mkdirSync(DATA, { recursive: true });
  if (o.testSwitch !== false) fs.writeFileSync(path.join(DATA, 'update-test-mode'), '');
  await mock({ latest: null });
}

// Waits for a pause marker; returns the process id written into it.
async function paused(step, ms = 120000) {
  const f = path.join(UPD, 'paused-' + step);
  await waitFor(() => fs.existsSync(f) && fs.readFileSync(f, 'utf8').length > 0, ms, 'the step "' + step + '" is reached');
  return Number(fs.readFileSync(f, 'utf8'));
}
const unpause = step => fs.rmSync(path.join(UPD, 'paused-' + step), { force: true });

async function expectUpdated(confirmedBy) {
  await waitFor(async () => (await version()) === newVer && !journal() && (await lastEvent('update.installed')), 120000, 'version ' + newVer + ' answers and the update is recorded');
  check(await version() === newVer, 'the daemon that answers is version ' + newVer);
  check(isInstalled(NEW), 'every installed file is the new version', matching(NEW));
  check(!journal(), 'no update journal is left');
  check(!fs.existsSync(path.join(UPD, 'staging')), 'the downloads are cleaned up');
  check(fs.existsSync(path.join(UPD, 'previous', oldVer, 'wardend.exe')) && sha(path.join(UPD, 'previous', oldVer, 'wardend.exe')) === sha(OLD['wardend.exe']), 'the previous version is kept');
  const ev = await lastEvent('update.installed');
  check(ev && ev.details.from === oldVer && ev.details.to === newVer, 'update.installed says from ' + oldVer + ' to ' + newVer, ev && ev.details);
  if (confirmedBy) check(ev && confirmedBy.test(ev.details.confirmed_by), 'confirmed by ' + confirmedBy, ev && ev.details.confirmed_by);
  check(ev && /updated itself from version/.test(ev.summary || ''), 'the event has a plain sentence', ev && ev.summary);
  const u = await upd();
  check(u && u.state === 'up_to_date' && u.current === newVer, 'the update card says up to date on ' + newVer, u);
  const v = (await api('GET', '/api/audit/verify')).json;
  check(v && v.ok === true, 'the audit chain is intact across the restart', v);
  check(daemonPids().length === 1, 'exactly one daemon is running', running());
}

async function expectRolledBack(reason) {
  await waitFor(async () => (await version()) === oldVer && !journal() && (await lastEvent('update.rolled_back')), 150000, 'version ' + oldVer + ' answers again and the rollback is recorded');
  check(await version() === oldVer, 'the daemon that answers is version ' + oldVer + ' again');
  check(isInstalled(OLD), 'every installed file is the old version again', matching(OLD));
  check(!journal(), 'no update journal is left');
  const ev = await lastEvent('update.rolled_back');
  check(ev && ev.severity === 'medium' && ev.details.from === oldVer, 'update.rolled_back is recorded (medium severity)', ev);
  if (reason) check(ev && reason.test(ev.details.reason), 'the reason is ' + reason, ev && ev.details.reason);
  const u = await upd();
  check(u && u.state === 'failed' && /went back to version/.test(u.message), 'the update card says it went back', u);
  check(daemonPids().length === 1, 'exactly one daemon is running', running());
}

// ---------------------------------------------------------------------------- scenarios
const scenarios = {};

scenarios.source = async () => {
  // A copy outside the install folder, with the test source and key offered: it must not use them.
  await fresh();
  const copy = path.join(scratch, 'source-copy');
  fs.rmSync(copy, { recursive: true, force: true });
  fs.mkdirSync(copy, { recursive: true });
  for (const p of PROGRAMS) fs.copyFileSync(OLD[p], path.join(copy, p));
  await mock({ latest: makeRelease('good', newVer, NEW) });
  const before = mockRequests().length;
  await startDaemon({ exe: path.join(copy, 'wardend.exe') });
  let u = await upd();
  check(u && u.state === 'unsupported' && u.message === 'Updates: this copy was not installed by Setup, so it does not update itself. Update source code with git; for the ready-made package, download the new one.', 'a copy outside the install folder says that it does not update itself', u);
  check((await api('POST', '/api/update/check')).status === 409, '"Check now" is refused there');
  await sleep(3000);
  check(mockRequests().length === before, 'and it never asks the release server');
  await stopAll();

  // An installed copy whose data folder is not marked as a test daemon ignores the test key and source.
  await fresh({ testSwitch: false });
  await mock({ latest: 'good' });
  await startDaemon();
  u = await upd();
  check(u && u.state === 'unsupported' && /no publisher key/.test(u.message) && u.test_source === false, 'without the test switch the test key and source are ignored (no publisher key: unsupported)', u);
  await sleep(2000);
  check(mockRequests().length === before, 'and nothing is fetched from the test source');
  await stopAll();
};

scenarios.refusals = async () => {
  await fresh();
  const pid = await startDaemon();
  let u = await upd();
  check(u && u.state === 'up_to_date' && u.mode === 'auto' && u.current === oldVer && u.test_source === true, 'installed copy in test mode: updates work, mode auto', u);

  let r = await api('POST', '/api/update/check');
  check(r.status === 200 && r.json.state === 'up_to_date' && r.json.checked, 'no release published: up to date', r.json);

  const big = Buffer.alloc(300 * 1024, 0x20);
  const cases = [
    ['unsigned', 'unsigned', /not signed/, { latest: makeRelease('unsigned', newVer, NEW, { sign: false }) }],
    ['signed by somebody else', 'bad_signature', /not signed by AgentWarden's publisher/, { latest: makeRelease('stranger', newVer, NEW, { key: stranger.privateKey }) }],
    ['truncated file', 'size_mismatch', /smaller/, { latest: makeRelease('good', newVer, NEW), faults: { truncate: { 'warden-mcp.exe': 4096 } } }],
    ['manifest changed after signing', 'bad_signature', /publisher/, { latest: makeRelease('edited', newVer, NEW, { afterSign: b => Buffer.from(b.toString().replace('"min_version": "0.0.0"', '"min_version": "0.0.1"')) }) }],
    ['oversized file', 'size_mismatch', /larger/, { latest: 'good', faults: { pad: { 'warden-mcp.exe': 100000 } } }],
    ['changed file of the right size', 'hash_mismatch', /not the file the publisher signed/, { latest: 'good', faults: { flip: { 'warden-bridge.exe': 5000 } } }],
    ['oversized file sent without a length', 'size_mismatch', /larger/, { latest: 'good', faults: { pad_chunked: { 'warden-mcp.exe': 100000 } } }],
    ['renamed files (two programs swapped)', 'size_mismatch|hash_mismatch', /wardend\.exe|warden-analyzer\.exe/, { latest: 'good', faults: { swap: { 'wardend.exe': 'warden-analyzer.exe', 'warden-analyzer.exe': 'wardend.exe' } } }],
    ['file missing from the release', 'missing_file', /missing/, { latest: 'good', faults: { missing: ['warden-analyzer.exe'] } }],
    ['older version', 'older_version', /older than the installed version/, { latest: makeRelease('older', '0.0.9', OLD) }],
    ['mixed: the release tag and its file list are different versions', 'mixed_version', /contains the file list of version/, { latest: 'good', tag: 'v9.9.9' }],
    ['mixed: a file from another version', 'size_mismatch|hash_mismatch', /wardend\.exe/, { latest: makeRelease('mixed-file', newVer, NEW), faults: { swap: { 'wardend.exe': 'old-wardend.exe' } } }],
    ['path that escapes the install folder', 'path_not_allowed', /not one of AgentWarden's program files/, { latest: makeRelease('escape', newVer, NEW, { edit: m => m.files.push({ path: '../../evil.exe', size: 10, sha256: 'ab'.repeat(32) }) }) }],
    ['absolute path', 'path_not_allowed', /program files/, { latest: makeRelease('absolute', newVer, NEW, { edit: m => { m.files[1].path = path.join(scratch, 'evil.exe'); } }) }],
    ['download sent to another server', 'redirect_refused', /not GitHub/, { latest: 'good', faults: { redirect: { 'warden-bridge.exe': 'http://127.0.0.1:9/elsewhere.exe' } } }],
    ['file list far too large', 'too_large', /larger than it can be/, { latest: makeRelease('huge', newVer, NEW, { afterSign: b => Buffer.concat([b, big]) }) }],
    ['a different product', 'wrong_product', /different program/, { latest: makeRelease('other-product', newVer, NEW, { edit: m => { m.product = 'something-else'; } }) }],
  ];
  // What "mixed-file" serves as wardend.exe: the old version's daemon.
  fs.copyFileSync(OLD['wardend.exe'], path.join(RELEASES, 'mixed-file', 'old-wardend.exe'));

  for (const [name, code, reason, settings] of cases) {
    const before = JSON.stringify((await upd()).refused);
    await mock(settings);
    r = await api('POST', '/api/update/check');
    const got = await waitFor(async () => { const x = await upd(); return x && x.refused && JSON.stringify(x.refused) !== before && x.state === 'up_to_date' ? x : null; }, 60000, 'refused: ' + name);
    if (!got) { console.log('       state: ' + JSON.stringify(await upd())); continue; }
    check(new RegExp('^(' + code + ')$').test(got.refused.code) && reason.test(got.refused.reason), `refused: ${name} (${got.refused.code}: ${got.refused.reason})`, got.refused);
    check(got.latest === null && got.state === 'up_to_date', '  it is not offered as the latest version', got);
    const ev = await lastEvent('update.refused');
    check(ev && ev.severity === 'high' && ev.result === 'blocked' && ev.details.reason === got.refused.reason && /refused an update/.test(ev.summary), '  recorded as update.refused, high severity', ev);
    check(isInstalled(OLD) && !journal() && !fs.existsSync(path.join(UPD, 'staging', newVer)), '  nothing was installed and nothing is left in staging', matching(OLD));
  }
  check(!fs.existsSync(path.join(scratch, 'evil.exe')) && !fs.existsSync(path.join(HOME, 'AppData', 'Local', 'evil.exe')) && !fs.existsSync(path.join(INSTALL, 'evil.exe')), 'no file was written outside the program files');
  check(alive(pid) && (await version()) === oldVer, 'the same daemon is still running, on version ' + oldVer);

  // The same release offered again is refused again but recorded once.
  const n = (await events()).filter(e => e.action === 'update.refused').length;
  await api('POST', '/api/update/check');
  await sleep(1500);
  check((await events()).filter(e => e.action === 'update.refused').length === n, 'the same refused release is recorded once, not at every check');

  // The same version, correctly signed: nothing to do, and not a refusal.
  await mock({ latest: makeRelease('same', oldVer, OLD) });
  r = await api('POST', '/api/update/check');
  check(r.json.state === 'up_to_date' && (await events()).filter(e => e.action === 'update.refused').length === n, 'the same version again: up to date, not installed, not an alarm', r.json);

  // A newer version that needs a newer base than this copy.
  await mock({ latest: makeRelease('needs-newer', '9.0.0', NEW, { minVersion: '8.0.0' }) });
  r = await api('POST', '/api/update/check');
  check(r.json.state === 'failed' && /needs at least version 8\.0\.0/.test(r.json.message), 'a version this copy is too old for is not installed, and says what to do', r.json);
  check(isInstalled(OLD), '  nothing was installed');

  // What the release server learned about this PC: nothing.
  const reqs = mockRequests();
  const headerNames = [...new Set(reqs.flatMap(q => Object.keys(q.headers)))].sort();
  check(reqs.length > 30 && headerNames.join(',') === 'accept,host,user-agent', 'requests carry only accept, host and user-agent', headerNames);
  check(reqs.every(q => q.headers['user-agent'] === 'AgentWarden-Updater' && q.method === 'GET' && !q.url.includes('?')), 'the same generic User-Agent every time, no query strings', [...new Set(reqs.map(q => q.headers['user-agent']))]);
  check(!reqs.some(q => JSON.stringify(q).includes(oldVer) && !q.url.includes('/v' + oldVer + '/')), 'the installed version is never sent');

  // Who may change the settings.
  const analyzer = fs.readFileSync(path.join(DATA, 'secrets', 'analyzer.token'), 'utf8').trim();
  check((await api('PUT', '/api/update/config', { mode: 'off' }, analyzer)).status === 403, 'the analyzer token cannot change update settings');
  check((await api('PUT', '/api/update/config', { mode: 'sometimes' })).status === 400, 'an unknown mode is refused');
  await stopAll();
};

// What the card says when it does not know, and what is recorded when a bad release comes back.
scenarios.honest = async () => {
  await fresh();
  await mock({ down: true });
  await startDaemon();
  let r = await api('POST', '/api/update/check');
  check(r.json.state === 'up_to_date' && r.json.checked === null && /does not know yet/.test(r.json.message) && /could not look for updates/.test(r.json.error || ''),
    'the update server does not work: the card does not claim "up to date", and "last looked" stays empty', r.json);

  // The newest release exists but has no file list: that is not "up to date" either.
  await mock({ latest: makeRelease('good', newVer, NEW), faults: { missing: ['agentwarden-manifest.json'] } });
  r = await api('POST', '/api/update/check');
  check(/no signed file list/.test(r.json.error || '') && r.json.message !== 'AgentWarden is up to date.' && !r.json.refused, 'a newest release without a file list is reported, not taken for "up to date"', r.json);

  // A bad release, then a good look, then the same bad release again: recorded twice.
  const refusals = async () => (await events()).filter(e => e.action === 'update.refused').length;
  await mock({ latest: makeRelease('stranger', newVer, NEW, { key: stranger.privateKey }) });
  await api('POST', '/api/update/check');
  const first = (await upd()).refused;
  check(first && first.code === 'bad_signature' && await refusals() === 1, 'a release signed by somebody else is refused and recorded', first);
  await api('POST', '/api/update/check');
  check(await refusals() === 1, 'the same bad release at the next look is not recorded again');
  await mock({ latest: makeRelease('same', oldVer, OLD) });
  r = await api('POST', '/api/update/check');
  check(r.json.state === 'up_to_date' && r.json.message === 'AgentWarden is up to date.' && r.json.checked, 'a good look in between: up to date', r.json);
  await sleep(1100);
  await mock({ latest: 'stranger' });
  await api('POST', '/api/update/check');
  const second = (await upd()).refused;
  check(await refusals() === 2 && second && second.at !== first.at, 'the bad release comes back: recorded again, with the new time', second);

  // A version this copy is too old for: no button that can only fail, also after a restart.
  await mock({ latest: makeRelease('needs-newer', '9.0.0', NEW, { minVersion: '8.0.0' }) });
  r = await api('POST', '/api/update/check');
  check(r.json.state === 'failed' && r.json.can_install === false && /setup again/.test(r.json.message), 'too old for the newest version: the card says to run setup and offers no "Try again"', r.json);
  await stopDaemon();
  await mock({ down: true });
  await startDaemon();
  let u = await upd();
  check(u.state === 'failed' && u.can_install === false && /setup again/.test(u.message), '  and it still says so after a restart', u);

  // A newer version that is known is still shown after a restart, before the next look.
  await mock({ latest: makeRelease('good', newVer, NEW) });
  await api('PUT', '/api/update/config', { mode: 'notify' });
  r = await api('POST', '/api/update/check');
  check(r.json.state === 'available' && r.json.can_install === true, 'notify mode: a new version is available', r.json);
  await stopDaemon();
  await startDaemon();
  u = await upd();
  check(u.state === 'available' && u.latest === newVer && u.can_install === true && u.mode === 'notify', 'after a restart the card still shows the new version, not "up to date"', u);
  await stopAll();
};

scenarios.update = async () => {
  await fresh();
  await mock({ latest: makeRelease('good', newVer, NEW) });
  const pid = await startDaemon({ analyzer: true });
  const session = fs.readFileSync(tokenFile, 'utf8').trim();

  // "Tell me first": found, but nothing is downloaded until the click.
  let r = await api('PUT', '/api/update/config', { mode: 'notify' });
  check(r.status === 200 && r.json.mode === 'notify' && JSON.parse(fs.readFileSync(path.join(DATA, 'update.json'), 'utf8')).mode === 'notify', 'mode "notify" is saved in update.json');
  const before = fetched('wardend.exe');
  r = await api('POST', '/api/update/check');
  check(r.json.state === 'available' && r.json.latest === newVer && r.json.notes_url === `${mockBase}/releases/tag/v${newVer}`, 'notify mode: the new version is announced', r.json);
  await sleep(3000);
  check(fetched('wardend.exe') === before && (await upd()).state === 'available', '  and nothing is downloaded until the user asks');
  check((await lastEvent('update.available'))?.details.version === newVer, '  update.available is recorded');

  // Something is running: a real sandbox with a waiting agent.
  const sb = (await api('POST', '/api/sandboxes', { name: 'update e2e', agent: { kind: 'command', command: `"${process.execPath}" -e "setTimeout(()=>{},600000)"`, task: 'wait' } })).json;
  const started = sb && sb.id ? await api('POST', `/api/sandboxes/${sb.id}/start`, {}) : { status: 0 };
  const sandboxRuns = check(started.status === 200 && (await waitFor(async () => (await api('GET', `/api/sandboxes/${sb.id}`)).json?.status === 'running', 20000, 'the sandbox runs')), 'a sandbox is running', started.text);

  // The click, with the connection cut in the middle of a file: no alarm, tried again.
  await mock({ latest: 'good', faults: { cut: { 'warden-analyzer.exe': 50000 } } });
  r = await api('POST', '/api/update/install');
  const cut = await waitFor(async () => { const u = await upd(); return u && u.error ? u : null; }, 60000, 'the interrupted download is reported');
  check(cut && cut.state === 'available' && /interrupted/.test(cut.error) && !cut.refused, 'a connection cut during the download is an error to retry, not a refused release', cut);
  check(isInstalled(OLD), '  nothing was installed');
  // The background task looks every 15 s. It must not start the download again at once.
  const asked = mockRequests().length;
  await sleep(20000);
  check(mockRequests().length === asked && (await upd()).state === 'available', '  and it is not tried again right away (no request in 20 s)', mockRequests().length - asked);

  await mock({ latest: 'good' });
  r = await api('POST', '/api/update/install');
  const ready = await waitFor(async () => { const u = await upd(); return u && u.state === 'ready' ? u : null; }, 90000, 'the update is downloaded and verified');
  check(!!(await lastEvent('update.verified')), 'update.verified is recorded');
  if (sandboxRuns) {
    check(ready && ready.waiting_for === 'a running sandbox to finish' && /Waiting for a running sandbox to finish/.test(ready.message), 'ready, but waiting for the running sandbox', ready);
    await sleep(20000);
    check(alive(pid) && (await version()) === oldVer && (await upd()).state === 'ready' && isInstalled(OLD), 'after 20 s with the sandbox running nothing was switched');
  }

  // While the switch happens, another process starts the hook program over and over.
  const stopFile = path.join(scratch, 'probe.stop'), probeOut = path.join(scratch, 'probe.json');
  fs.rmSync(stopFile, { force: true }); fs.rmSync(probeOut, { force: true });
  const probe = spawn(process.execPath, [import.meta.filename, '--probe', path.join(INSTALL, 'warden-guard.exe'), stopFile, probeOut], { windowsHide: true, stdio: 'ignore' });
  await sleep(1500);
  if (sandboxRuns) await api('POST', `/api/sandboxes/${sb.id}/terminate`, {});
  else await api('POST', '/api/update/install');

  await expectUpdated(/update helper/);
  check(!alive(pid), 'the old daemon is gone');
  // An open dashboard page holds the sign-in of before the update: it must go on working.
  check((await api('GET', '/api/update', null, session)).status === 200, 'the dashboard\'s sign-in from before the update still works after it');
  fs.writeFileSync(stopFile, '');
  await waitFor(() => fs.existsSync(probeOut), 30000, 'the prober finishes');
  const p = JSON.parse(fs.readFileSync(probeOut, 'utf8'));
  check(p.runs > 20 && p.runFailures === 0 && p.missing === 0, `the hook program could be started at every moment (${p.runs} runs, ${p.looks} looks, ${p.runFailures} failed, ${p.missing} missing)`, p);
  probe.kill();

  // The new daemon runs with the same arguments: same data folder (the sandbox is still known), analyzer back.
  check((await api('GET', `/api/sandboxes/${sb?.id}`)).status === 200, 'the new daemon uses the same data folder');
  const analyzerBack = await waitFor(async () => (await api('GET', '/api/status')).json?.analyzer?.online === true, 45000, 'the new daemon\'s analyzer reports in');
  check(!!analyzerBack && running().filter(x => /warden-analyzer\.exe$/i.test(x.exe)).length === 1, 'the new daemon started its own analyzer, and only one is running', running());
  check((await upd()).mode === 'notify', 'the chosen mode survives the update');
  if (sb?.id) await api('DELETE', `/api/sandboxes/${sb.id}`);

  // Now on the new version: the old one, correctly signed, is a downgrade.
  await mock({ latest: makeRelease('old-signed', oldVer, OLD) });
  r = await api('POST', '/api/update/check');
  const u = await upd();
  check(u.refused && u.refused.code === 'older_version' && isInstalled(NEW), 'a correctly signed older version is refused: no downgrade', u);

  // Every other restart makes a new sign-in, as before.
  await stopDaemon();
  await startDaemon();
  check((await api('GET', '/api/update', null, session)).status === 401 && fs.readFileSync(tokenFile, 'utf8').trim() !== session, 'a restart that is not an update makes a new sign-in');
  await stopAll();
};

// The user changes their mind while the download runs.
scenarios['mode-change'] = async () => {
  for (const mode of ['off', 'notify']) {
    const { pid } = await pausedUpdate('downloaded-1', makeRelease('good', newVer, NEW));
    const r = await api('PUT', '/api/update/config', { mode });
    check(r.status === 200 && r.json.mode === mode, `during the download the user chooses "${mode}"`, r.json);
    unpause('downloaded-1');
    await waitFor(() => lastEvent('update.verified'), 90000, 'the download finishes');
    await sleep(20000);
    const u = await upd();
    check(alive(pid) && (await version()) === oldVer && isInstalled(OLD) && !journal(), `  the update is not installed against that choice (mode ${mode})`, u);
    check(u.mode === mode && u.state === (mode === 'off' ? 'off' : 'ready'), '  the card shows the choice', u);
    if (mode === 'notify') {
      check(/Install it when it suits you/.test(u.message), '  and waits for the click', u.message);
      await api('POST', '/api/update/install');
      await expectUpdated(/update helper/);
    }
    await stopAll();
  }
};

// Nobody clicks anything: "off" means no request at all, "install by itself" means just that.
scenarios['hands-off'] = async () => {
  await fresh();
  fs.writeFileSync(path.join(DATA, 'update.json'), JSON.stringify({ mode: 'off' }));
  await mock({ latest: makeRelease('good', newVer, NEW) });
  const before = mockRequests().length;
  const pid = await startDaemon();
  check((await upd()).state === 'off', 'updates are off');
  check((await api('POST', '/api/update/check')).status === 409 && (await api('POST', '/api/update/install')).status === 409, '"Check now" and "Install" are refused while updates are off');
  // The first look comes 20 to 120 seconds after start, and the background task wakes every 15 seconds.
  await sleep(140000);
  check(mockRequests().length === before && alive(pid) && isInstalled(OLD), 'off: no request to the release server in 140 s, nothing installed', mockRequests().length - before);

  // A setting file that is damaged must not turn into "install by itself".
  await stopDaemon();
  fs.writeFileSync(path.join(DATA, 'update.json'), '{"mode":"of');
  await startDaemon();
  let u = await upd();
  check(u.mode === 'notify' && /could not be read/.test(u.error || ''), 'a damaged update.json means "ask me first", and the card says so', u);

  // Turned on: found, downloaded, verified and installed without a single click.
  const r = await api('PUT', '/api/update/config', { mode: 'auto' });
  check(r.status === 200 && r.json.mode === 'auto' && !/could not be read/.test(r.json.error || ''), 'the user chooses "install by itself"', r.json);
  await expectUpdated(/update helper/);
  check((await events()).some(e => e.action === 'update.checked' && e.details.result === 'available'), 'the look happened by itself');
  await stopAll();
};

scenarios.rollback = async () => {
  await fresh();
  // "0.1.5": correctly signed, but its wardend.exe is not a daemon (it is the MCP helper).
  await mock({ latest: makeRelease('broken', '0.1.5', { ...NEW, 'wardend.exe': NEW['warden-mcp.exe'] }) });
  const pid = await startDaemon();
  await api('POST', '/api/update/check');
  await waitFor(() => !alive(pid), 60000, 'the daemon hands over to the new version');
  await expectRolledBack(/stopped right after starting|did not answer/);
  check(fs.readFileSync(path.join(UPD, 'update.log'), 'utf8').includes('going back to version ' + oldVer), 'the helper wrote what it did to update.log');
  const back = daemonPids()[0];

  // Not tried again by itself.
  await api('POST', '/api/update/check');
  await sleep(20000);
  check(alive(back) && (await upd()).state === 'failed' && isInstalled(OLD), 'the version that failed is not installed again by itself');

  // "0.1.7": a real daemon, but of another version than the release says.
  await mock({ latest: makeRelease('mislabelled', '0.1.7', NEW) });
  await api('POST', '/api/update/check');
  await waitFor(() => !alive(back), 60000, 'the daemon hands over to the mislabelled version');
  await waitFor(async () => (await lastEvent('update.rolled_back'))?.details.to === '0.1.7', 150000, 'the mislabelled version is taken out again');
  await expectRolledBack(/reports version/);

  // A good release after two bad ones installs normally.
  await mock({ latest: makeRelease('good', newVer, NEW) });
  await api('POST', '/api/update/check');
  await expectUpdated(/update helper/);
  await stopAll();
};

// Going back gets stuck on one file (its kept copy is gone). The old daemon must run anyway.
scenarios['stuck-rollback'] = async () => {
  const { pausedPid } = await pausedUpdate('restore-1', makeRelease('broken', '0.1.5', { ...NEW, 'wardend.exe': NEW['warden-mcp.exe'] }), 240000);
  check(journal()?.phase === 'rolling_back' && installedSha('wardend.exe') === sha(OLD['wardend.exe']), 'the helper has put the old daemon back and is stopped before the other files');
  const todo = Object.keys(OLD).filter(p => p !== 'wardend.exe' && installedSha(p) !== sha(OLD[p]));
  const kept = path.join(UPD, 'previous', oldVer, ...todo[0].split('/'));
  fs.rmSync(kept);
  unpause('restore-1');
  await waitFor(() => !alive(pausedPid), 30000, 'the helper ends');
  const back = await waitFor(async () => (await version()) === oldVer, 30000, 'the old version answers although not every file could be put back');
  check(!!back && daemonPids().length === 1, 'the helper started the old daemon anyway', running());
  check(/not every file is back yet/.test(fs.readFileSync(path.join(UPD, 'update.log'), 'utf8')), '  and wrote to update.log that not every file is back');
  // The old daemon finishes going back itself, and was started with the same test pause.
  check(await paused('restore-1', 30000) === daemonPids()[0], 'the old daemon goes on putting files back');
  unpause('restore-1');
  const u = await waitFor(async () => { const x = await upd(); return x && x.state === 'failed' ? x : null; }, 30000, 'the card reports the failure');
  check(u && /could not put every file back/.test(u.message) && journal()?.phase === 'rolling_back', 'the card says that not every file is back, and the journal is kept for the next start', u);

  // The file is there again (here: restored by hand): the next start finishes going back.
  fs.copyFileSync(OLD[todo[0]], kept);
  await stopDaemon();
  await startDaemon();
  await expectRolledBack(/stopped right after starting|did not answer/);
  await stopAll();
};

// The installed program must not be usable to start or overwrite things elsewhere.
scenarios['helper-misuse'] = async () => {
  await fresh();
  const exe = path.join(INSTALL, 'wardend.exe');
  const helper = folder => spawnSync(exe, ['--finish-update', folder], { windowsHide: true, stdio: 'ignore', timeout: 120000, env: { ...process.env, WARDEN_HOME: HOME } });
  // Both the old and the new field names, so the journal reads the same for every version.
  const planted = (folder, j) => {
    fs.mkdirSync(path.join(folder, 'update'), { recursive: true });
    const data = path.join(folder, 'data');
    fs.writeFileSync(path.join(folder, 'update', 'journal.json'), JSON.stringify({ from: oldVer, to: newVer, files: [], helper_pid: null,
      daemon: { args: ['--made-up'], cwd: folder, data, port: 9, pid: 0, process: { pid: 0 } }, ...j }));
    return data;
  };

  // 1. A folder that is not this install, with a journal and something called wardend.exe.
  const foreign = path.join(scratch, 'foreign');
  fs.rmSync(foreign, { recursive: true, force: true });
  fs.mkdirSync(foreign, { recursive: true });
  fs.copyFileSync(OLD['warden-mcp.exe'], path.join(foreign, 'wardend.exe'));
  const data = planted(foreign, { phase: 'switched' });
  fs.mkdirSync(data, { recursive: true });
  let r = helper(foreign);
  // The helper opens <data>\wardend.log for the program it is about to start.
  check(r.status !== 0 && !fs.existsSync(path.join(data, 'wardend.log')), 'the installed program does not start what a made-up journal in another folder names', { status: r.status, started: fs.existsSync(path.join(data, 'wardend.log')) });
  check(JSON.parse(fs.readFileSync(path.join(foreign, 'update', 'journal.json'), 'utf8')).phase === 'switched' && fs.readdirSync(path.join(foreign, 'update')).length === 1, '  and leaves that folder alone', fs.readdirSync(path.join(foreign, 'update')));

  // 2. A journal whose file list points outside the folder.
  const trap = path.join(scratch, 'trap');
  fs.rmSync(trap, { recursive: true, force: true });
  const outside = path.join(scratch, 'outside-the-folder.txt');
  fs.writeFileSync(outside, 'mine');
  const evil = Buffer.from('replaced');
  planted(trap, { phase: 'rolling_back', files: [{ path: '../outside-the-folder.txt', old: crypto.createHash('sha256').update(evil).digest('hex'), new: 'ab'.repeat(32) }] });
  fs.mkdirSync(path.join(trap, 'update', 'previous'), { recursive: true });
  fs.writeFileSync(path.join(trap, 'update', 'previous', 'outside-the-folder.txt'), evil);
  r = helper(trap);
  check(r.status !== 0 && fs.readFileSync(outside, 'utf8') === 'mine', 'a journal that points outside the program files is not followed', { status: r.status, content: fs.readFileSync(outside, 'utf8') });
  await stopAll();
};

// Starts an update with a pause at `step`, and returns once that step is reached.
async function pausedUpdate(step, release, ms) {
  await fresh();
  await mock({ latest: release });
  const pid = await startDaemon({ pause: step });
  await api('POST', '/api/update/check');
  const pausedPid = await paused(step, ms);
  return { pid, pausedPid };
}

scenarios['kill-download'] = async () => {
  const { pid, pausedPid } = await pausedUpdate('downloaded-1', makeRelease('good', newVer, NEW));
  check(pausedPid === pid && (await upd()).state === 'downloading', 'stopped in the middle of the download');
  kill(pid);
  await waitFor(() => !alive(pid), 10000, 'the daemon is gone');
  const first = Object.keys(NEW)[0].split('/').pop();
  const before = fetched(first);
  await startDaemon();
  check((await version()) === oldVer && isInstalled(OLD), 'next start: still the old version, untouched');
  await api('POST', '/api/update/check');
  await expectUpdated(/update helper/);
  check(fetched(first) === before, 'the file that was already downloaded was not fetched again');
  await stopAll();
};

scenarios['kill-verified'] = async () => {
  const { pid } = await pausedUpdate('verified', makeRelease('good', newVer, NEW));
  check((await upd()).state === 'ready' && isInstalled(OLD), 'stopped after verifying, before switching');
  kill(pid);
  await waitFor(() => !alive(pid), 10000, 'the daemon is gone');
  const before = mockRequests().filter(r => r.url.startsWith('/_blob/') && r.url.endsWith('.exe')).length;
  await startDaemon();
  check((await version()) === oldVer, 'next start: still the old version');
  await api('POST', '/api/update/check');
  await expectUpdated(/update helper/);
  check(mockRequests().filter(r => r.url.startsWith('/_blob/') && r.url.endsWith('.exe')).length === before, 'the verified downloads were used, nothing was fetched twice');
  await stopAll();
};

scenarios['kill-switch-first'] = async () => {
  const { pid } = await pausedUpdate('switch-1', makeRelease('good', newVer, NEW));
  const n = matching(NEW).length;
  check(n === 1 && journal()?.phase === 'switching' && installedSha('wardend.exe') === sha(OLD['wardend.exe']), 'stopped after the first file was switched: one new file, the daemon still old', matching(NEW));
  kill(pid);
  await waitFor(() => !alive(pid), 10000, 'the daemon is gone');
  await startDaemon();
  check((await version()) === oldVer && isInstalled(OLD) && !journal(), 'next start: the old daemon undid the half-done switch', matching(OLD));
  await api('POST', '/api/update/check');
  await expectUpdated(/update helper/);
  await stopAll();
};

scenarios['kill-switch-last'] = async () => {
  const { pid } = await pausedUpdate('switch-' + Object.keys(NEW).length, makeRelease('good', newVer, NEW));
  check(isInstalled(NEW) && journal()?.phase === 'switching', 'stopped after the last file was switched, before the hand-over');
  kill(pid);
  await waitFor(() => !alive(pid), 10000, 'the daemon is gone');
  await startDaemon();
  await expectUpdated(/itself, after the update was interrupted/);
  await stopAll();
};

scenarios['kill-handover'] = async () => {
  const { pid } = await pausedUpdate('switched', makeRelease('good', newVer, NEW));
  check(isInstalled(NEW) && journal()?.phase === 'switched', 'stopped after switching, before the helper was started');
  kill(pid);
  await waitFor(() => !alive(pid), 10000, 'the daemon is gone');
  await startDaemon();
  check((await version()) === newVer && journal()?.phase === 'switched', 'next start: the new version runs and waits for a verdict');
  await expectUpdated(/itself, because the update helper was stopped/);
  await stopAll();
};

scenarios['kill-helper-before-start'] = async () => {
  const { pid, pausedPid } = await pausedUpdate('helper-start', makeRelease('good', newVer, NEW));
  check(pausedPid !== pid && !alive(pid) && journal()?.phase === 'starting' && journal()?.helper?.pid === pausedPid, 'the old daemon is gone; the helper is stopped before it starts the new one');
  kill(pausedPid);
  await waitFor(() => !alive(pausedPid), 10000, 'the helper is gone');
  check(daemonPids().length === 0, 'nothing is running');
  await startDaemon();
  await expectUpdated(/itself, because the update helper was stopped/);
  await stopAll();
};

scenarios['kill-helper-during-check'] = async () => {
  const { pausedPid } = await pausedUpdate('helper-wait', makeRelease('good', newVer, NEW));
  await waitFor(async () => (await version()) === newVer, 30000, 'the new daemon answers');
  check(journal()?.phase === 'starting', 'the helper is stopped while it checks the new daemon');
  kill(pausedPid);
  await expectUpdated(/itself, because the update helper was stopped/);
  await stopAll();
};

scenarios['kill-new-daemon-during-check'] = async () => {
  const { pid, pausedPid } = await pausedUpdate('helper-wait', makeRelease('good', newVer, NEW));
  await waitFor(async () => (await version()) === newVer, 30000, 'the new daemon answers');
  const started = daemonPids();
  check(started.length === 1 && started[0] !== pid, 'the new daemon is running, started by the helper', started);
  kill(started[0]);
  await waitFor(() => !alive(started[0]), 10000, 'the new daemon is gone');
  unpause('helper-wait');
  await expectRolledBack(/stopped right after starting/);
  check(alive(pausedPid) === false, 'the helper has finished');
  await stopAll();
};

scenarios['kill-rollback'] = async () => {
  // The broken release again; the helper is stopped after it put the daemon back, before the rest.
  const { pausedPid } = await pausedUpdate('restore-1', makeRelease('broken', '0.1.5', { ...NEW, 'wardend.exe': NEW['warden-mcp.exe'] }), 180000);
  const old = matching(OLD);
  check(journal()?.phase === 'rolling_back' && old.includes('wardend.exe') && old.length < Object.keys(OLD).length, 'the helper is stopped half-way through going back: the daemon is old again, other files are not yet', old);
  kill(pausedPid);
  await waitFor(() => !alive(pausedPid), 10000, 'the helper is gone');
  await startDaemon();
  await expectRolledBack(/stopped right after starting|did not answer/);
  await stopAll();
};

scenarios['kill-rollback-start'] = async () => {
  // The mislabelled release; the helper is stopped right after deciding to go back.
  const { pausedPid } = await pausedUpdate('restore-0', makeRelease('mislabelled', '0.1.7', NEW), 180000);
  check(journal()?.phase === 'rolling_back' && isInstalled(NEW), 'the helper is stopped before it put anything back');
  kill(pausedPid);
  await waitFor(() => !alive(pausedPid), 10000, 'the helper is gone');
  check(daemonPids().length === 0, 'nothing is running');
  // Whoever starts the daemon next starts the mislabelled one: it must take itself out.
  await startDaemon({ wait: false });
  await expectRolledBack(/reports version|not 0\.1\.7/);
  await stopAll();
};

// A release made the way Release.ps1 makes it: the list written and signed by warden-release,
// with a publisher key that exists only in the scratch folder.
scenarios['release-tool'] = async () => {
  const tool = path.join(oldDir, 'warden-release.exe');
  if (!fs.existsSync(tool)) return console.log('  skipped: no warden-release.exe in ' + oldDir);
  const run = (...args) => execFileSync(tool, args, { encoding: 'utf8', windowsHide: true });
  const keyFile = path.join(scratch, 'publisher', 'publisher.key');
  fs.rmSync(path.dirname(keyFile), { recursive: true, force: true });
  fs.mkdirSync(path.dirname(keyFile), { recursive: true });
  const made = run('new-key', '--key-file', keyFile);
  const publicKey = run('public-key', '--key-file', keyFile).trim();
  check(/^[0-9a-f]{64}$/.test(publicKey) && made.includes(publicKey), 'warden-release made a key pair and printed the public key');
  check(fs.statSync(keyFile).size > 64, 'the key file is a protected blob, not a bare 32-byte key', fs.statSync(keyFile).size);

  const dir = path.join(RELEASES, 'tool');
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(path.join(dir, 'agent'), { recursive: true });
  for (const [p, src] of Object.entries(NEW)) fs.copyFileSync(src, path.join(dir, ...p.split('/')));
  run('manifest', '--dir', dir, '--version', newVer);
  run('sign', '--key-file', keyFile, '--manifest', path.join(dir, 'agentwarden-manifest.json'));
  const ok = run('verify', '--manifest', path.join(dir, 'agentwarden-manifest.json'), '--signature', path.join(dir, 'agentwarden-manifest.sig'), '--public-key', publicKey, '--dir', dir);
  check(/^OK: version/.test(ok), 'warden-release verifies its own release', ok.trim());
  // A release's files are uploaded side by side, without folders.
  for (const f of ['agent.mjs', 'lab-probe.js']) fs.renameSync(path.join(dir, 'agent', f), path.join(dir, f));

  await fresh();
  await startDaemon();
  await mock({ latest: 'tool' });
  await api('POST', '/api/update/check');
  await waitFor(async () => (await upd()).refused?.code === 'bad_signature', 60000, 'a copy that does not know this publisher key refuses the release');
  check(await version() === oldVer && isInstalled(OLD), 'nothing was installed');

  await fresh();
  await startDaemon({ key: publicKey });
  await mock({ latest: 'tool' });
  await api('POST', '/api/update/check');
  await expectUpdated(/update helper/);
  await stopAll();

  // Release.ps1 never empties a folder that holds other things.
  const script = path.join(REPO, 'Release.ps1');
  const release = out => spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script, '-KeyFile', keyFile, '-From', oldDir, '-Out', out], { encoding: 'utf8', windowsHide: true });
  const out = path.join(scratch, 'release-out');
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(path.join(out, 'sub'), { recursive: true });
  fs.writeFileSync(path.join(out, 'notes.txt'), 'keep me');
  fs.writeFileSync(path.join(out, 'sub', 'more.txt'), 'me too');
  let ps = release(out);
  check(ps.status !== 0 && fs.existsSync(path.join(out, 'notes.txt')) && fs.existsSync(path.join(out, 'sub', 'more.txt')) && !fs.existsSync(path.join(out, 'wardend.exe')),
    'Release.ps1 -Out refuses a folder that holds other files, and leaves them alone', { status: ps.status, files: fs.readdirSync(out), err: (ps.stderr || '').slice(0, 300) });
  fs.rmSync(out, { recursive: true, force: true });
  ps = release(out);
  check(ps.status === 0 && /Nothing was published/.test(ps.stdout) && fs.existsSync(path.join(out, 'agentwarden-manifest.sig')), 'into a new folder it writes the release', (ps.stderr || ps.stdout).slice(-300));
  ps = release(out);
  check(ps.status === 0 && fs.existsSync(path.join(out, 'agentwarden-manifest.sig')), 'and an earlier run\'s output is replaced', (ps.stderr || ps.stdout).slice(-300));
};

// ---------------------------------------------------------------------------- run
fs.mkdirSync(scratch, { recursive: true });
await startMock();
console.log(`update e2e: ${oldVer} -> ${newVer}, daemon port ${PORT}, mock release server ${mockBase}, scratch ${scratch}`);
try {
  for (const [name, run] of Object.entries(scenarios)) {
    if (only && !only.includes(name)) continue;
    console.log('\n== ' + name);
    const t = Date.now();
    try { await run(); } catch (e) { check(false, 'scenario "' + name + '" threw', String(e && e.stack || e)); }
    await stopAll();
    console.log(`   (${((Date.now() - t) / 1000).toFixed(0)} s)`);
  }
} finally {
  await stopAll();
  mockProc.kill();
}
console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
