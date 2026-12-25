// Checks the download for Linux or macOS (packaging/package-unix.mjs) the way somebody uses it who
// has neither Rust nor the source code. .github/workflows/packages.yml attaches a download to a
// release only when this has passed.
//
//   node tests/package-unix-check.mjs <AgentWarden-...tar.gz> [--port N] [--older DIR] [--sudo-fix] [--keep]
//   node tests/package-unix-check.mjs <AgentWarden-...macos-arm64.tar.gz> --apple-chip
//
//   --port N      a free port (default 7985)
//   --older DIR   an older AgentWarden (its source code, or its unpacked download): it is installed
//                 first, with its own setup, and then updated with this download
//   --sudo-fix    where sandboxes need the one-time fix of an administrator, run the command that
//                 setup prints (GitHub's machines let sudo run without a password)
//   --keep        keep the test folder
//   --apple-chip  the package for Apple chips, on the Mac with an Intel chip that made it. Its
//                 programs cannot be started here. So: part 1, what can be read from the programs,
//                 and that setup refuses them here and says why. Nothing of parts 2 to 5
//
// 1. The file: the .sha256 fits, everything lies in one folder, nothing is missing, there is no
//    source code, and no file contains this computer's user name, home folder or source folder.
// 2. Update (--older): programs replaced, the sandbox and the settings made before still there.
// 3. Setup without cargo and rustc on PATH: an incomplete download is refused with the missing file
//    named; it builds nothing; the dashboard answers; the built-in agent's package loads; an agent
//    runs in a sandbox and cannot read the person's file; a second setup changes nothing.
// 4. Stop, and start again: the sandbox is still there.
// 5. Remove: the data stays, and a new install finds it; with --remove-data nothing is left.
//
// Everything happens in one new folder in the temp folder, which is the home folder of all programs
// started here. Nothing starts at login. Not covered: a desktop, and what macOS shows in a window.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';

const args = process.argv.slice(2);
const option = k => { const i = args.indexOf(`--${k}`); return i < 0 ? null : args.splice(i, 2)[1]; };
const flag = k => { const i = args.indexOf(`--${k}`); return i >= 0 && !!args.splice(i, 1); };
const port = Number(option('port') || 7985), olderArg = option('older'), sudoFix = flag('sudo-fix'), keep = flag('keep'), foreign = flag('apple-chip');
if (args.length !== 1 || !port || port === 7878) { console.error('usage: node tests/package-unix-check.mjs <AgentWarden-...tar.gz> [--port N] [--older DIR] [--sudo-fix] [--keep]'); process.exit(2); }
const file = path.resolve(args[0]), older = olderArg && path.resolve(olderArg), mac = process.platform === 'darwin';

let failures = 0;
const check = (ok, what, extra) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) { failures++; if (extra !== undefined) console.log(String(typeof extra === 'string' ? extra : JSON.stringify(extra, null, 1)).slice(0, 4000).replace(/^/gm, '     ')); } return ok; };
const need = (ok, what, extra) => { if (!check(ok, what, extra)) throw new Error('cannot go on'); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));

// A space in the name, as in macOS's own folders.
const work = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'aw package check ')));
const home = path.join(work, 'home');
fs.mkdirSync(home, { mode: 0o700 });
const root = mac ? path.join(home, 'Library', 'Application Support', 'AgentWarden') : path.join(home, '.local', 'share', 'agentwarden');
const bin = path.join(root, 'bin'), data = path.join(root, 'data');
fs.writeFileSync(path.join(home, 'my-notes.txt'), 'the person\'s own notes');

// This computer as somebody has it who does not write programs: no cargo and no rustc.
const base = {};
for (const [k, v] of Object.entries(process.env)) if (!/^(warden_|anthropic_|cargo|rust|xdg_(data|config|cache|state)_home$)/i.test(k)) base[k] = v;
Object.assign(base, { HOME: home, WARDEN_HOME: home });
const hasRust = d => ['cargo', 'rustc', 'rustup'].some(p => fs.existsSync(path.join(d, p)));
const env = { ...base, PATH: process.env.PATH.split(':').filter(d => d && !hasRust(d)).join(':') };
const run = (exe, a, opt = {}) => { const r = spawnSync(exe, a, { env, encoding: 'utf8', input: '', timeout: 1200000, maxBuffer: 1 << 26, ...opt }); return { code: r.status, out: `${r.stdout || ''}${r.stderr || ''}${r.error ? `\n[${r.error.code}]` : ''}` }; };
const setup = (dir, a = [], e = env) => run(path.join(dir, 'setup.sh'), a, { cwd: work, env: e });
const P = ['--port', String(port), '--no-browser'];
// What setup says where no program may make a sandbox: a sentence, an administrator's command, sometimes a note in brackets.
const FIX = /One-time fix, as administrator(?:, [^:\n]*)?:\s+([^]*?)(?=\n\(|$)/;

const answers = () => fetch(`http://127.0.0.1:${port}/`).then(() => true, () => false);
async function api(method, route, body) {
  const token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
  const r = await fetch(`http://127.0.0.1:${port}${route}`, { method, headers: { authorization: `Bearer ${token}`, 'x-warden': '1', 'content-type': 'application/json', connection: 'close' }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(60000) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, text, json };
}
const running = () => run('ps', ['-ww', '-U', String(process.getuid()), '-o', 'pid=', '-o', 'args=']).out.split('\n').filter(l => l.includes(`${work}/`));
const stamps = () => walk(bin).map(f => { const s = fs.statSync(f); return `${f} ${s.size} ${s.mtimeMs}`; }).join('\n');

/// An agent in a sandbox: it writes into its workspace, and tries to read the person's file.
async function sandbox(name) {
  const command = `echo hello > "$WARDEN_WORKSPACE/hello.txt"; if cat '${home}/my-notes.txt'; then echo "it could read the file"; else echo "it could not read the file"; fi > "$WARDEN_WORKSPACE/notes.txt" 2>&1`;
  const made = await api('POST', '/api/sandboxes', { name, agent: { kind: 'command', command, task: 'say hello' }, grants: [] });
  if (!check(made.status === 200 && !!made.json?.id, `a sandbox can be made ("${name}")`, made.text)) return null;
  const id = made.json.id, go = await api('POST', `/api/sandboxes/${id}/start`, {});
  let end = null;
  for (let i = 0; i < 60 && !['exited', 'stopped'].includes(end?.json?.status); i++) { await sleep(500); end = await api('GET', `/api/sandboxes/${id}`); }
  const found = walk(data).filter(f => /[\\/](hello|notes)\.txt$/.test(f) && f.includes(id));
  const text = n => { const f = found.find(f => f.endsWith(n)); return f ? fs.readFileSync(f, 'utf8') : `no ${n}`; };
  check(go.status === 200 && text('hello.txt') === 'hello\n', 'its agent runs and writes into its workspace', { go: go.text, end: end?.json?.status, found });
  check(/it could not read the file/.test(text('notes.txt')) && !/own notes/.test(text('notes.txt')), "and it cannot read the person's file", text('notes.txt'));
  return id;
}

let dir = null;
checks: try {
  // ---- 1. the file
  const name = path.basename(file);
  const [, version, system, cpu] = name.match(/^AgentWarden-(\d+\.\d+\.\d+)-(linux|macos)-(x64|arm64)\.tar\.gz$/) || [];
  need(!!version && system === (mac ? 'macos' : 'linux'), `its name says what it is: ${name}`);
  const packed = fs.readFileSync(file), sum = crypto.createHash('sha256').update(packed).digest('hex');
  need(fs.readFileSync(`${file}.sha256`, 'utf8') === `${sum}  ${name}\n`, 'the .sha256 file fits');
  const downloads = path.join(work, 'Downloads (1)');
  fs.mkdirSync(downloads);
  for (const f of [file, `${file}.sha256`]) fs.copyFileSync(f, path.join(downloads, path.basename(f)));
  const summed = run(mac ? 'shasum' : 'sha256sum', [...(mac ? ['-a', '256'] : []), '-c', `${name}.sha256`], { cwd: downloads });
  check(summed.code === 0, 'the command on the page confirms the sum', summed.out);

  // Every entry, read from the archive itself: tar would quietly put some things right.
  const tar = gunzipSync(packed), entries = [];
  for (let at = 0; at + 512 <= tar.length && tar[at];) {
    const text = (from, n) => tar.toString('utf8', at + from, at + from + n).split('\0')[0];
    const size = parseInt(text(124, 12), 8), prefix = text(345, 155);
    entries.push({ name: (prefix ? `${prefix}/` : '') + text(0, 100), mode: parseInt(text(100, 8), 8), uid: parseInt(text(108, 8), 8), type: text(156, 1), size });
    at += 512 + Math.ceil(size / 512) * 512;
  }
  const top = `AgentWarden-${version}`;
  const odd = entries.filter(e => !(e.name === `${top}/` || e.name.startsWith(`${top}/`)) || e.name.split('/').includes('..') || !['0', '5'].includes(e.type) || e.uid !== 0 || (e.mode & 0o022) || e.mode > 0o755);
  need(entries.length > 100 && odd.length === 0, `${entries.length} entries: plain files and folders, all in ${top}`, odd.slice(0, 10));
  need(run('tar', ['-xzf', name], { cwd: downloads }).code === 0, 'tar unpacks it');
  dir = path.join(downloads, top);
  const programs = ['wardend', 'warden-analyzer', 'warden-bridge', 'warden-guard', 'warden-mcp', 'warden-verify', ...(mac ? [] : ['warden-sandbox-init'])];
  const missing = ['setup.sh', 'README-FIRST.txt', 'LICENSE', 'THIRD-PARTY-LICENSES.txt', ...programs.map(p => `bin/${p}`), 'agent/agent.mjs', 'agent/lab-probe.js', 'agent/node_modules/@anthropic-ai/sdk/package.json', 'skills/agentwarden-safety/SKILL.md'].filter(f => !fs.existsSync(path.join(dir, f)));
  check(missing.length === 0, 'nothing is missing', missing);
  const tops = fs.readdirSync(dir).sort().join(' ');
  check(tops === 'LICENSE README-FIRST.txt THIRD-PARTY-LICENSES.txt agent bin setup.sh skills' && fs.readdirSync(path.join(dir, 'bin')).length === programs.length, 'and nothing else is in it (no source code)', tops);
  check([...programs.map(p => `bin/${p}`), 'setup.sh'].every(f => (fs.statSync(path.join(dir, f)).mode & 0o111) === 0o111), 'the programs and setup.sh may be started');
  const readme = fs.readFileSync(path.join(dir, 'README-FIRST.txt'), 'utf8');
  check(readme.startsWith(`AgentWarden ${version} for `) && !/@[A-Z]+@|^\[(linux|macos)\]/m.test(readme), 'README-FIRST.txt is filled in', readme.slice(0, 300));

  const secret = [os.homedir(), path.resolve(import.meta.dirname, '..'), os.hostname(), ...(process.env.CI ? [] : [os.userInfo().username])];
  const needles = [...new Set(secret.map(s => s.toLowerCase()))].filter(s => s.length >= 4).map(s => Buffer.from(s, 'utf8').toString('latin1'));
  const files = walk(dir), hits = files.filter(f => { const t = fs.readFileSync(f).toString('latin1').toLowerCase(); return needles.some(n => t.includes(n)); });
  check(hits.length === 0, `no private text in ${files.length} files`, hits);

  // ---- for Apple chips, on a Mac with an Intel chip: what can be known without starting anything
  if (foreign) {
    need(mac && process.arch === 'x64' && cpu === 'arm64', 'it is for Apple chips, and this Mac has an Intel chip');
    const all = (what, exe, a, good) => {
      const bad = programs.map(p => [p, run(exe, [...a, path.join(dir, 'bin', p)])]).filter(([, r]) => r.code !== 0 || !good(r.out)).map(([p, r]) => `${p}: ${r.out.trim().slice(0, 500)}`);
      check(bad.length === 0, what, bad);
    };
    all('every program is made for Apple chips, and for nothing else', 'lipo', ['-archs'], o => o.trim() === 'arm64');
    all('every program has a signature that fits it: an Apple chip starts nothing without one', 'codesign', ['--verify', '--strict'], () => true);
    all('they are made for macOS 11 and newer', 'otool', ['-l'], o => /cmd LC_BUILD_VERSION\s+cmdsize \d+\s+platform (1|MACOS)\s+minos 11\.0\s/.test(o));
    all('and need no library but those of macOS', 'otool', ['-L'], o => o.trim().split('\n').slice(1).every(l => /^\s+\/(usr\/lib|System\/Library)\//.test(l)));
    const sdk = run(process.execPath, ['--input-type=module', '-e', "const m = await import('@anthropic-ai/sdk'); console.log(typeof m.default)"], { cwd: path.join(dir, 'agent') });
    check(sdk.out.trim() === 'function', "the built-in agent's npm package loads", sdk.out);
    check(/nobody has started them on an Apple chip yet/.test(readme), 'README-FIRST.txt says that nobody has started its programs yet', readme.slice(0, 600));
    const here = setup(dir, P);
    check(here.code === 1 && /Nothing was changed\./.test(here.out) && /made for another processor; this computer has x86_64\./.test(here.out) && /macos-x64 for one with an Intel chip/.test(here.out) && !fs.existsSync(root), 'setup refuses it on this Mac, says which download fits, and writes nothing', here.out);
    console.log('     Not checked, because it needs an Apple chip: that the programs start, and with them setup,\n     the dashboard, an agent in a sandbox, stop and start, an update and removing it.');
    break checks;
  }
  check(!/nobody has started/.test(readme), 'README-FIRST.txt does not say that nobody has started its programs');

  // ---- 2. over an older version, which may need Rust for its own setup
  const noRust = run('/bin/sh', ['-c', 'command -v cargo rustc rustup']);
  need(noRust.out.trim() === '', 'from here on there is no cargo and no rustc on PATH', noRust.out);
  if (older) {
    const was = setup(older, P, { ...base, PATH: process.env.PATH, CARGO_HOME: process.env.CARGO_HOME || path.join(os.homedir(), '.cargo'), RUSTUP_HOME: process.env.RUSTUP_HOME || path.join(os.homedir(), '.rustup') });
    need(was.code === 0 && await answers(), `the older AgentWarden is installed (${was.out.match(/AgentWarden (\S+) is installed/)?.[1]})`, was.out.slice(-3000));
    const made = await api('POST', '/api/sandboxes', { name: 'made with the older one', agent: { kind: 'command', command: 'true', task: 'x' }, grants: [] });
    const lock = await api('POST', '/api/lockdown/start', {});
    const up = setup(dir, ['--no-browser']);
    need(up.code === 0 && up.out.includes(`AgentWarden ${version} is installed and running (port ${port})`) && /Stopping the AgentWarden that is running now/.test(up.out), 'the download updates it, on its port', up.out);
    check(programs.every(p => fs.readFileSync(path.join(bin, p)).equals(fs.readFileSync(path.join(dir, 'bin', p)))), 'every program is the one of the download');
    const strange = fs.readdirSync(bin).filter(f => ![...programs, 'agent', 'skills', 'setup.sh', 'install.conf'].includes(f) && !f.endsWith('.json'));
    check(strange.length === 0, 'nothing of the older version is left among them', strange);
    const boxes = await api('GET', '/api/sandboxes'), locked = await api('GET', '/api/lockdown');
    check(!!made.json?.id && (boxes.json || []).some(b => b.id === made.json.id), 'its sandbox is still there', { made: made.text, boxes: boxes.text });
    check(lock.status === 200 && locked.json?.on === true, 'and a lockdown is still on: an update switches nothing off', { lock: lock.text, locked: locked.text });
    const gone = setup(bin, ['--uninstall', '--remove-data']);
    need(gone.code === 0 && !fs.existsSync(root) && !(await answers()), 'and it can be removed', gone.out);
  }

  // ---- 3. a new installation
  const guard = path.join(dir, 'bin', 'warden-guard');
  fs.renameSync(guard, `${guard}.away`);
  const part = setup(dir, P);
  check(part.code === 1 && /not complete: bin\/warden-guard missing/.test(part.out) && !fs.existsSync(root), 'an incomplete download is refused with the missing file named, and nothing is written', part.out);
  fs.renameSync(`${guard}.away`, guard);
  const began = Date.now(), first = setup(dir, P);
  need(first.code === 0 && first.out.includes(`AgentWarden ${version} is installed and running (port ${port})`), `setup.sh installs version ${version} (${Math.round((Date.now() - began) / 1000)} s)`, first.out);
  check(!/Building|cargo|Rust|npm/i.test(first.out), 'it built nothing and asks for nothing', first.out);
  const link = first.out.match(/^Dashboard: (\S+)$/m)?.[1];
  const sign = await fetch(link, { redirect: 'manual' });
  const page = await fetch(`http://127.0.0.1:${port}/`, { headers: { cookie: (sign.headers.get('set-cookie') || '').split(';')[0] } });
  check(page.status === 200 && /<title>AgentWarden/.test(await page.text()), 'the printed address opens the dashboard', { sign: sign.status, page: page.status });
  const log = fs.readFileSync(path.join(data, 'wardend.log'), 'utf8');
  check(/^Dashboard: /m.test(log) && !log.includes('auth?'), 'its own output does not hold the link that signs in', log.replace(/t=[0-9a-f]{16,}/g, 't=...'));
  const st = await api('GET', '/api/status');
  check(st.json?.version === version, `the service says version ${version}`, st.text);
  const u = await api('GET', '/api/update');
  check(u.json?.state === 'unsupported' && !u.json.refused && !u.json.error, 'updates: it says that it does not update itself', u.text);
  const sdk = run(process.execPath, ['--input-type=module', '-e', "const m = await import('@anthropic-ai/sdk'); console.log(typeof m.default)"], { cwd: path.join(bin, 'agent') });
  check(sdk.out.trim() === 'function', "the built-in agent's npm package is installed and loads", sdk.out);

  // (Only Linux can have that switched off, so only there setup says a word about it.)
  if (!mac && !/^Sandboxes: this system can run them/m.test(first.out)) {
    const said = first.out.split('\n').filter(l => l.startsWith('  ')).map(l => l.slice(2)).join('\n');
    console.log(`     this system cannot run sandboxes yet; setup says:\n${said.replace(/^/gm, '       ')}`);
    if (sudoFix) {
      const fix = FIX.exec(said)?.[1];
      need(!!fix, 'setup names a one-time fix', said);
      const fixed = run('/bin/bash', ['-c', fix]);
      const again = setup(bin, ['--stop']).code === 0 && setup(bin, ['--open', '--no-browser']).code === 0;
      check(fixed.code === 0 && again, 'the one-time fix that setup prints can be run as it stands', fixed.out);
    }
  }
  const box = await sandbox('package check');

  const before = stamps(), pids = running().filter(l => / --data /.test(l)).join();
  const second = setup(dir, ['--no-browser']);
  check(second.code === 0 && /is up to date and running/.test(second.out) && stamps() === before && running().filter(l => / --data /.test(l)).join() === pids, 'a second setup changes no file and restarts nothing', second.out);

  // ---- 4. stop and start again
  const stop = setup(bin, ['--stop']);
  check(stop.code === 0 && !(await answers()) && running().length === 0, 'it stops, with everything it started', stop.out + running().join('\n'));
  const open = setup(bin, ['--open', '--no-browser']);
  check(open.code === 0 && /^Dashboard: /m.test(open.out) && ((await api('GET', '/api/sandboxes')).json || []).some(b => b.id === box), 'it starts again, and the sandbox is still there', open.out);

  // ---- 5. remove
  const kept = setup(bin, ['--uninstall']);
  check(kept.code === 0 && kept.out.includes(`data is kept in`) && !fs.existsSync(bin) && !(await answers()), 'uninstall removes the programs and says where the data stays', kept.out);
  const own = f => !f.startsWith(`${path.join(home, 'Library', 'Caches')}/`) && f !== path.join(home, 'my-notes.txt');   // macOS itself keeps caches
  const beside = walk(home).filter(f => own(f) && !f.startsWith(`${data}/`));
  check(beside.length === 0, 'nothing is left but the data', beside);
  const back = setup(dir, P);
  check(back.code === 0 && ((await api('GET', '/api/sandboxes')).json || []).some(b => b.id === box), 'a new installation finds the data again', back.out);
  const all = setup(bin, ['--uninstall', '--remove-data']);
  check(all.code === 0 && !fs.existsSync(root) && walk(home).filter(own).length === 0, 'with --remove-data nothing is left', all.out + walk(home).filter(own).join('\n'));
  check(fs.readFileSync(path.join(home, 'my-notes.txt'), 'utf8') === 'the person\'s own notes', "the person's own file is untouched");
} catch (e) {
  check(false, 'the check ran to its end', e.stack);
  if (fs.existsSync(path.join(data, 'wardend.log'))) console.log(fs.readFileSync(path.join(data, 'wardend.log'), 'utf8').replace(/t=[0-9a-f]{16,}/g, 't=...').split('\n').slice(-30).join('\n').replace(/^/gm, '     '));
} finally {
  if (fs.existsSync(path.join(bin, 'setup.sh'))) setup(bin, ['--uninstall', '--remove-data', '--force']);
  const left = running();
  check(left.length === 0, 'nothing of it is still running', left);
  for (const l of left) { try { process.kill(Number(l.trim().split(' ')[0]), 'SIGKILL'); } catch { /* gone */ } }   // only programs from the test's own folder
  if (keep) console.log(`kept: ${work}`); else fs.rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
console.log(failures ? `${failures} failed` : 'all ok');
process.exit(failures ? 1 : 0);
