// Does AgentWarden really start when somebody logs in (setup.sh --autostart), does it start again
// after a crash, does it stay off when it was stopped, and does everything work as when it was
// started in a terminal? Linux with systemd, and macOS.
//
//   node tests/login-check.mjs <AgentWarden-...tar.gz> --throwaway [--setup setup.sh] [--port N]
//
// ONLY for a computer that is thrown away afterwards, as GitHub's machines are. It needs sudo
// without a password.
//   Linux   It makes a user of its own and logs that user in and out: a session of the system's own
//           (PAM, systemd-logind), so systemd starts that user's services as at any login.
//   macOS   It uses the real home folder of the user who runs it. Nobody can log out there and come
//           back, so launchd is asked to load the login item, which is what it does at a login.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const args = process.argv.slice(2);
const option = k => { const i = args.indexOf(`--${k}`); return i < 0 ? null : args.splice(i, 2)[1]; };
const flag = k => { const i = args.indexOf(`--${k}`); return i >= 0 && !!args.splice(i, 1); };
const port = Number(option('port') || 7986), otherSetup = option('setup'), throwaway = flag('throwaway'), mac = process.platform === 'darwin';
if (args.length !== 1 || !port || !throwaway) { console.error('usage: node tests/login-check.mjs <AgentWarden-...tar.gz> --throwaway [--setup setup.sh] [--port N]\nOnly on a computer that is thrown away afterwards.'); process.exit(2); }

let failures = 0;
const check = (ok, what, extra) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) { failures++; if (extra !== undefined) note(extra); } return ok; };
const note = what => console.log(String(typeof what === 'string' ? what : JSON.stringify(what, null, 1)).trimEnd().slice(0, 5000).replace(/^/gm, '     '));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const run = (exe, a, opt = {}) => { const r = spawnSync(exe, a, { encoding: 'utf8', input: '', timeout: 600000, maxBuffer: 1 << 26, ...opt }); return { code: r.status, out: `${r.stdout || ''}${r.stderr || ''}${r.error ? `\n[${r.error.code}]` : ''}` }; };
const until = async (seconds, good) => { const began = Date.now(); while (Date.now() - began < seconds * 1000) { if (await good()) return (Date.now() - began) / 1000; await sleep(300); } return null; };

// ---- whose login it is
const user = mac ? os.userInfo().username : 'awlogin';
// Node.js only where a version manager puts it (below): not in a folder that every program looks into.
for (const d of ['/usr/local/bin', '/usr/bin', '/opt/homebrew/bin']) if (fs.existsSync(`${d}/node`)) run('sudo', ['mv', `${d}/node`, `${d}/node.away`]);
if (!mac) {
  // GitHub's machines give every user the runner's own folders here. This is the line of a new Ubuntu.
  run('sudo', ['/bin/sh', '-c', 'echo \'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"\' > /etc/environment']);
  const made = run('sudo', ['useradd', '-m', '-s', '/bin/bash', user]);
  if (made.code !== 0) { console.error(`the user could not be made: ${made.out}`); process.exit(1); }
}
const uid = Number(run('id', ['-u', user]).out), home = mac ? os.homedir() : `/home/${user}`;
// Node.js where a version manager puts it: on the PATH of this user's terminal, and nowhere else.
const tools = path.join(home, '.nvm', 'versions', 'node', 'v24.0.0', 'bin');
const terminal = { HOME: home, USER: user, LOGNAME: user, SHELL: '/bin/bash', TERM: 'dumb', PATH: `${tools}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`, ...(mac ? { TMPDIR: process.env.TMPDIR } : { XDG_RUNTIME_DIR: `/run/user/${uid}`, DBUS_SESSION_BUS_ADDRESS: `unix:path=/run/user/${uid}/bus` }) };
/// A command as this user types it in a terminal.
const as = (command, ...more) => {
  const a = ['-i', ...Object.entries(terminal).map(([k, v]) => `${k}=${v}`), '/bin/bash', '-c', command, 'bash', ...more];
  return mac ? run('/usr/bin/env', a, { cwd: home }) : run('sudo', ['-u', user, '/usr/bin/env', '-C', home, ...a]);
};
const read = f => { const r = as('cat "$1"', f); return r.code === 0 ? r.out : null; };

const LABEL = 'dev.agentwarden.daemon', UNIT = 'agentwarden.service';
const entry = mac ? path.join(home, 'Library', 'LaunchAgents', `${LABEL}.plist`) : path.join(home, '.config', 'systemd', 'user', UNIT);
const logIn = async () => {
  if (mac) return run('launchctl', ['bootstrap', `gui/${uid}`, entry]);
  const r = run('sudo', ['systemd-run', '--quiet', '--unit=aw-session', '--collect', `--uid=${user}`, '-p', 'PAMName=login', '/bin/sleep', 'infinity']);
  const there = await until(60, () => /^(active|running|degraded)/.test(as('systemctl --user is-system-running').out.trim()));
  return { code: r.code || (there === null ? 1 : 0), out: `${r.out}\n${run('loginctl', ['--no-pager', 'user-status', user]).out}` };
};
/// Until nothing of this user's session is left.
const logOut = async () => {
  if (mac) return run('launchctl', ['bootout', `gui/${uid}/${LABEL}`]);
  run('sudo', ['systemctl', 'stop', 'aw-session']);
  const gone = await until(90, () => run('systemctl', ['is-active', `user@${uid}.service`]).out.trim() !== 'active');
  return { code: gone === null ? 1 : 0, out: run('loginctl', ['--no-pager', 'user-status', user]).out };
};
/// What the system says about the entry.
const manager = () => mac
  ? run('launchctl', ['print', `gui/${uid}/${LABEL}`]).out.split('\n').filter(l => /^\t(state|pid|runs|last exit code|program|path|properties|minimum runtime|spawn type)\b|Could not find/.test(l)).join('\n')
  : as(`systemctl --user show ${UNIT} -p ActiveState,SubState,MainPID,NRestarts,Result,UnitFileState`).out;
const managedPid = () => Number(manager().match(mac ? /\bpid = (\d+)/ : /MainPID=(\d+)/)?.[1] || 0);

// ---- the installation
let root = mac ? path.join(home, 'Library', 'Application Support', 'AgentWarden') : path.join(home, '.local', 'share', 'agentwarden');
let bin = path.join(root, 'bin'), data = path.join(root, 'data'), at = port;
const running = () => run('ps', ['-ww', '-U', String(uid), '-o', 'pid=', '-o', 'args=']).out.split('\n').map(l => l.trim()).filter(l => /\/wardend /.test(l) && !/bash|sudo/.test(l));
async function api(method, route, body) {
  const token = (read(path.join(data, 'secrets', 'api.token')) || '').trim();
  try {
    const r = await fetch(`http://127.0.0.1:${at}${route}`, { method, headers: { authorization: `Bearer ${token}`, 'x-warden': '1', 'content-type': 'application/json', connection: 'close' }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(60000) });
    const text = await r.text();
    let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, text, json };
  } catch (e) { return { status: 0, text: String(e.cause ?? e), json: null }; }
}
const answers = async () => (await api('GET', '/api/status')).status === 200;
const pidNow = () => Number(read(path.join(data, 'secrets', 'wardend.pid')) || 0);
/// The environment that the service got from whoever started it.
const environment = pid => {
  const text = mac ? run('ps', ['eww', '-o', 'command=', '-p', String(pid)]).out : run('sudo', ['cat', `/proc/${pid}/environ`]).out.replaceAll('\0', '\n');
  return Object.fromEntries([...text.matchAll(mac ? /(?:^|\s)([A-Z_][A-Za-z0-9_]*)=(.*?)(?=\s[A-Z_][A-Za-z0-9_]*=|$)/g : /^([^=\n]+)=(.*)$/gm)].map(m => [m[1], m[2]]));
};
const works = async () => {
  const st = (await api('GET', '/api/status')).json ?? {};
  return { capabilities: (st.capabilities ?? []).map(c => `${c.name}: ${c.status}`).sort() };
};
/// Whether a security test can start (it needs Node.js). It is cancelled at once.
async function securityTest() {
  const box = (await api('POST', '/api/sandboxes', { name: 'for the security test', agent: { kind: 'command', command: 'true', task: 'x' }, grants: [] })).json?.id;
  const started = await api('POST', `/api/sandboxes/${box}/testlab`, {});
  if (started.status === 200) {
    await api('POST', `/api/sandboxes/${box}/testlab/cancel`, {});
    await until(120, async () => !(await api('GET', `/api/sandboxes/${box}/testlab`)).json?.running);
  }
  await api('DELETE', `/api/sandboxes/${box}`);
  return `${started.status} ${started.json?.error ?? ''}`.trim();
}
/// An agent in a sandbox, which cannot read the person's file.
async function sandbox() {
  const command = `echo hello > "$WARDEN_WORKSPACE/hello.txt"; if cat '${home}/my-notes.txt'; then echo "it could read the file"; else echo "it could not read the file"; fi > "$WARDEN_WORKSPACE/notes.txt" 2>&1`;
  const made = await api('POST', '/api/sandboxes', { name: 'at login', agent: { kind: 'command', command, task: 'say hello' }, grants: [] });
  if (!made.json?.id) return made.text;
  const go = await api('POST', `/api/sandboxes/${made.json.id}/start`, {});
  await until(30, async () => ['exited', 'stopped'].includes((await api('GET', `/api/sandboxes/${made.json.id}`)).json?.status));
  const said = as('find "$1" -path "*$2*" \\( -name hello.txt -o -name notes.txt \\) -exec cat {} +', data, made.json.id).out;
  await api('DELETE', `/api/sandboxes/${made.json.id}`);
  return `${go.text.slice(0, 300)}\n${said}`;
}
/// The hook program asks the service before a key is read, as an AI tool does it.
async function guarded() {
  const p = await api('POST', '/api/integrations/claude-code/protect', { skill: false });
  const step = JSON.stringify({ session_id: 's1', cwd: home, hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: `${home}/.ssh/id_rsa` }, tool_use_id: 't1' });
  const said = as('printf "%s" "$2" | "$1/warden-guard" hook claude-code PreToolUse', bin, step).out;
  const back = await api('POST', '/api/integrations/claude-code/unprotect', { skill: true });
  return { protect: p.status, said, unprotect: back.status };
}
const setup = (from, ...a) => as('"$1/setup.sh" "${@:2}"', from, ...a);

try {
  const unpacked = path.join(home, 'Downloads (1)');
  as('mkdir -p "$1" "$2" && echo "my own notes" > "$HOME/my-notes.txt"', unpacked, tools);
  const put = (from, to, mode) => { run('sudo', ['cp', from, to]); run('sudo', ['chown', `${uid}`, to]); run('sudo', ['chmod', mode, to]); };
  put(process.execPath, path.join(tools, 'node'), '755');
  put(path.resolve(args[0]), path.join(unpacked, 'aw.tar.gz'), '644');
  as('cd "$1" && tar -xzf aw.tar.gz', unpacked);
  const dir = path.join(unpacked, as('ls "$1" | grep ^AgentWarden-', unpacked).out.trim());
  if (otherSetup) put(path.resolve(otherSetup), path.join(dir, 'setup.sh'), '755');
  note(`${os.type()} ${os.release()}, user ${user} (${uid}), ${mac ? run('sw_vers', ['-productVersion']).out.trim() : run('systemctl', ['--version']).out.split('\n')[0]}`);

  // ---- installed in a terminal, with start at login
  if (!mac) check((await logIn()).code === 0, 'the user logs in for the first time');
  else note(`gui/${uid}: ${run('launchctl', ['print', `gui/${uid}`]).out.split('\n').filter(l => /^\t(type|session|asid|uid|security context)/.test(l)).join(' ')}`);
  const P = ['--port', String(port), '--no-browser'];
  const first = setup(dir, ...P, '--autostart');
  if (!check(first.code === 0 && await answers(), 'setup.sh --autostart installs and starts it', first.out)) throw new Error('cannot go on');
  note(first.out.split('\n').filter(l => /starts at login|starts when you log in|LaunchAgent|Start it now/.test(l)).join('\n'));
  check(read(entry) !== null, `the entry is there: ${entry}`, first.out);
  note(read(entry) ?? '');
  if (mac) check(run('plutil', ['-lint', entry]).code === 0, 'macOS finds nothing wrong with it', run('plutil', ['-lint', entry]).out);
  else {
    const v = as('systemd-analyze --user verify "$1" 2>&1', entry);
    check(v.code === 0 && v.out.trim() === '' && as(`systemctl --user is-enabled ${UNIT}`).out.trim() === 'enabled', 'systemd finds nothing wrong with it, and it is enabled', v.out);
  }
  // The one-time fix for sandboxes on Ubuntu, as setup prints it.
  const fix = /One-time fix, as administrator(?:, [^:\n]*)?:\s+([^]*?)(?=\n\(|$)/.exec(first.out.split('\n').filter(l => l.startsWith('  ')).map(l => l.slice(2)).join('\n'))?.[1];
  if (fix) { run('/bin/bash', ['-c', fix]); setup(bin, '--stop'); setup(bin, '--open', '--no-browser'); }
  const byHand = await works(), byHandEnv = environment(pidNow());
  const testByHand = await securityTest();

  // ---- stopped, logged out: nothing runs
  const stop = setup(bin, '--stop');
  await sleep(8000);
  check(stop.code === 0 && running().length === 0, 'stopped', stop.out + running().join('\n'));
  if (!mac) check((await logOut()).code === 0 && run('ps', ['-U', user, '-o', 'args=']).out.trim() === '', 'and logged out: no program of this user runs', run('ps', ['-U', user, '-o', 'args=']).out);

  // ---- the login
  const inAgain = await logIn();
  const took = await until(90, answers);
  if (!check(took !== null, `the user logs in, and AgentWarden answers${took === null ? '' : ` after ${took.toFixed(1)} s`}`, `${inAgain.out}\n${manager()}\n${mac ? read(path.join(data, 'wardend-login.log')) : run('sudo', ['journalctl', '--no-pager', '-n', '40', `_UID=${uid}`]).out}`)) throw new Error('cannot go on');
  const pid = pidNow();
  check(managedPid() === pid && running().length === 1, `${mac ? 'launchd' : 'systemd'} started it, and there is one`, `${manager()}\n${running().join('\n')}`);
  note(manager());
  const atLogin = await works(), env = environment(pid);
  const same = JSON.stringify(atLogin.capabilities) === JSON.stringify(byHand.capabilities);
  check(same && byHand.capabilities.length > 5, `it can do the same as when it was started in a terminal (${byHand.capabilities.length} abilities)`, { terminal: byHand.capabilities.filter(c => !atLogin.capabilities.includes(c)), login: atLogin.capabilities.filter(c => !byHand.capabilities.includes(c)) });
  note(`PATH in a terminal: ${byHandEnv.PATH}\nPATH at login:      ${env.PATH}`);
  note(`only in a terminal: ${Object.keys(byHandEnv).filter(k => !(k in env)).join(' ')}\nonly at login:      ${Object.keys(env).filter(k => !(k in byHandEnv)).join(' ')}`);
  const test = await securityTest();
  check(test === testByHand && test === '200', 'the security test finds Node.js too', `in a terminal: ${testByHand}\nat login: ${test}`);
  const g = await guarded();
  check(/"permissionDecision":"ask"/.test(g.said), 'Guard mode: the hook program finds it, and it asks before a key is read', g);
  const box = await sandbox();
  check(/hello\n/.test(box) && /it could not read the file/.test(box), 'an agent runs in a sandbox and cannot read the person\'s file', box);
  if (mac) check(/^Dashboard: /m.test(read(path.join(data, 'wardend-login.log')) ?? '') && !/auth\?/.test(read(path.join(data, 'wardend-login.log'))), 'its log does not hold the link that signs in', run('ls', ['-l', path.join(data, 'wardend-login.log')]).out);
  else {
    // Somebody else on this computer who may read logs (the group adm, as Ubuntu's first user is in it).
    run('sudo', ['useradd', '-m', '-G', 'adm', 'awother']);
    const theirs = run('sudo', ['-u', 'awother', 'journalctl', '--no-pager', '-q', '-o', 'cat', `_UID=${uid}`]).out;
    const link = theirs.match(/http:\S+auth\?t=[0-9a-f]+/g)?.at(-1);
    const answer = link && run('sudo', ['-u', 'awother', 'curl', '-s', '-o', '/dev/null', '-w', '%{http_code}, cookie: %{header_json}', link]).out;
    check(/AgentWarden daemon listening/.test(theirs) && !link, "another user who may read the system's journal finds no link there that signs in", link ? `it is there, and it signs that user in: ${/303/.test(answer) && /warden_session=/.test(answer)}` : 'that user cannot read the journal here');
  }

  // ---- a second setup
  const again = setup(dir, '--no-browser', '--autostart');
  check(again.code === 0 && /already starts when you log in/.test(again.out) && /up to date and running/.test(again.out) && pidNow() === pid, 'a second setup leaves it as it is', again.out);

  // ---- a crash
  run('sudo', ['kill', '-KILL', String(pid)]);
  const back = await until(60, async () => pidNow() !== pid && await answers());
  check(back !== null, `after a crash it is there again${back === null ? '' : ` (${back.toFixed(0)} s)`}`, manager());
  check(managedPid() === pidNow() && running().length === 1, 'and there is one', `${manager()}\n${running().join('\n')}`);

  // ---- stopped on purpose
  const off = setup(bin, '--stop');
  await sleep(mac ? 40000 : 12000);
  check(off.code === 0 && running().length === 0 && !(await answers()), `stopped with setup.sh it stays off (looked after ${mac ? 40 : 12} s)`, `${off.out}\n${manager()}\n${running().join('\n')}`);
  await logOut();
  await logIn();
  check(await until(60, answers) !== null, 'until the next login', manager());

  // ---- opened by hand, and still there at the next login (nothing ends it at a logout on Linux)
  setup(bin, '--stop');
  setup(bin, '--open', '--no-browser');
  const hand = pidNow();
  await logOut();
  const two = await logIn();
  await sleep(mac ? 5000 : 17000);
  note(`one that was opened by hand still runs at a login (${running().length} running, by hand ${pidNow() === hand}):\n${two.out.split('\n')[0]}\n${manager()}`);
  check(running().length === 1 && pidNow() === hand && await answers(), 'the one that runs goes on, and no second one stays', running().join('\n'));
  setup(bin, '--stop');
  note(`after it was stopped, 35 s later: ${await until(35, async () => pidNow() !== hand && await answers())} s until the login's own one took over\n${manager()}`);

  // ---- another port
  await until(5, () => false);
  const moved = setup(dir, '--port', String(port + 1), '--no-browser');
  at = port + 1;
  check(moved.code === 0 && await answers(), 'setup.sh --port: it answers on the new port', moved.out);
  setup(bin, '--stop');
  await logOut();
  await logIn();
  check(await until(60, answers) !== null && managedPid() === pidNow(), 'and there it is at the next login', `${read(entry)}\n${manager()}`);

  // ---- no longer at login
  const none = setup(dir, '--no-browser', '--no-autostart');
  check(none.code === 0 && read(entry) === null && await answers(), 'setup.sh --no-autostart takes the entry away, and AgentWarden goes on', none.out);
  setup(bin, '--stop');
  if (!mac) { await logOut(); await logIn(); }
  await sleep(8000);
  check(running().length === 0, 'at the next login nothing starts', `${running().join('\n')}\n${manager()}`);

  // ---- removed while the login's own one runs
  const on = setup(dir, '--no-browser', '--autostart');
  setup(bin, '--stop');
  await logOut();
  await logIn();
  check(on.code === 0 && await until(60, answers) !== null, 'set up for the login once more');
  const gone = setup(bin, '--uninstall', '--remove-data');
  const left = as(`find "$HOME" -newer "$1/aw.tar.gz" ! -path "$1*" ! -path "$HOME/.nvm*" ! -name my-notes.txt ${mac ? '\\( -iname "*agentwarden*" -o -iname "*wardend*" \\)' : '! -type d'}`, unpacked).out.trim();
  check(gone.code === 0 && running().length === 0 && read(entry) === null && !/agentwarden/i.test(left), 'uninstall ends it and leaves no entry behind', `${gone.out}\n${left}`);
  note(`left in the home folder: ${left || 'nothing'}`);
  note(manager());

  // ---- folders with names that systemd and launchd read in their own way
  for (const name of ['100% %h', 'a$b ${HOME}', "it's", 'a "b"', 'a\\b', 'größe 1;2']) {
    root = path.join(home, name); bin = `${root}/bin`; data = `${root}/bin-data`; at = port;
    const odd = setup(dir, ...P, '--install-dir', bin, '--autostart');
    if (!check(odd.code === 0 && await answers(), `installed in a folder named ${name}`, odd.out)) continue;
    const line = (read(entry) ?? '').split('\n').filter(l => /ExecStart|wardend<\/string>/.test(l)).join('\n');
    setup(bin, '--stop');
    await logOut();
    await logIn();
    check(await until(30, answers) !== null, 'it starts at login from there too', `${line}\n${manager()}\n${mac ? '' : run('sudo', ['journalctl', '--no-pager', '-q', '-n', '6', `_UID=${uid}`]).out}`);
    const oddGone = setup(bin, '--uninstall', '--remove-data');
    check(oddGone.code === 0 && read(entry) === null && running().length === 0, 'and can be removed', oddGone.out);
  }
  if (mac) note(run('sudo', ['sfltool', 'dumpbtm']).out.split('\n\n').filter(b => /agentwarden/i.test(b)).slice(0, 4).join('\n\n') || 'macOS\'s list of login items does not name AgentWarden');
} catch (e) {
  check(false, 'the check ran to its end', e.stack);
} finally {
  if (read(path.join(bin, 'setup.sh')) !== null) setup(bin, '--uninstall', '--remove-data', '--force');
}
console.log(failures ? `${failures} failed` : 'all ok');
process.exit(failures ? 1 : 0);
