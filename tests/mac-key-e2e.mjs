// macOS: the saved AI key, and what happens to it after an update. macOS gives a saved key without a
// question only to the very program that saved it. After an update AgentWarden is another program,
// so macOS asks the person in a window, for as long as they take. Checked here with the real
// Keychain of a home folder made for this test:
//
// 1. Saving, replacing and removing the key reaches the service and the alert watcher at once, and
//    macOS asks nothing. After a restart the key is still there.
// 2. After an update (the program gets another signature) the dashboard answers while macOS's
//    window is open, and says in a sentence what it waits for.
// 3. Saving the key again does not wait for that window, the old key leaves the Keychain, and the
//    next start asks nothing.
// 4. Removing it after one more update does not wait either, and removed means gone from the
//    Keychain, although another version of the program had saved it.
//
//   node tests/mac-key-e2e.mjs <folder with the programs> --port N --data DIR
//
// HOME must be a folder made for the test, with a login Keychain of its own (tests/all.mjs does
// both). Parts 2 to 4 open macOS's window for passwords, which nobody answers: they run where the
// variable CI is set (GitHub's machines), or with --window.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir, tmpdir, userInfo } from 'node:os';
import { join, resolve } from 'node:path';

const args = process.argv.slice(2), opt = k => args[args.indexOf(`--${k}`) + 1];
const bin = resolve(args[0]), port = Number(opt('port')), data = resolve(opt('data'));
if (process.platform !== 'darwin' || homedir() === userInfo().homedir || !homedir().startsWith(tmpdir().replace(/^\/var\//, '/private/var/'))) {
  console.error('only on macOS, and only with a home folder made for the test: start it with tests/all.mjs'); process.exit(2);
}
const windows = !!process.env.CI || args.includes('--window');
let pass = 0, fail = 0;
const check = (ok, what, extra = '') => { if (ok) { pass++; console.log(`  ok    ${what}`); } else { fail++; console.log(`  FAIL  ${what} ${typeof extra === 'string' ? extra : JSON.stringify(extra)}`); } };
const sleep = ms => new Promise(r => setTimeout(r, ms));

// The stand-in for the AI remembers which key it was asked with.
const seen = [];
const ai = createServer((q, r) => { seen.push(q.headers['x-api-key']); q.resume(); r.writeHead(400, { 'content-type': 'application/json' }); r.end('{"type":"error","error":{"type":"invalid_request_error","message":"stand-in"}}'); });
await new Promise(r => ai.listen(port + 5, '127.0.0.1', r));

let child, log = '';
const call = async (method, route, body, ms = 5000) => {
  const token = readFileSync(join(data, 'secrets', 'api.token'), 'utf8').trim(), began = Date.now();
  const r = await fetch(`http://127.0.0.1:${port}${route}`, { method, headers: { authorization: `Bearer ${token}`, 'x-warden': '1', 'content-type': 'application/json' }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(ms) });
  return { ok: r.ok, json: await r.json().catch(() => null), ms: Date.now() - began };
};
const status = async () => (await call('GET', '/api/status')).json;
const until = async (what, seconds) => { for (let i = 0; i < seconds * 5; i++) { const v = await what().catch(() => null); if (v) return v; await sleep(200); } return null; };
async function start() {
  child = spawn(join(bin, 'wardend'), ['--data', data, '--port', port], { env: { ...process.env, WARDEN_HOME: homedir(), WARDEN_UPSTREAM: `http://127.0.0.1:${port + 5}` }, stdio: ['ignore', 'pipe', 'pipe'] });
  for (const s of [child.stdout, child.stderr]) s.on('data', d => { log += d; });
  child.ended = new Promise(r => child.on('exit', r));
  if (!await until(status, 20)) throw new Error('the service did not start');
}
const stop = async () => { child.kill('SIGTERM'); await child.ended; };
// The key that the service uses for a question of its own.
const used = async () => { seen.length = 0; await call('POST', '/api/setup/propose', { task: 'tidy up', agent: { kind: 'reference' } }, 90000); return seen.at(-1); };
const watcher = on => until(async () => { const a = (await status()).analyzer; return a.online && a.ai_available === on; }, 30);
// What macOS wrote down about its own windows since this test began.
const began = new Date(Date.now() - new Date().getTimezoneOffset() * 60e3).toISOString().slice(0, 19).replace('T', ' ');
const asked = () => spawnSync('/usr/bin/log', ['show', '--start', began, '--style', 'compact', '--predicate', 'process == "securityd" AND eventMessage CONTAINS "displaying keychain prompt"'], { encoding: 'utf8', timeout: 90000 }).stdout.split('\n').filter(l => l.includes(bin));
const KEY = n => `sk-ant-test-${String(n).repeat(32)}`;
// Whether an item of AgentWarden is in the Keychain: this one, or any. (44: there is none.)
const there = account => { const r = spawnSync('/usr/bin/security', ['find-generic-password', '-s', 'AgentWarden', ...(account ? ['-a', account] : [])], { encoding: 'utf8', timeout: 20000 }); return r.status === 0 ? true : r.status === 44 ? false : `${r.status} ${r.stderr}`; };
const account = () => readFileSync(join(data, 'secrets', 'anthropic.keychain'), 'utf8').trim();
// Another signature: for macOS this is another program, as after an update.
async function update(n) {
  await stop();
  const signed = spawnSync('/usr/bin/codesign', ['-f', '-s', '-', '-i', `agentwarden.updated${n}`, join(bin, 'wardend')], { encoding: 'utf8' });
  check(signed.status === 0, 'the program is another one now', signed.stderr);
  await start();
  const said = await until(async () => (await status()).api_key_problem, 20);
  check(/^macOS asks you in a window/.test(said || ''), 'the page says that macOS asks', said);
}

try {
  console.log('== 1. saved, replaced, removed ==');
  await start();
  check((await status()).api_key_configured === false, 'no key at first');
  let r = await call('POST', '/api/settings/api-key', { key: KEY(1) }, 20000);
  check(r.ok && r.ms < 5000, `a key is saved (${r.ms} ms)`, r);
  check((await status()).api_key_configured === true && await used() === KEY(1), 'the service uses it', seen);
  check(await watcher(true), 'the alert watcher has it');
  r = await call('POST', '/api/settings/api-key', { key: KEY(2) }, 20000);
  check(r.ok && await used() === KEY(2), 'replaced: the service uses the new one', seen);
  r = await call('DELETE', '/api/settings/api-key', undefined, 20000);
  check(r.ok && (await status()).api_key_configured === false && await used() === undefined, 'removed: the service has none', seen);
  check(await watcher(false), 'nor has the alert watcher');
  await call('POST', '/api/settings/api-key', { key: KEY(3) }, 20000);
  check(await watcher(true), 'and it hears of the next one without a restart');
  await stop();
  await start();
  check(await used() === KEY(3) && await watcher(true), 'after a restart the key is still there', seen);
  check(asked().length === 0, 'macOS has asked nothing so far', asked());

  if (windows) {
    console.log('== 2. after an update ==');
    await update(1);
    const many = await Promise.all(Array.from({ length: 40 }, () => call('GET', '/api/status').catch(e => ({ ms: 99999, error: e.message }))));
    check(many.every(m => m.ms < 3000), `the service answers meanwhile (40 times, at most ${Math.max(...many.map(m => m.ms))} ms)`, many.filter(m => m.error).slice(0, 3));
    check((await call('GET', '/api/sandboxes')).ok && (await status()).api_key_configured === true, 'and everything else works');
    const lines = asked();
    check(await watcher(false) && lines.length === 1 && lines[0].includes('/wardend('), 'one window, for the service; the alert watcher works with its fixed rules meanwhile', lines);

    console.log('== 3. the key is saved again ==');
    const old = account();
    r = await call('POST', '/api/settings/api-key', { key: KEY(4) }, 20000);
    check(r.ok && r.ms < 5000 && !(await status()).api_key_problem && await used() === KEY(4), `it does not wait for the window (${r.ms} ms)`, { r, seen });
    check(there(old) === false && there(account()) === true, 'the old one is gone from the Keychain, the new one is there', [there(old), there(account())]);
    check(await watcher(true), 'the alert watcher has it');
    await stop();
    await start();
    check(await used() === KEY(4) && await watcher(true) && !(await status()).api_key_problem && asked().length === 1, 'the next start asks nothing', asked());
    await update(2);
  } else {
    console.log('not checked: what happens after an update (it opens a window of macOS; add --window)');
  }

  console.log('== 4. removed ==');
  r = await call('DELETE', '/api/settings/api-key', undefined, 20000);
  check(r.ok && r.ms < 5000 && (await status()).api_key_configured === false && !(await status()).api_key_problem, `the key is removed (${r.ms} ms)`, r);
  check(there() === false, 'no key of AgentWarden is left in the Keychain, old ones included', there());
  const kept = [log, ...['audit/audit.jsonl', 'secrets/anthropic.keychain'].map(f => existsSync(join(data, f)) ? readFileSync(join(data, f), 'utf8') : '')].join('\n');
  check(!kept.includes('sk-ant-test-'), 'and none was written into a log, the record or the data folder');
} catch (e) {
  check(false, 'the test ran to its end', e.stack);
  console.log(log.replace(/t=[0-9a-f]{16,}/g, 't=...').split('\n').slice(-20).join('\n'));
} finally {
  if (child) await stop();
  ai.close();
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
