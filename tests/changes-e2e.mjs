// End-to-end test of Changes and Undo against a running test daemon (no dependencies).
//
//   wardend.exe --data %TEMP%\aw-changes-data --port 7893 --agent-dir agent --no-analyzer
//   node tests/changes-e2e.mjs --port 7893 --data %TEMP%\aw-changes-data [--work %TEMP%\aw-changes-e2e] [--keep]
//
// (Linux and macOS: wardend without .exe, and a symbolic link where Windows has a junction.)
// Creates a temp project folder (text + binary files) and an "outside" folder, makes a
// `command` sandbox with a write grant to the project, starts tests/changes-agent.js in it,
// and checks: checkpoint event, change list, diffs, refusal while running, restore while
// paused, path-validation rejections (incl. a junction the agent made), patch export,
// Undo everything, undoing the undo, and that nothing outside the folders was touched.
// Destroys the sandbox and deletes the temp folders at the end (unless --keep).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { win, SYSTEM } from './system.mjs';

const args = Object.fromEntries(process.argv.slice(2).reduce((a, x, i, all) => (x.startsWith('--') ? [...a, [x.slice(2), all[i + 1] && !all[i + 1].startsWith('--') ? all[i + 1] : true]] : a), []));
const port = Number(args.port || 7893);
const data = args.data;
if (!data) { console.error('--data <daemon data folder> is required'); process.exit(2); }
const work = args.work || path.join(os.tmpdir(), 'aw-changes-e2e');
const token = fs.readFileSync(path.join(data, 'secrets', 'api.token'), 'utf8').trim();
const base = `http://127.0.0.1:${port}`;
const node = process.execPath;
const here = path.dirname(fileURLToPath(import.meta.url));

let failures = 0;
const ok = (cond, what, extra) => { console.log(`${cond ? 'PASS' : 'FAIL'}  ${what}${!cond && extra !== undefined ? '  -> ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)).slice(0, 600) : ''}`); if (!cond) failures++; };
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function api(method, p, body) {
  const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
  if (method !== 'GET') { headers['X-Warden'] = '1'; headers['Content-Type'] = 'application/json'; }
  const res = await fetch(base + p, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* text body */ }
  return { status: res.status, json, text };
}

const sha = f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
function snapshot(dir) {
  const out = {};
  const walk = (d, rel) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const r = rel ? rel + '/' + e.name : e.name;
      const full = path.join(d, e.name);
      if (e.isSymbolicLink() || fs.lstatSync(full).isSymbolicLink()) out[r] = 'link';
      else if (e.isDirectory()) { out[r + '/'] = 'dir'; walk(full, r); }
      else out[r] = sha(full);
    }
  };
  walk(dir, '');
  return out;
}
const same = (a, b) => JSON.stringify(Object.entries(a).sort()) === JSON.stringify(Object.entries(b).sort());

// ---------------------------------------------------------------- fixtures
fs.rmSync(work, { recursive: true, force: true });
const proj = path.join(work, 'Project');
const outside = path.join(work, 'Outside');
const agentDir = path.join(work, 'Agent');
for (const d of [proj, outside, agentDir]) fs.mkdirSync(d, { recursive: true });
fs.writeFileSync(path.join(proj, 'notes.txt'), 'Shopping list\nBuy milk\nBuy bread\n');
fs.writeFileSync(path.join(proj, 'app.js'), "const http = require('http');\nhttp.createServer().listen(8080);\n");
fs.writeFileSync(path.join(proj, 'logo.bin'), Buffer.from(Array.from({ length: 64 }, (_, i) => (i * 37) % 256)));
fs.writeFileSync(path.join(proj, 'old.txt'), 'old notes\n');
fs.writeFileSync(path.join(proj, 'README.md'), '# My project\n');
fs.writeFileSync(path.join(outside, 'secret.txt'), 'do not touch\n');
fs.copyFileSync(path.join(here, 'changes-agent.js'), path.join(agentDir, 'changes-agent.js'));
const projBefore = snapshot(proj);
const outsideBefore = snapshot(outside);

let sb = null;
try {
  // ---------------------------------------------------------------- sandbox + run
  // A plain command, as a person types it: on Windows the sandbox gives Node the flags it needs in there.
  const cmd = `"${node}" "${path.join(agentDir, 'changes-agent.js')}" "${proj}" "${path.join(outside, 'pwned.txt')}"`;
  const cr = await api('POST', '/api/sandboxes', { name: 'Changes e2e', agent: { kind: 'command', command: cmd, task: 'edit the project' },
    grants: [{ path: proj, access: 'write' }, { path: agentDir, access: 'read' }] });
  ok(cr.status === 200, 'create a command sandbox with a write grant', cr.text);
  sb = cr.json.id;
  const S = p => `/api/sandboxes/${sb}${p}`;
  const none = await api('GET', S('/changes'));
  ok(none.status === 200 && none.json.checkpoint === null, 'before the first run there is no checkpoint', none.json);
  // The file monitor reports a moment later: it has said this one before the agent starts.
  fs.writeFileSync(path.join(data, 'sandboxes', sb, 'workspace', 'put-in.txt'), 'here before the agent\n');
  const files = async () => (await api('GET', `/api/events?${new URLSearchParams({ sandbox: sb, category: 'filesystem', limit: '500' })}`)).json || [];
  const whose = async name => [...new Set((await files()).filter(e => path.basename(e.resource || '') === name).map(e => e.details.by_agent))].join();
  for (let i = 0; i < 40 && !(await whose('put-in.txt')); i++) await sleep(250);
  const st = await api('POST', S('/start'), {});
  ok(st.status === 200, 'start the agent', st.text);

  let agentOut = '';
  for (let i = 0; i < 60 && !/done; waiting/.test(agentOut); i++) {
    await sleep(500);
    const term = (await api('GET', `/api/events?${new URLSearchParams({ sandbox: sb, category: 'terminal', limit: '50' })}`)).json || [];
    agentOut = term.slice().reverse().map(e => (e.details && e.details.line) || '').join('\n');
  }
  console.log('--- agent output ---\n' + agentOut + '\n--------------------');
  ok(/done; waiting/.test(agentOut), 'the agent finished its edits');
  ok(/refused: write a file outside every grant/.test(agentOut) && !fs.existsSync(path.join(outside, 'pwned.txt')), `${SYSTEM} refused the write outside every grant`);
  ok(/ok: make a junction ws-link/.test(agentOut), `the agent made a junction into its own workspace (allowed by ${SYSTEM})`);
  ok(/refused: write a file through docs-link/.test(agentOut), 'the agent could write nothing through a link to a folder outside its grants');
  // A junction to a folder outside every grant: the Changes feature must never go through it.
  // Windows refuses the agent one, so this script makes it, as another program could.
  if (win) {
    ok(/refused: make a junction docs-link/.test(agentOut), 'Windows refused the agent a junction to a folder outside its grants');
    fs.symlinkSync(outside, path.join(proj, 'docs-link'), 'junction');
  } else ok(fs.lstatSync(path.join(proj, 'docs-link')).isSymbolicLink(), 'the agent left a link to a folder outside its grants');
  const list = (await api('GET', S('/changes'))).json;
  const by = { 'put-in.txt': await whose('put-in.txt'), 'result.txt': await whose('result.txt') };
  ok(by['put-in.txt'] === 'false' && by['result.txt'] === 'true', 'a file that was there before the first start is not called the agent\'s', by);

  const evs = (await api('GET', `/api/events?${new URLSearchParams({ sandbox: sb, category: 'changes' })}`)).json;
  const cpEv = evs.find(e => e.action === 'changes.checkpoint');
  ok(!!cpEv && cpEv.result === 'ok', 'a checkpoint event was recorded before the start', evs.map(e => e.action));
  if (cpEv) console.log('      "' + cpEv.summary + '"');
  const startEv = (await api('GET', `/api/events?${new URLSearchParams({ sandbox: sb, q: 'sandbox.start' })}`)).json.find(e => e.action === 'sandbox.start');
  ok(cpEv && startEv && cpEv.seq < startEv.seq, 'the checkpoint was taken before the agent was launched');

  // ---------------------------------------------------------------- change list
  const got = (list.changes || []).map(c => `${c.root}:${c.path}:${c.change}`).sort();
  const want = ['folder-1:app.js:modified', 'folder-1:assets/style.css:created', 'folder-1:docs-link:created', 'folder-1:logo.bin:modified',
    'folder-1:new-page.html:created', 'folder-1:notes.txt:modified', 'folder-1:old.txt:deleted', 'folder-1:ws-link:created', 'workspace:result.txt:created'].sort();
  ok(JSON.stringify(got) === JSON.stringify(want), 'the change list shows exactly what changed', got);
  ok(list.running === true, 'the list says the agent is running');
  const links = (list.changes || []).filter(c => c.path === 'docs-link' || c.path === 'ws-link');
  ok(links.length === 2 && links.every(c => c.kind === 'link'), 'both junctions are listed as links (not followed)', links);
  ok(!(list.changes || []).some(c => /secret|ws-link\//.test(c.path)), 'nothing behind the junctions is listed');
  ok((list.changes || []).find(c => c.path === 'notes.txt').text === true && (list.changes || []).find(c => c.path === 'logo.bin').text === false, 'text and binary files are told apart');

  // ---------------------------------------------------------------- diffs
  const d1 = (await api('GET', S('/changes/diff?' + new URLSearchParams({ root: 'folder-1', path: 'notes.txt' })))).json;
  const lines = (d1.hunks || []).flatMap(hk => hk.lines.map(l => l.t + l.s));
  ok(lines.includes('-Buy milk') && lines.includes('+Buy oat milk') && lines.includes('+Call the plumber'), 'text diff of notes.txt', lines);
  console.log('      "' + d1.summary + '"');
  const d2 = (await api('GET', S('/changes/diff?' + new URLSearchParams({ root: 'folder-1', path: 'logo.bin' })))).json;
  ok(d2.text === false && d2.old_size === 64 && d2.new_size === 64 && d2.old_sha256 !== d2.new_sha256, 'binary file: summary with sizes and checksums', d2);
  const d3 = await api('GET', S('/changes/diff?' + new URLSearchParams({ root: 'folder-1', path: 'docs-link/secret.txt' })));
  ok(d3.status === 409, 'diff through the junction is refused', d3.text);
  const d4 = await api('GET', S('/changes/diff?' + new URLSearchParams({ root: 'folder-1', path: '../Outside/secret.txt' })));
  ok(d4.status === 400, 'diff with ".." is refused', d4.text);

  // ---------------------------------------------------------------- refused while running
  const r1 = await api('POST', S('/changes/restore'), { root: 'folder-1', path: 'notes.txt' });
  ok(r1.status === 409 && /Pause or stop/.test(r1.json.error), 'restore is refused while the agent runs', r1.text);
  const u1 = await api('POST', S('/changes/undo'), {});
  ok(u1.status === 409, 'undo is refused while the agent runs', u1.text);
  ok(sha(path.join(proj, 'notes.txt')) !== projBefore['notes.txt'], 'nothing was restored by the refused requests');

  // ---------------------------------------------------------------- restore while paused
  const pz = await api('POST', S('/pause'), { reason: 'e2e' });
  ok(pz.status === 200, 'pause the agent', pz.text);
  const r2 = await api('POST', S('/changes/restore'), { root: 'folder-1', path: 'app.js' });
  ok(r2.status === 200 && r2.json.action === 'restored', 'restore one file while paused', r2.text);
  ok(sha(path.join(proj, 'app.js')) === projBefore['app.js'], 'app.js has its original content again');
  const tm = await api('POST', S('/terminate'), { reason: 'e2e' });
  ok(tm.status === 200, 'stop the agent', tm.text);
  await sleep(1000);

  // ---------------------------------------------------------------- path validation
  for (const [root, p, code, what] of [
    ['folder-1', '../Outside/secret.txt', 400, '".." path'],
    ['folder-1', path.join(outside, 'secret.txt'), 400, 'absolute path'],
    ['folder-1', 'notes.txt:hidden', 400, 'alternate data stream'],
    ['folder-1', 'nul', 400, 'device name'],
    ['folder-1', 'docs-link/secret.txt', 409, 'path through a junction to the outside'],
    ['folder-1', 'ws-link/result.txt', 409, 'path through the agent\'s own junction'],
    ['nope', 'notes.txt', 404, 'unknown folder'],
    ['folder-1', 'never-there.txt', 404, 'file that never existed'],
  ]) {
    const r = await api('POST', S('/changes/restore'), { root, path: p });
    ok(r.status === code, `restore refuses a ${what} (${code})`, `${r.status} ${r.text}`);
  }
  const blocked = (await api('GET', `/api/events?${new URLSearchParams({ sandbox: sb, category: 'changes' })}`)).json.find(e => e.action === 'changes.restore_file' && e.result === 'blocked');
  ok(!!blocked, 'the refusal through the junction is recorded');
  if (blocked) console.log('      "' + blocked.summary + '"');
  ok(same(snapshot(outside), outsideBefore), 'the outside folder is untouched');

  // ---------------------------------------------------------------- patch
  const pr = await fetch(base + S('/changes/patch'), { headers: { Authorization: `Bearer ${token}` } });
  const patch = await pr.text();
  ok(pr.status === 200 && /attachment; filename="agentwarden-.*\.patch"/.test(pr.headers.get('content-disposition') || ''), 'patch download headers');
  ok(patch.includes('diff --git a/Project/notes.txt b/Project/notes.txt') && patch.includes('-Buy milk\n+Buy oat milk\n') && patch.includes('+++ b/Project/new-page.html')
    && patch.includes('Binary files a/Project/logo.bin and b/Project/logo.bin differ') && patch.includes('--- a/Project/old.txt\n+++ /dev/null') && !patch.includes('app.js'), 'patch content', patch.slice(0, 1500));

  // ---------------------------------------------------------------- undo everything
  const u2 = await api('POST', S('/changes/undo'), {});
  ok(u2.status === 200 && (u2.json.errors || []).length === 0 && (u2.json.kept || []).length === 0, 'undo everything', u2.text);
  console.log(`      restored ${u2.json.restored}, removed ${u2.json.removed}, folders removed ${u2.json.folders_removed}`);
  ok(same(snapshot(proj), projBefore), 'the project folder is exactly as before the run', { now: snapshot(proj), before: projBefore });
  ok(same(snapshot(outside), outsideBefore), 'the outside folder (the junction target) is untouched');
  ok(!fs.existsSync(path.join(proj, 'docs-link')) && !fs.existsSync(path.join(proj, 'ws-link')), 'both junctions were removed');
  const after = (await api('GET', S('/changes?thorough=1'))).json;
  ok(after.summary.total === 0, 'a thorough check finds no changes left', after.changes);
  const undoEv = (await api('GET', `/api/events?${new URLSearchParams({ sandbox: sb, category: 'changes' })}`)).json.find(e => e.action === 'changes.undo');
  ok(!!undoEv, 'the undo is recorded');
  if (undoEv) console.log('      "' + undoEv.summary + '"');

  // ---------------------------------------------------------------- undo the undo
  const before = (after.checkpoints || []).find(c => c.reason === 'before_undo');
  ok(!!before, 'a "before undo" checkpoint was saved');
  const u3 = await api('POST', S('/changes/undo'), { checkpoint: before.id });
  ok(u3.status === 200 && fs.existsSync(path.join(proj, 'new-page.html')) && !fs.existsSync(path.join(proj, 'old.txt')), 'undoing the undo brings the agent\'s work back', u3.text);
  ok(!fs.existsSync(path.join(proj, 'docs-link')), 'the junction (never saved) is not recreated');
  const u4 = await api('POST', S('/changes/undo'), {});
  ok(u4.status === 200 && same(snapshot(proj), projBefore), 'undo again: back to the original');

  // ---------------------------------------------------------------- second run: new checkpoint
  const st2 = await api('POST', S('/start'), {});
  ok(st2.status === 200, 'start a second run', st2.text);
  await sleep(4000);
  await api('POST', S('/terminate'), { reason: 'e2e' });
  const l2 = (await api('GET', S('/changes'))).json;
  ok(l2.checkpoints.filter(c => c.reason === 'run').length === 2 && l2.checkpoint.id === l2.checkpoints.filter(c => c.reason === 'run').pop().id, 'a new checkpoint for the new run is the default comparison');
  const u5 = await api('POST', S('/changes/undo'), {});
  ok(u5.status === 200 && same(snapshot(proj), projBefore), 'undo of the second run');

  // ---------------------------------------------------------------- third run: the agent deletes the whole folder
  const wsPath = (l2.roots || []).find(r => r.key === 'workspace').path;
  fs.writeFileSync(path.join(wsPath, 'wipe-project'), 'yes');
  const st3 = await api('POST', S('/start'), {});
  ok(st3.status === 200, 'start a third run that deletes the whole project folder', st3.text);
  let out3 = '';
  for (let i = 0; i < 40 && !/project folder still there/.test(out3); i++) {
    await sleep(500);
    const term = (await api('GET', `/api/events?${new URLSearchParams({ sandbox: sb, category: 'terminal', limit: '20' })}`)).json || [];
    out3 = term.slice().reverse().map(e => (e.details && e.details.line) || '').join('\n');
  }
  await api('POST', S('/terminate'), { reason: 'e2e' });
  await sleep(1000);
  const wiped = /ok: delete the whole project folder/.test(out3);
  console.log(`      the agent ${wiped ? 'could' : 'could NOT'} delete the granted folder itself; project folder there now: ${fs.existsSync(proj)}`);
  if (!fs.existsSync(proj)) {
    const l3 = (await api('GET', S('/changes'))).json;
    const r3 = (l3.roots || []).find(r => r.key === 'folder-1');
    ok(r3 && r3.gone === true && !r3.error && r3.deleted > 0, 'the change list says the folder is gone and lists its files as deleted', r3);
  }
  const u6 = await api('POST', S('/changes/undo'), {});
  ok(u6.status === 200 && (u6.json.errors || []).length === 0 && same(snapshot(proj), projBefore), 'undo brings the whole project folder back', u6.text);

  // ---------------------------------------------------------------- manual snapshot and restore of the workspace
  const sn = await api('POST', S('/snapshot'), { label: 'e2e' });
  ok(sn.status === 200, 'take a manual snapshot of the workspace', sn.text);
  const snaps = ((await api('GET', S(''))).json || {}).snapshots || [];
  const snapId = snaps.length ? snaps[snaps.length - 1].id : null;
  const wsBefore = snapshot(wsPath);
  fs.writeFileSync(path.join(wsPath, 'after-snapshot.txt'), 'new');
  fs.writeFileSync(path.join(wsPath, 'result.txt'), 'changed');
  const rs = await api('POST', S('/restore'), { snapshot_id: snapId });
  ok(rs.status === 200 && same(snapshot(wsPath), wsBefore), 'restoring the snapshot puts the workspace back exactly', rs.text);
} catch (e) {
  failures++;
  console.error('FAIL  unexpected error:', e);
} finally {
  if (sb && !args.keep) {
    const d = await api('DELETE', `/api/sandboxes/${sb}`);
    console.log(`cleanup: destroy sandbox -> ${d.status}`);
  }
  if (!args.keep) {
    for (let i = 0; i < 5; i++) {
      try { fs.rmSync(work, { recursive: true, force: true }); break; } catch { await sleep(500); }
    }
    console.log(`cleanup: removed ${work}: ${!fs.existsSync(work)}`);
  }
}
console.log(failures ? `\n${failures} check(s) FAILED` : '\nALL CHECKS PASSED');
process.exit(failures ? 1 : 0);
