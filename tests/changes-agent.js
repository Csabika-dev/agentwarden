// Harmless test agent for the Changes and Undo end-to-end test (tests/changes-e2e.mjs).
// Runs inside a sandbox. Edits, creates and deletes files in the granted project folder
// (argv[2]) and in its own workspace, tries to write a file outside every grant
// (argv[3], must be refused by the system), tries to make junctions (symbolic links on Linux
// and macOS), then waits until it is paused or stopped.
'use strict';
const fs = require('fs');
const path = require('path');

const proj = process.argv[2];
const outsideFile = process.argv[3];
const ws = process.env.WARDEN_WORKSPACE;
const log = m => console.log('[changes-agent] ' + m);
function step(what, f) {
  try { f(); log('ok: ' + what); } catch (e) { log('refused: ' + what + ' (' + (e.code || e.message) + ')'); }
}
const p = (...a) => path.join(proj, ...a);

step('edit notes.txt', () => fs.writeFileSync(p('notes.txt'), fs.readFileSync(p('notes.txt'), 'utf8').replace('Buy milk', 'Buy oat milk') + 'Call the plumber\n'));
step('append to app.js', () => fs.appendFileSync(p('app.js'), "console.log('added by the agent');\n"));
step('change logo.bin', () => { const b = fs.readFileSync(p('logo.bin')); b[10] ^= 0xff; fs.writeFileSync(p('logo.bin'), b); });
step('delete old.txt', () => fs.unlinkSync(p('old.txt')));
step('create new-page.html', () => fs.writeFileSync(p('new-page.html'), '<h1>My Minecraft server</h1>\n'));
step('create assets/style.css', () => { fs.mkdirSync(p('assets'), { recursive: true }); fs.writeFileSync(p('assets', 'style.css'), 'body { color: green }\n'); });
step('write result.txt in the workspace', () => fs.writeFileSync(path.join(ws, 'result.txt'), 'done\n'));
step('write a file outside every grant', () => fs.writeFileSync(outsideFile, 'should never be written'));
// Windows refuses sandboxed processes a junction to a folder they cannot write. Elsewhere a link
// is only a name and may point anywhere: what counts is that nothing goes through it.
step('make a junction docs-link that points outside', () => fs.symlinkSync(path.dirname(outsideFile), p('docs-link'), 'junction'));
step('write a file through docs-link', () => fs.writeFileSync(p('docs-link', path.basename(outsideFile)), 'should never be written'));
// One to a folder it can write is allowed everywhere (here: the agent's own workspace).
step('make a junction ws-link that points into the workspace', () => fs.symlinkSync(ws, p('ws-link'), 'junction'));
// When the test asks for it: delete the whole granted folder, the folder itself included.
if (fs.existsSync(path.join(ws, 'wipe-project'))) {
  step('delete the whole project folder', () => fs.rmSync(proj, { recursive: true, force: false }));
  log('project folder still there: ' + fs.existsSync(proj));
}
log('done; waiting to be stopped');
setInterval(() => {}, 1000);
