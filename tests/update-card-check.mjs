// Runs the Updates card's own code (crates/wardend/static/ui-update.js) against a stand-in
// for the dashboard, without a browser, and checks what the card shows for each answer of
// GET /api/update: the badge, the buttons and the notes.
//
//   node tests/update-card-check.mjs [path to ui-update.js]
import fs from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
const src = fs.readFileSync(process.argv[2] || fileURLToPath(new URL('../crates/wardend/static/ui-update.js', import.meta.url)), 'utf8');
const flat = x => (Array.isArray(x) ? x.flatMap(flat) : x == null || x === false ? [] : [x]);
const h = (tag, attrs, ...kids) => ({ tag, attrs: attrs || {}, kids: flat(kids) });
const text = n => (typeof n === 'string' ? n : n.kids.map(text).join(''));
const all = (n, tag, out = []) => { if (typeof n !== 'string') { if (n.tag === tag) out.push(n); n.kids.forEach(k => all(k, tag, out)); } return out; };
let answer;
const AW = {
  h, icon: () => null, card: (title, ic, x, body) => h('section', {}, title, body), slot() {}, slotDiv: () => h('div'),
  fmtAgo: t => 'ago:' + t, fmtAt: t => 'on ' + t, when: (t, words) => h('time', {}, words(t)), api: async () => answer, act: async (w, fn) => fn(),
  S: {}, hooks: { events: [] }, VIEWS: {}, updateMounted() {},
};
const ctx = { window: { AW }, setTimeout: fn => fn(), Date, console };
vm.runInNewContext(src, ctx);
let failed = 0;
const check = (ok, what, got) => { console.log((ok ? 'ok   ' : 'FAIL ') + what + (ok ? '' : ' :: ' + JSON.stringify(got))); if (!ok) failed++; };
async function card(d) {
  answer = { mode: 'auto', current: '0.1.0', latest: null, checked: null, error: null, message: 'm', refused: null, can_install: false, test_source: false, ...d };
  // A live "update" event makes the card load at once; then it is drawn from that answer.
  AW.hooks.events[0]({ category: 'update' });
  await new Promise(r => setImmediate(r));
  const c = AW.update.card();
  await new Promise(r => setImmediate(r));
  return { buttons: all(c, 'button').map(text), badge: text(all(c, 'span').find(s => /badge/.test(s.attrs.class || '')) || ''), text: text(c) };
}
let c = await card({ state: 'up_to_date' });
check(c.badge === 'Not checked yet' && /Not yet/.test(c.text), 'never looked: the badge does not say "Up to date"', c);
c = await card({ state: 'up_to_date', checked: '2026-12-20T10:00:00Z' });
check(c.badge === 'Up to date' && c.buttons.join() === 'Check now', 'looked: "Up to date", only "Check now"', c);
c = await card({ state: 'failed', latest: '9.0.0', can_install: false, message: 'Run setup again.' });
check(c.buttons.join() === 'Check now' && /Run setup again/.test(c.text), 'too old for the newest version: no "Try again"', c);
c = await card({ state: 'failed', latest: '0.2.0', can_install: true });
check(c.buttons.join() === 'Try again,Check now', 'a failed update that can be tried again: "Try again"', c);
c = await card({ state: 'available', mode: 'notify', latest: '0.2.0', can_install: true });
check(c.buttons.join() === 'Download and install,Check now' && /stays signed in/.test(c.text) && /security test/.test(c.text), 'available: "Download and install" and what it waits for', c);
c = await card({ state: 'ready', latest: '0.2.0', can_install: true });
check(c.buttons[0] === 'Install now', 'ready: "Install now"', c);
c = await card({ state: 'available', latest: '0.2.0' }); // an older service without the field
check(c.buttons.join() === 'Check now', 'no can_install in the answer: no install button', c);
c = await card({ state: 'up_to_date', error: 'The update setting could not be read, so AgentWarden asks before it installs an update. Choose again below.', mode: 'notify', checked: 'x' });
check(/could not be read/.test(c.text), 'an unreadable setting is said on the card', c);
c = await card({ state: 'off', mode: 'off' });
check(c.buttons.length === 0, 'off: no buttons', c);
// What the Protection page gets: nothing while all is well, else one row for each thing to know.
const asks = async d => { await card(d); return AW.update.notice(); };
check(await asks({ state: 'up_to_date' }) === null, 'all is well: nothing on the Protection page');
let r = await asks({ state: 'available', mode: 'notify', latest: '0.3.0', can_install: true, message: 'Version 0.3.0 is available.' });
check(r.length === 1 && r[0].title === 'Version 0.3.0 is available' && r[0].buttons.map(b => b.label).join() === 'Download and install,Open Settings' && /restarts AgentWarden/.test(r[0].text), 'available: a row with the version, what installing does and its button', r);
check(r[0].text === 'Installing restarts AgentWarden for a few seconds.', 'available: the text does not repeat the title', r);
for (const d of [{ state: 'available' }, { state: 'downloading' }, { state: 'ready' }]) check(await asks({ ...d, latest: '0.3.0', can_install: true }) === null, `${d.state}, and updates install by themselves: nothing to decide`);
r = await asks({ state: 'ready', latest: '0.3.0', can_install: true, waiting_for: 'a sandbox', message: 'It installs when nothing is running. Waiting for a sandbox.' });
check(r.length === 1 && r[0].title === 'An update is ready to install' && /Waiting for a sandbox/.test(r[0].text) && r[0].buttons[0].label === 'Install now', 'ready, but it waits for something: a row says for what', r);
r = await asks({ state: 'failed', latest: '9.0.0', message: 'Run setup again.' });
check(r.length === 1 && r[0].text === 'Run setup again.' && r[0].buttons.map(b => b.label).join() === 'Open Settings', 'failed without a way to try again: says what to do', r);
r = await asks({ state: 'up_to_date', refused: { at: new Date().toISOString(), version: '0.4.0', reason: 'its signature is wrong' } });
check(r.length === 1 && r[0].title === 'An update was refused' && /version 0\.4\.0 because its signature is wrong\. Nothing was changed/.test(r[0].text), 'a refusal says which release and why', r);
check(await asks({ state: 'up_to_date', refused: { at: '2020-01-01T00:00:00Z', version: '0.4.0', reason: 'x' } }) === null, 'a refusal of long ago is only in Settings');
console.log(failed ? failed + ' failed' : 'all ok');
process.exit(failed ? 1 : 0);
