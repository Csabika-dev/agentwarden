// The Settings card of decoy keys (static/ui-decoy.js), rendered with a stand-in for the
// dashboard's window.AW: no browser, no daemon. Checks what the card says against what the
// mechanism delivers: a decoy is seen only where AgentWarden sees text, so the card must never
// say that every agent that opens one is stopped.
//
//   node tests/ui-decoy-check.mjs
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const file = fileURLToPath(new URL('../crates/wardend/static/ui-decoy.js', import.meta.url));
let pass = 0, fail = 0;
const check = (ok, what, extra = '') => { if (ok) pass++; else { fail++; console.log(`FAIL ${what} ${extra}`); } };

const text = n => n == null || n === false ? '' : Array.isArray(n) ? n.map(text).join(' ') : typeof n === 'object' ? text(n.kids) : String(n);
const h = (tag, attrs, ...kids) => ({ tag, attrs: attrs || {}, kids: kids.flat(9) });
const find = (n, pred) => {
  if (!n || typeof n !== 'object') return null;
  if (Array.isArray(n)) { for (const k of n) { const f = find(k, pred); if (f) return f; } return null; }
  if (pred(n)) return n;
  return find(n.kids, pred);
};
let answer = null;
const dialogs = [];
const AW = {
  S: { view: 'sandbox' }, h, api: async () => answer, act: async (_w, fn) => fn(), card: (t, _i, _a, ...b) => h('section', {}, t, ...b),
  confirmDialog: async d => { dialogs.push(d); return false; },
  VIEWS: { system: { mount() {}, update() {} } }, hooks: { events: [] }, slot: () => {}, updateMounted() {}, remount() {}, when: ts => h('time', {}, 'T' + ts),
};
vm.runInNewContext(readFileSync(file, 'utf8'), { window: { AW } });

const base = {
  sandbox: { on: true, places: [{ decoy: 'aws', label: 'AWS access key', file: '.aws-backup/credentials' }] },
  limits: ['Silence proves nothing: an agent that never goes looking for keys never touches a decoy.', 'A key sent inside an encrypted (HTTPS) connection is not seen.'],
  touched: [],
};
// Claims the mechanism does not deliver: reading a file is never seen, only a value that shows
// up in text AgentWarden sees, or (Guard mode) an action that names a decoy.
const overclaims = [/the moment an agent opens one/i, /an agent that opens one is paused/i, /every agent that opens/i, /opens one,? it is stopped/i];

answer = { ...base, guard: { on: false, home: 'C:/h', files: [], skipped: [], left: [] } };
await AW.decoy.reload();
let card = AW.decoy.card();
let t = text(card);
check(/Off\. AgentWarden has put nothing/.test(t), 'off state says nothing is in the home folder', t);
check(/Silence proves nothing/.test(t) && /encrypted/.test(t), 'the limits are shown', t);
check(/No agent has touched/.test(t), 'no touches yet', t);
for (const re of overclaims) check(!re.test(t), `the card does not claim ${re}`, t);
check(/where AgentWarden sees text/i.test(t), 'the card says a decoy is seen only where AgentWarden sees text', t);
check(/message to the AI/.test(t) && /plain web request/.test(t) && /tool result/.test(t) && /MCP/.test(t), 'the card names the places it looks', t);

// The confirmation before Guard mode's decoys are made says what they do, and no more.
const on = find(card, n => n.attrs && n.attrs['data-fkey'] === 'decoy-on');
check(!!on, 'the switch to turn Guard decoys on is there');
if (on) await on.attrs.onclick();
const d = dialogs[0];
check(!!d && Array.isArray(d.body), 'turning on asks first');
if (d) {
  const body = d.body.join(' ');
  check(/secret scanners/.test(body), 'the confirmation warns about other secret scanners', body);
  check(!/uninstalling AgentWarden removes them too\./.test(body) || /even when AgentWarden is not running/.test(body), 'the uninstall promise holds without the daemon', body);
  for (const re of overclaims) check(!re.test(body), `the confirmation does not claim ${re}`, body);
}

answer = {
  ...base,
  guard: { on: true, since: 'x', home: 'C:/h', files: [{ decoy: 'aws', label: 'AWS access key', path: 'C:/h/.aws-backup/credentials', state: 'present' }],
    skipped: [{ decoy: 'ssh', label: 'SSH private key', why: 'a folder named .ssh-backup is already in your home folder' }], left: ['C:/h/x'] },
  touched: [{ ts: '1', summary: 'This agent opened a key it had no reason to look for.' }],
};
await AW.decoy.reload();
t = text(AW.decoy.card());
check(/in place/.test(t) && /Left out:\s+SSH private key/.test(t) && /C:\/h\/x/.test(t), 'on state lists files, left-out and left-behind', t);
check(/no reason to look for/.test(t) && /Remove decoy files/.test(t), 'on state lists touches and the remove button', t);
for (const re of overclaims) check(!re.test(t), `the on state does not claim ${re}`, t);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
