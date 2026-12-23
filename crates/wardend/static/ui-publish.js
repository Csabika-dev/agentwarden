// AgentWarden dashboard: publish guard (event week, part P). Extends the dashboard only
// through window.AW. One card in Settings: the destinations you said yes to, per project, and
// a way to forget them. Folder names and addresses came from AI tools' commands, so they are
// inserted as text (AW.h), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, card, confirmDialog } = AW;
const fold = AW.fold || ((key, label, ...kids) => h('details', {}, h('summary', {}, label), ...kids));

let data = null;     // the last answer of GET /api/publish
let failed = null;   // why the last load did not work
let loading = false;

function redraw() { if (AW.S.view === 'system') AW.updateMounted(); }

async function load() {
  if (loading) return;
  loading = true;
  try { data = await api('GET', '/api/publish'); failed = null; }
  catch (err) { failed = (err && err.message) || 'The AgentWarden service could not be reached.'; }
  loading = false;
  redraw();
}

async function forget(p, d) {
  const what = d ? String(d.shown || d.address || '') : 'every destination of this project';
  const yes = await confirmDialog({
    title: d ? 'Ask again before sending code there?' : 'Ask again for this project?',
    confirm: d ? 'Ask again' : 'Ask again for all',
    body: [`AgentWarden forgets that you allowed ${what} for "${String(p.folder || '')}". The next time an AI tool sends this project's code there, it asks you first.`],
  });
  if (!yes) return;
  const r = await act('forget this destination', () => api('POST', '/api/publish/forget', d ? { project: p.key, address: d.address } : { project: p.key }), 'Forgotten. AgentWarden asks again');
  if (r) load();
}

function projectBlock(p) {
  const dests = Array.isArray(p.destinations) ? p.destinations : [];
  return h('div', { class: 'section', key: 'pub-' + String(p.key || '') },
    h('div', { class: 'row' },
      h('code', { title: String(p.folder || '') }, String(p.folder || '')),
      h('span', { class: 'spacer' }),
      dests.length > 1 ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'pub-all-' + String(p.key || ''), onclick: () => forget(p, null) }, 'Ask again for all') : null),
    h('ul', { style: 'margin:4px 0;padding-left:20px;font-size:13px' }, dests.map(d => h('li', {},
      String(d.shown || d.address || ''), ' ',
      h('span', { class: 'muted' }, `(you said yes ${d.from === 'sandbox' ? 'for a sandbox' : 'for an AI tool'}, ${String(d.added || '').slice(0, 10)}) `),
      h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'pub-one-' + String(p.key || '') + '-' + String(d.address || ''), onclick: () => forget(p, d) }, 'Ask again')))));
}

// Version 0.2.1 saved an address after a No too. The service leaves those out once, and for a
// month the card says why a question comes again that somebody has already answered.
const SAID_FOR_MS = 30 * 24 * 3600 * 1000;
function forgottenLine() {
  const f = data && data.forgotten, at = new Date(f ? f.ts : NaN), n = Number(f && f.removed) || 0;
  if (n < 1 || !(Date.now() - at < SAID_FOR_MS)) return null;
  const day = at.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  return h('p', { class: 'muted' }, `AgentWarden forgot ${n === 1 ? 'one saved address' : n.toLocaleString() + ' addresses'} on ${day}, because an older version also saved an address when you said No. ${n === 1 ? 'It is' : 'Each one is'} asked about once more.`);
}

// The card, or null when there is nothing to say. opts.always: also show it while the list
// is empty (Settings does, so the person can see that this exists).
function cardEl(opts) {
  const projects = data && Array.isArray(data.projects) ? data.projects : [];
  if (!projects.length && !(opts && opts.always)) return null;
  const body = [];
  body.push(h('p', { class: 'muted' },
    'AgentWarden asks you before an AI tool sends a project to a new place, publishes it, or deletes something outside this PC. A push to a place the project already used does not ask.'));
  if (failed && !data) body.push(h('div', { class: 'callout bad' }, `Couldn't load this: ${failed}`));
  else if (!data) body.push(h('p', { class: 'muted' }, 'Loading…'));
  else if (!projects.length) body.push(h('p', {}, 'No places allowed yet. When you say yes to a new one, it is listed here.'));
  else body.push(h('p', {}, 'Places you said yes to. A push there no longer asks as new. Forced pushes, publishing and deleting still ask.'));
  for (const p of projects) body.push(projectBlock(p));
  body.push(forgottenLine());
  body.push(fold('publish-limits', 'What this cannot do',
    h('p', {}, 'AgentWarden sees only the commands an AI tool reports before it runs them. It does not recognise a script or program that sends files by itself. In a sandbox, only Claude Code reports its commands: other programs there are limited by the sandbox\'s network rules alone. Once something is sent or published, AgentWarden cannot take it back.')));
  return card('Where your projects are sent', 'shield', null, ...body);
}

AW.publish = { card: cardEl, reload: load };

// Settings: one card in the group "Protection".
const sys = AW.VIEWS.system;
if (sys) {
  const mount = sys.mount, update = sys.update;
  sys.mount = function (el, sb) {
    mount.call(this, el, sb);
    if (!(AW.settingsSlot && AW.settingsSlot('protection', 'publish', 30))) el.append(h('div', { class: 'section', 'data-slot': 'publish' }));
    load();
  };
  sys.update = function (el, sb) {
    if (update) update.call(this, el, sb);
    AW.slot(el, 'publish', cardEl({ always: true }));
  };
}
AW.hooks.events.push(e => { if (e && e.category === 'publish') load(); });
if (AW.S.view === 'system') AW.remount();
})();
