// AgentWarden dashboard: the system's own notification when a question waits (Linux and macOS;
// on Windows the icon next to the clock tells it). Extends the dashboard only through window.AW.
// One card in Settings: the switch, or why this system cannot show notifications.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, card } = AW;

let data = null;     // the last answer of GET /api/notify
let failed = null;   // why the last load did not work
let loading = false;
let busy = false;    // the switch is being saved

function redraw() { if (AW.S.view === 'system') AW.updateMounted(); }

async function load() {
  if (loading) return;
  loading = true;
  try { data = await api('GET', '/api/notify'); failed = null; }
  catch (err) { failed = (err && err.message) || 'The AgentWarden service could not be reached.'; }
  loading = false;
  redraw();
}

async function turn(on) {
  if (busy) return;
  busy = true; redraw();
  const r = await act(on ? 'turn notifications on' : 'turn notifications off', () => api('PUT', '/api/notify', { on }), on ? 'Notifications are on' : 'Notifications are off');
  busy = false;
  if (r && typeof r === 'object') data = r;
  redraw();
}

function cardEl() {
  const body = [];
  if (failed) body.push(h('div', { class: 'callout bad' }, `Couldn't load this: ${failed}`));
  else if (!data) body.push(h('p', { class: 'muted' }, 'Loading\u2026'));
  else if (!data.available) body.push(h('p', {}, String(data.why || 'This system has no program that shows notifications.')), h('p', { class: 'muted' }, 'Questions wait in this dashboard either way.'));
  else body.push(
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!data.on, disabled: busy, 'data-fkey': 'notify-on', onchange: ev => turn(ev.target.checked) }), 'Show a notification when a question is waiting'),
    h('p', { class: 'muted' }, 'It says which AI tool asks and one short sentence, such as "Claude Code wants to read your SSH keys". Never the command, and no secrets. At most one every ten seconds.'),
    AW.osName() === 'macOS' ? h('p', { class: 'muted' }, 'macOS shows it under the name "Script Editor". If you see none, allow it in System Settings > Notifications.') : null,
    data.problem ? h('div', { class: 'callout warn' }, String(data.problem)) : null);
  return card('Notifications', 'approval', null, ...body);
}

// Settings: before the other cards of the group "Protection".
const sys = AW.VIEWS.system;
if (sys) {
  const mount = sys.mount, update = sys.update;
  sys.mount = function (el, sb) {
    mount.call(this, el, sb);
    if (!(AW.settingsSlot && AW.settingsSlot('protection', 'notify', 5))) el.append(h('div', { class: 'section', 'data-slot': 'notify' }));
    data = failed = null; // asked again each time the page is opened
  };
  sys.update = function (el, sb) {
    if (update) update.call(this, el, sb);
    // Which system this is comes with the first status, maybe after the page was opened.
    const here = !AW.onWindows();
    if (here && !data && !failed) load();
    AW.slot(el, 'notify', here ? cardEl() : null);
  };
}
if (AW.S.view === 'system') AW.remount();
})();
