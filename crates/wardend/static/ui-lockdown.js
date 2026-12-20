// AgentWarden dashboard: emergency lockdown (event week). Extends the dashboard only through window.AW.
//
// window.AW.lockdown = { control(), banner(), on() } for the Protection page:
//   control()  the switch: "Lockdown" while it is off, what was stopped and "End lockdown" while
//              it is on, and "Resume them" for the sandboxes a lockdown left paused. Always an element.
//   banner()   the notice (lockdown is on, it was lost at the last start, or its file could not be
//              deleted). This script already shows it above every page, because nearly every button
//              in the dashboard is refused while lockdown is on. So banner() returns the notice only
//              where that was not possible, and null otherwise: placing it is always safe and never
//              shows it twice.
//   on()       true or false from the last state loaded, null before the first one.
// Both are built from the last state this script loaded; it reloads the state every few seconds
// and on every lockdown event, and then asks the mounted page to update.
// Every element is built with AW.h (no innerHTML).
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, icon, toast, patch, confirmDialog, fmtTime } = AW;

const LS_LOST = 'agentwarden.lockdownLostSeen';
let st = null;        // the last answer of GET /api/lockdown
let tools = 0;        // how many AI tools outside a sandbox Guard mode protects
let reaches = false;  // whether this daemon's Guard mode refuses during lockdown (see load)
let shown = '';       // both as text, to notice changes
let hidden = '';      // the "lockdown was lost" notice the person closed
try { hidden = localStorage.getItem(LS_LOST) || ''; } catch (_) { /* private mode: the notice comes back after a reload */ }

const many = (n, one, more) => `${n} ${n === 1 ? one : more}`;
const nameOf = id => { const sb = st && (st.sandboxes || []).find(s => s.id === id); return (sb && sb.name) || id; };
const problems = () => ((st && st.steps) || []).filter(s => !s.ok);
const lostKey = () => (st && st.lost ? `${st.lost.seq}@${st.lost.at}` : '');

async function load() {
  if (AW.S.unauth || AW.S.online === false) return;
  let next, guard = null;
  try { next = await api('GET', '/api/lockdown'); } catch (_) { return; }
  try { guard = await api('GET', '/api/guard/state'); } catch (_) { /* Guard mode is not there: no tool is protected */ }
  const n = guard && Array.isArray(guard.protected) ? guard.protected.length : 0;
  // A Guard core that asks the lockdown adviser also reports `lockdown` in its state; an older
  // one lets the tools go on, and the page must not say they are stopped.
  const r = !!guard && typeof guard.lockdown === 'boolean';
  // Redraw only when something changed: the mounted page is asked to update, and that is not free.
  const text = JSON.stringify([next, n, r]);
  if (text === shown) return;
  st = next; tools = n; reaches = r; shown = text;
  mountBanner();
  setTimeout(AW.updateMounted, 0);
}

function took(r) {
  st = r; shown = '';
  mountBanner(); AW.updateMounted(); AW.refreshSandboxes();
}

async function start() {
  // One click, no question first: this is the emergency stop, and it destroys nothing.
  const r = await act('start lockdown', () => api('POST', '/api/lockdown/start', { by: 'dashboard' }));
  if (!r) return;
  took(r);
  const frozen = (r.steps || []).filter(s => s.outcome === 'frozen').length;
  const bad = problems();
  if (bad.length) toast('error', 'Lockdown is on, but not everything was stopped', bad.map(s => (s.sandbox ? nameOf(s.sandbox) + ': ' : '') + s.note).join(' '), 'Look at the list on the Protection page.');
  else toast('ok', 'Lockdown is on', [frozen ? `${many(frozen, 'sandbox was', 'sandboxes were')} frozen and cut off.` : '', tools && reaches ? 'Protected AI tools are told to stop.' : ''].filter(Boolean).join(' '));
}

async function end() {
  const ok = await confirmDialog({ title: 'End lockdown?', confirm: 'End lockdown',
    body: [tools && reaches ? 'Protected AI tools may run commands and change files again right away.' : 'Agents can be started again right away.',
      'Sandboxes stay paused. Look at what each one did, then resume it yourself, or stop it.'] });
  if (!ok) return;
  const r = await act('end lockdown', () => api('POST', '/api/lockdown/end', { by: 'dashboard' }), 'Lockdown ended');
  if (r) took(r);
}

// The lockdown file could not be deleted when lockdown ended: ending again tries once more.
async function removeFile() {
  const r = await act('delete the lockdown file', () => api('POST', '/api/lockdown/end', { by: 'dashboard' }));
  if (!r) return;
  took(r);
  if (r.file_left) toast('error', 'The lockdown file is still there', 'Another program is using it.', 'Close programs that may have the file open (a backup, an editor), then try again. Or delete lockdown.json in AgentWarden\'s data folder yourself.');
  else toast('ok', 'The lockdown file is deleted');
}

async function resumeAll() {
  const ids = (st && st.still_paused) || [];
  if (!ids.length) return;
  const ok = await confirmDialog({ title: `Resume ${many(ids.length, 'sandbox', 'sandboxes')}?`, confirm: 'Resume them', danger: false,
    body: ['These agents were frozen by the lockdown and carry on exactly where they stopped:', h('ul', {}, ids.map(id => h('li', {}, nameOf(id))))] });
  if (!ok) return;
  const res = await Promise.allSettled(ids.map(id => api('POST', `/api/sandboxes/${encodeURIComponent(id)}/resume`, {})));
  const failed = ids.filter((_, i) => res[i].status === 'rejected');
  if (failed.length) toast('error', `Couldn't resume ${many(failed.length, 'sandbox', 'sandboxes')}`, failed.map(nameOf).join(', '), 'Open the sandbox and use Resume there, or stop it.');
  else toast('ok', 'Resumed', many(ids.length, 'sandbox carries on.', 'sandboxes carry on.'));
  AW.refreshSandboxes(); shown = ''; load();
}

// What lockdown does about AI tools outside a sandbox. It must not promise a stop where no tool asks AgentWarden.
const guardLine = () => (!tools
  ? 'No AI tool outside a sandbox is protected by AgentWarden, so lockdown stops sandboxes only.'
  : reaches
    ? 'Protected AI tools are told to stop: new commands and file changes are refused when the tool asks. A command that is already running continues.'
    : 'This version of AgentWarden does not stop your protected AI tools during lockdown, only sandboxes. Close the AI tools yourself if they must stop.');

// What lockdown does not stop. Said every time: Guard mode is not a wall.
const limits = () => h('div', { class: 'hint' }, 'Lockdown cannot stop a command that an AI tool has already started, a tool that ignores AgentWarden\'s checks, or AI tools that run in the cloud. Close such a tool yourself.');

function stepList() {
  const rows = ((st && st.steps) || []).filter(s => s.name === 'sandbox');
  if (!rows.length) return null;
  const word = { frozen: 'frozen', stopped: 'stopped', idle: 'was not running', failed: 'NOT frozen', no_answer: 'NOT frozen yet' };
  return h('ul', {}, rows.map(s => h('li', { key: s.sandbox, class: s.ok ? null : 'tone-danger' }, `${nameOf(s.sandbox)}: ${word[s.outcome] || s.outcome}`, s.ok ? null : `. ${s.note}`)));
}

// One notice: icon, text, buttons. On a narrow screen the buttons go below the text.
const bar = (ic, text, buttons) => h('div', { class: 'banner offline', role: 'alert', style: 'flex-wrap:wrap' }, icon(ic),
  h('div', { style: 'flex:1 1 260px;min-width:0' }, text), h('div', { class: 'row' }, buttons));

function notice() {
  if (!st) return null;
  if (st.on) {
    const bad = problems();
    const refused = (st.refused && st.refused.actions) || 0;
    const frozen = (st.sandboxes || []).some(s => s.status === 'paused');
    return bar('lock', [
      h('strong', {}, st.since ? `Lockdown is on since ${fmtTime(st.since)}. ` : 'Lockdown is on. '),
      frozen ? 'Sandboxes are frozen and cut off. ' : 'Sandboxes are cut off, and no agent can be started. ',
      guardLine(),
      refused ? ` ${many(refused, 'action of an AI tool was', 'actions of AI tools were')} refused so far.` : null,
      st.found ? ' AgentWarden found a lockdown file when it started; its own records do not show that you started this lockdown.' : null,
      bad.length ? h('div', { class: 'tone-danger' }, bad.map(s => (s.sandbox ? nameOf(s.sandbox) + ': ' : '') + s.note).join(' ')) : null],
      h('button', { type: 'button', class: 'btn btn-sm', onclick: end }, icon('unlock'), 'End lockdown'));
  }
  if (st.file_left) {
    return bar('alert', [h('strong', {}, 'Lockdown is off, but its file could not be deleted. '),
      'Another program is using lockdown.json in AgentWarden\'s data folder. While the file is there, protected AI tools are refused again whenever AgentWarden is not running.'],
      h('button', { type: 'button', class: 'btn btn-sm', onclick: removeFile }, 'Try again'));
  }
  if (st.lost && lostKey() !== hidden) {
    const why = { damaged: 'The lockdown file could not be read when AgentWarden started', changed: 'Lockdown was on when AgentWarden last stopped, but its file was changed to "off"' }[st.lost.cause]
      || 'Lockdown was on when AgentWarden last stopped, but its file is gone';
    const close = () => { hidden = lostKey(); try { localStorage.setItem(LS_LOST, hidden); } catch (_) { /* ignore */ } mountBanner(); AW.updateMounted(); };
    return bar('alert', [h('strong', {}, 'Lockdown is OFF. '), `${why}, so it is no longer on. If you did not end it yourself, start it again.`], [
      h('button', { type: 'button', class: 'btn btn-sm btn-danger', onclick: start }, icon('lock'), 'Start lockdown'),
      h('button', { type: 'button', class: 'btn btn-sm', onclick: close }, 'I ended it myself')]);
  }
  return null;
}

function control() {
  if (!st) return h('div', { class: 'muted' }, 'Loading the lockdown switch…');
  if (st.on) {
    return h('div', { class: 'callout bad' },
      h('div', { class: 'row' }, h('strong', { class: 'grow' }, 'While lockdown is on'),
        h('button', { type: 'button', class: 'btn', onclick: end }, icon('unlock'), 'End lockdown')),
      stepList(),
      h('div', {}, 'Nothing new can be started, resumed or changed until you end lockdown. You can still look at everything, stop a sandbox, and remove protection from a tool.'),
      limits());
  }
  const paused = st.still_paused || [];
  return h('div', {},
    h('div', { class: 'row' },
      h('button', { type: 'button', class: 'btn-stop', onclick: start, title: 'Freeze every sandbox and refuse everything new' }, icon('lock'), 'Lockdown: stop everything'),
      h('span', { class: 'muted grow' }, 'One click freezes every sandbox, cuts its network and AI access, and answers every waiting question with "no". ', guardLine(), ' Nothing is deleted, and you end it here.')),
    paused.length ? h('div', { class: 'callout warn', style: 'margin-top:10px' },
      h('div', { class: 'row' }, h('span', { class: 'grow' }, `${many(paused.length, 'sandbox is', 'sandboxes are')} still paused from the lockdown: ${paused.map(nameOf).join(', ')}.`),
        h('button', { type: 'button', class: 'btn btn-sm', onclick: resumeAll }, icon('play'), paused.length === 1 ? 'Resume it' : 'Resume them'))) : null,
    limits());
}

// The notice above every page, next to the dashboard's own "offline" banner.
function mountBanner() {
  let slot = AW.$('#lockdownBanner');
  if (!slot) {
    const anchor = AW.$('#offline');
    if (!anchor) return;
    slot = h('div', { id: 'lockdownBanner' });
    anchor.after(slot);
  }
  patch(slot, notice());
}

AW.lockdown = { control, banner: () => (AW.$('#lockdownBanner') ? null : notice()), on: () => (st ? !!st.on : null) };
AW.hooks.events.push(e => { if (e && e.category === 'lockdown') load(); });
load();
setInterval(load, 4000);
})();
