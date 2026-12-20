// AgentWarden dashboard: emergency lockdown (event week). Extends the dashboard only through window.AW.
//
// window.AW.lockdown = { control(), banner() } for the Protection page:
//   control()  the switch: "Lockdown" while it is off, the state and "End lockdown" while it is on,
//              and "Resume them" for the sandboxes a lockdown left paused. Always an element.
//   banner()   what the person must know right now: lockdown is on, or it was lost at the last
//              start. null when there is nothing to say.
// Both are built from the last state this script loaded; it reloads the state every few seconds
// and on every lockdown event, and then asks the mounted page to update.
// While lockdown is on, nearly every button in the dashboard is refused, so this script also shows
// the banner above every page. Every element is built with AW.h (no innerHTML).
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, icon, toast, patch, confirmDialog, fmtTime } = AW;

let st = null;        // the last answer of GET /api/lockdown
let shown = '';       // that answer as text, to notice changes
let hidden = 0;       // the "lockdown was lost" notice the person closed (its record number)

const many = (n, one, more) => `${n} ${n === 1 ? one : more}`;
const nameOf = id => { const sb = st && (st.sandboxes || []).find(s => s.id === id); return (sb && sb.name) || id; };
const problems = () => ((st && st.steps) || []).filter(s => !s.ok);

async function load() {
  if (AW.S.unauth || AW.S.online === false) return;
  let next;
  try { next = await api('GET', '/api/lockdown'); } catch (_) { return; }
  // Redraw only when something changed: the mounted page is asked to update, and that is not free.
  const text = JSON.stringify(next);
  if (text === shown) return;
  st = next; shown = text;
  mountBanner();
  setTimeout(AW.updateMounted, 0);
}

async function start() {
  // One click, no question first: this is the emergency stop, and it destroys nothing.
  const r = await act('start lockdown', () => api('POST', '/api/lockdown/start', { by: 'dashboard' }));
  if (!r) return;
  st = r; shown = JSON.stringify(r);
  mountBanner(); AW.updateMounted(); AW.refreshSandboxes();
  const frozen = (r.steps || []).filter(s => s.outcome === 'frozen').length;
  const bad = problems();
  if (bad.length) toast('error', 'Lockdown is on, but not everything was stopped', bad.map(s => (s.sandbox ? nameOf(s.sandbox) + ': ' : '') + s.note).join(' '), 'Look at the list on the Protection page.');
  else toast('ok', 'Lockdown is on', frozen ? `${many(frozen, 'sandbox was', 'sandboxes were')} frozen and cut off. Protected AI tools are told to stop.` : 'Protected AI tools are told to stop.');
}

async function end() {
  const ok = await confirmDialog({ title: 'End lockdown?', confirm: 'End lockdown',
    body: ['Protected AI tools may run commands and change files again right away.',
      'Sandboxes stay paused. Look at what each one did, then resume it yourself, or stop it.'] });
  if (!ok) return;
  const r = await act('end lockdown', () => api('POST', '/api/lockdown/end', { by: 'dashboard' }), 'Lockdown ended');
  if (!r) return;
  st = r; shown = JSON.stringify(r);
  mountBanner(); AW.updateMounted(); AW.refreshSandboxes();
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

// What lockdown does not stop. Said every time: Guard mode is not a wall.
const limits = () => h('div', { class: 'hint' }, 'Lockdown cannot stop a command that an AI tool has already started, a tool that ignores AgentWarden\'s checks, or AI tools that run in the cloud. Close such a tool yourself.');

function stepList() {
  const rows = ((st && st.steps) || []).filter(s => s.name === 'sandbox');
  if (!rows.length) return null;
  const word = { frozen: 'frozen', stopped: 'stopped', idle: 'was not running', failed: 'NOT frozen', no_answer: 'NOT frozen yet' };
  return h('ul', {}, rows.map(s => h('li', { key: s.sandbox, class: s.ok ? null : 'tone-danger' }, `${nameOf(s.sandbox)}: ${word[s.outcome] || s.outcome}`, s.ok ? null : `. ${s.note}`)));
}

function banner() {
  if (!st) return null;
  if (st.on) {
    const bad = problems();
    const refused = (st.refused && st.refused.actions) || 0;
    return h('div', { class: 'banner offline', role: 'alert' }, icon('lock'),
      h('div', { class: 'grow' },
        h('strong', {}, `Lockdown is on since ${fmtTime(st.since)}. `),
        'Sandboxes are frozen and cut off. Protected AI tools are told to stop: new commands and file changes are refused when the tool asks. A command that is already running continues.',
        refused ? ` ${many(refused, 'action of an AI tool was', 'actions of AI tools were')} refused so far.` : null,
        bad.length ? h('div', { class: 'tone-danger' }, bad.map(s => (s.sandbox ? nameOf(s.sandbox) + ': ' : '') + s.note).join(' ')) : null),
      h('button', { type: 'button', class: 'btn btn-sm', onclick: end }, icon('unlock'), 'End lockdown'));
  }
  if (st.lost && st.lost.seq !== hidden) {
    const why = { damaged: 'The lockdown file could not be read when AgentWarden started', changed: 'Lockdown was on when AgentWarden last stopped, but its file was changed to "off"' }[st.lost.cause]
      || 'Lockdown was on when AgentWarden last stopped, but its file is gone';
    return h('div', { class: 'banner offline', role: 'alert' }, icon('alert'),
      h('div', { class: 'grow' }, h('strong', {}, 'Lockdown is OFF. '), `${why}, so it is no longer on. If you did not end it yourself, start it again.`),
      h('button', { type: 'button', class: 'btn btn-sm btn-danger', onclick: start }, icon('lock'), 'Start lockdown'),
      h('button', { type: 'button', class: 'btn btn-sm', onclick: () => { hidden = st.lost.seq; mountBanner(); AW.updateMounted(); } }, 'I ended it myself'));
  }
  return null;
}

function control() {
  if (!st) return h('div', { class: 'muted' }, 'Loading the lockdown switch…');
  if (st.on) {
    return h('div', { class: 'callout bad' },
      h('div', { class: 'row' }, h('strong', { class: 'grow' }, `Lockdown is on since ${fmtTime(st.since)}`),
        h('button', { type: 'button', class: 'btn', onclick: end }, icon('unlock'), 'End lockdown')),
      stepList(),
      h('div', {}, 'Nothing new can be started, resumed or changed until you end lockdown. You can still look at everything, stop a sandbox, and remove protection from a tool.'),
      limits());
  }
  const paused = st.still_paused || [];
  return h('div', {},
    h('div', { class: 'row' },
      h('button', { type: 'button', class: 'btn-stop', onclick: start, title: 'Freeze every sandbox and tell every protected AI tool to stop' }, icon('lock'), 'Lockdown: stop everything'),
      h('span', { class: 'muted grow' }, 'One click freezes every sandbox, cuts its network and AI access, answers every waiting question with "no", and tells protected AI tools to stop. Nothing is deleted, and you end it here.')),
    paused.length ? h('div', { class: 'callout warn', style: 'margin-top:10px' },
      h('div', { class: 'row' }, h('span', { class: 'grow' }, `${many(paused.length, 'sandbox is', 'sandboxes are')} still paused from the lockdown: ${paused.map(nameOf).join(', ')}.`),
        h('button', { type: 'button', class: 'btn btn-sm', onclick: resumeAll }, icon('play'), paused.length === 1 ? 'Resume it' : 'Resume them'))) : null,
    limits());
}

// The banner above every page, next to the dashboard's own "offline" banner.
function mountBanner() {
  let slot = AW.$('#lockdownBanner');
  if (!slot) {
    const anchor = AW.$('#offline');
    if (!anchor) return;
    slot = h('div', { id: 'lockdownBanner' });
    anchor.after(slot);
  }
  patch(slot, banner());
}

AW.lockdown = { control, banner };
AW.hooks.events.push(e => { if (e && e.category === 'lockdown') load(); });
load();
setInterval(load, 4000);
})();
