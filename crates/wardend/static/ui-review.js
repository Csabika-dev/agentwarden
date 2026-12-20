// AgentWarden dashboard: second opinion (event week). Extends the dashboard only through window.AW.
//
// A page of its own, "Second opinion": the one setting (off, add the local AI's view to
// questions, also refuse what it is sure is harmful), what that does and does not do, and
// whether it is working (GET /api/review, PUT /api/review/config).
//
// AW.review.card() is a note for the Protection page. It is null unless Second opinion is on
// and not working, so the Protection page stays calm.
//
// Everything from the server is inserted as text with AW.h(...), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, patch } = AW;
const PAGE = 'review';

document.head.append(h('style', {}, `
.aw-rv { max-width: 760px; display: flex; flex-direction: column; gap: 16px; }
.aw-rv h1 { font-size: 20px; }
.aw-rv p { margin: 0; }
.aw-rv-body { display: flex; flex-direction: column; gap: 14px; }
.aw-rv-modes { display: grid; gap: 8px; }
.aw-rv-modes .agent-opt .box small { color: var(--muted); font-size: 13px; margin-top: 4px; }
.aw-rv ul { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 4px; font-size: 13.5px; }
.aw-rv .hint { font-size: 12.5px; color: var(--faint); }
`));

const st = {
  info: null,       // GET /api/review
  loadError: null,
  loading: false,
  loadedAt: 0,
  saving: null,     // the choice being saved
};
let timer = null;
let badgeShown = false;

async function load() {
  st.loading = true;
  try { st.info = await api('GET', '/api/review'); st.loadError = null; }
  catch (e) { st.loadError = e.message; }
  st.loading = false; st.loadedAt = Date.now();
  render();
}

async function choose(mode) {
  if (st.saving || !st.info || st.info.mode === mode.id) return;
  st.saving = mode.id; render();
  const r = await act('change Second opinion', () => api('PUT', '/api/review/config', { mode: mode.id }),
    mode.id === 'off' ? 'Second opinion is off' : 'Second opinion is on');
  if (r && r.mode) st.info = r;
  st.saving = null;
  render();
}

// Loads again when what is shown is older than a few seconds, and keeps it fresh while shown.
function fresh() {
  if (!timer) timer = setInterval(() => { if ((document.querySelector('.aw-rv-body') || document.querySelector('.aw-rv-note')) && !document.hidden && !st.saving) load(); }, 15000);
  if (!st.loading && Date.now() - st.loadedAt > 5000) load();
}

const note = (kind, ...kids) => h('div', { class: 'callout' + (kind ? ' ' + kind : '') }, ...kids);
const tile = (k, v, s) => h('div', { class: 'tile' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, String(v)), h('div', { class: 's' }, s));

function numbers(i) {
  const n = i.since_start, all = n.looked + n.without;
  if (!all) return h('p', { class: 'muted', style: 'font-size:13.5px' }, 'Since AgentWarden started, no question has come up that the local AI could look at.');
  return h('div', { class: 'tiles' },
    tile('Looked at', n.looked, 'since AgentWarden started'),
    tile('Warnings added', n.warned, 'the question said what worried it'),
    i.mode === 'refuse' || n.refused ? tile('Refused', n.refused, 'without asking you') : null,
    tile('No second opinion', n.without, 'you were asked as usual'));
}

function view() {
  const i = st.info;
  const intro = h('p', { class: 'muted', style: 'font-size:13.5px' },
    'When AgentWarden is about to ask you whether an AI tool may do something, an AI model on your own PC can look at the action first and say in one sentence what worries it. ',
    'It can only add a warning or refuse. It can never allow anything, and it never takes a question away from you.');
  if (!i) {
    return [intro, st.loadError
      ? note('warn', h('strong', {}, 'The setting could not be loaded. '), st.loadError,
          h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { type: 'button', class: 'btn btn-sm', disabled: st.loading, onclick: load }, AW.icon('refresh'), 'Try again')))
      : h('p', { class: 'muted', role: 'status' }, 'Loading…')];
  }
  const on = i.mode !== 'off';
  const parts = [intro];
  if (!i.ready) {
    parts.push(note(on ? 'warn' : '',
      h('strong', {}, on ? 'Second opinion is on, but it does nothing yet. ' : 'This needs the local AI. '), i.why_not,
      h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { type: 'button', class: 'btn btn-sm', onclick: () => AW.goPage('protection') }, 'Open Protection'))));
  }
  parts.push(h('div', { class: 'aw-rv-modes', role: 'radiogroup', 'aria-label': 'Second opinion' }, i.modes.map(m => h('label', { class: 'agent-opt', key: 'rv-' + m.id },
    h('input', { type: 'radio', name: 'aw-rv-mode', value: m.id, checked: m.id === (st.saving || i.mode), disabled: !!st.saving, 'data-fkey': 'aw-rv-' + m.id, onchange: () => choose(m) }),
    h('span', { class: 'box' }, h('strong', {}, m.name), h('small', {}, m.plain))))));
  if (on && i.ready) {
    parts.push(h('p', { class: 'hint' }, `Using ${i.local_ai.model}, the model you chose for the local AI.`));
    if (i.trouble) parts.push(note('warn', h('strong', {}, 'Most questions get no second opinion right now. '), i.trouble.plain, ' You are asked as usual.'));
    parts.push(numbers(i));
  }
  parts.push(h('div', {},
    h('p', { style: 'font-weight:560; font-size:13.5px; margin-bottom:6px' }, 'Good to know'),
    h('ul', {},
      h('li', {}, 'The local AI can be wrong, and text hidden in a file or website can mislead it. Whatever it says, an action is never allowed because of it.'),
      h('li', {}, 'A question without a warning does not mean the action was checked and found safe. The local AI may have found nothing, been unsure, or not looked at all. Activity shows which.'),
      h('li', {}, `It gets at most ${i.limits.longest_seconds} seconds and answers one question at a time. If the model is slow, busy or not in memory, you are asked without a second opinion.`),
      h('li', {}, 'While this is on, the model stays in your PC’s memory for 5 minutes after AgentWarden last used it, so that the next question is answered in time.'),
      h('li', {}, 'Passwords and keys are removed from an action before the model sees it. The action never leaves this PC.'))));
  return parts;
}

const notWorking = () => !!st.info && st.info.mode !== 'off' && (!st.info.ready || !!st.info.trouble);

function draw(body) {
  patch(body, view());
  // patch keeps a field that has the focus as it is. After a save that did not work, the
  // choice that was clicked must not stay marked.
  const i = st.info;
  if (i) for (const m of i.modes) for (const r of document.querySelectorAll(`[data-fkey="aw-rv-${m.id}"]`)) r.checked = m.id === (st.saving || i.mode);
}

function render() {
  for (const b of document.querySelectorAll('.aw-rv-body')) draw(b);
  // The sidebar is drawn again only when its word changes.
  if (badgeShown !== notWorking()) { badgeShown = notWorking(); AW.renderChrome(); }
}

const page = {
  mount(el) {
    el.append(h('div', { class: 'aw-rv' },
      h('h1', {}, 'Second opinion'),
      AW.card('A second look before you are asked (optional)', 'eye', null, h('div', { class: 'aw-rv-body' }))));
  },
  update(el) {
    fresh();
    const body = el.querySelector('.aw-rv-body');
    if (body) draw(body);
  },
};

// For the Protection page: null unless Second opinion is on and not working.
function card() {
  fresh();
  const i = st.info;
  if (!notWorking()) return null;
  const el = AW.card('Second opinion', 'eye', null, h('div', { class: 'aw-rv-note' },
    note('warn', h('strong', {}, 'Second opinion is on, but questions get none right now. '), i.ready ? i.trouble.plain : i.why_not, ' You are asked as usual.',
      h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { type: 'button', class: 'btn btn-sm', onclick: () => AW.goPage(PAGE) }, 'Open Second opinion')))));
  el._key = 'aw-review-card';
  return el;
}

// The sidebar has a word for it only when the person turned it on and it cannot work.
const badge = () => notWorking() ? h('span', { class: 'badge st-partial', style: 'margin-left:auto' }, 'Not working') : null;

AW.registerPage(PAGE, 'Second opinion', page, { icon: 'eye', badge, order: 50 });
AW.review = { card };
load();
})();
