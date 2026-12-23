// AgentWarden dashboard: the page "Local AI". Extends the dashboard only through window.AW.
//
// Step 1 is the local AI itself (AW.localai.card(), ui-localai.js): it reads what the person
// asks an AI tool for. Step 2 is the second opinion (event week): the same model looks at an
// action before the person is asked about it (GET /api/review, PUT /api/review/config). Below
// that stands what it did lately, and folded what it cannot do.
//
// For the Protection page: AW.review.row() is the one-line "Local AI" of its settings, and
// AW.review.notice() a row for "Needs your decision" (see ui-guard.js), null unless something
// was turned on and does not work.
//
// Everything from the server is inserted as text with AW.h(...), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, patch } = AW;
const PAGE = 'review';
const fold = (AW.guard && AW.guard.fold) || ((id, label, ...body) => h('details', {}, h('summary', {}, label), ...body));

document.head.append(h('style', {}, `
.aw-rv { max-width: 920px; display: flex; flex-direction: column; gap: 16px; }
.aw-rv > * { min-width: 0; }
.aw-rv h1 { font-size: 20px; line-height: 28px; }
.aw-rv h2 { flex: 1; display: flex; align-items: center; gap: 8px; font-size: 15px; line-height: 22px; }
.aw-rv p { margin: 0; max-width: 92ch; overflow-wrap: anywhere; }
.aw-rv .aw-rv-lead { margin-top: 2px; color: var(--muted); }
.aw-rv .card { padding: 16px 20px; }
.aw-rv .card-head { margin-bottom: 8px; }
.aw-rv .badge { font-size: 12px; } .aw-rv .callout { font-size: 14px; }
.aw-rv .hint { font-size: 13px; line-height: 19px; color: var(--muted); }
.aw-rv-body { display: flex; flex-direction: column; gap: 12px; }
.aw-rv-body:empty { display: none; }
.aw-rv-modes { display: grid; gap: 8px; }
.aw-rv-modes .agent-opt .box small { color: var(--muted); font-size: 13px; line-height: 19px; margin-top: 2px; max-width: 92ch; }
.aw-rv ul { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 4px; }
.aw-rv .aw-rv-log { list-style: none; padding: 0; gap: 0; font-size: 13px; line-height: 19px; }
.aw-rv-log > li { max-width: none; }
.aw-rv-log li { display: grid; grid-template-columns: 96px minmax(0,1fr); gap: 2px 12px; padding: 8px 0; border-top: 1px solid var(--border); overflow-wrap: anywhere; }
.aw-rv-log li:first-child { border-top: 0; } .aw-rv-log li:last-child { padding-bottom: 0; }
.aw-rv-log time { color: var(--muted); }
@media (max-width: 560px) { .aw-rv .card { padding: 14px 16px; } .aw-rv-log li { grid-template-columns: minmax(0,1fr); } .aw-rv .btn { height: 44px; } }
`));

const LATELY = 5; // events shown under "What it did lately"
const st = {
  info: null,       // GET /api/review
  loadError: null,
  loading: false,
  loadedAt: 0,
  saving: null,     // the choice being saved
  events: [],       // the last things the local AI did, newest first
};
let timer = null;
let badgeShown = false;

async function load() {
  st.loading = true;
  const first = !st.info;
  try { st.info = await api('GET', '/api/review'); st.loadError = null; }
  catch (e) { st.loadError = e.message; }
  if (document.querySelector('.aw-rv-body')) await loadEvents();
  st.loading = false; st.loadedAt = Date.now();
  render();
  if (first && st.info && AW.updateMounted) AW.updateMounted(); // the row on the Protection page
}
async function loadEvents() {
  const of = async category => { try { const l = await api('GET', `/api/events?category=${category}&limit=20`); return Array.isArray(l) ? l : []; } catch (_) { return []; } };
  const all = (await Promise.all([of('review'), of('expect')])).flat();
  // What the person set is not something the local AI did.
  st.events = all.filter(e => e && e.summary && e.action !== 'review.config').sort((a, b) => b.seq - a.seq).slice(0, LATELY);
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

// Loads again when what is shown is older than this, and keeps the page fresh while it is shown.
function fresh(ms) {
  if (!timer) timer = setInterval(() => { if (document.querySelector('.aw-rv-body') && !document.hidden && !st.saving) load(); }, 15000);
  if (!st.loading && Date.now() - st.loadedAt > ms) load();
}

const note = (kind, ...kids) => h('div', { class: 'callout' + (kind ? ' ' + kind : '') }, ...kids);
/** The local AI's own state, from its part; null while it is not known or not there. */
const localAi = () => (AW.localai && AW.localai.status ? AW.localai.status() : null);

/** What was turned on and does not work, as { title, text }: the local AI first, then the second opinion. */
function trouble() {
  const ai = localAi(), i = st.info, second = !!i && i.mode !== 'off', usual = ' You are asked as usual.';
  if (ai && ai.enabled && !ai.running) {
    return { title: 'The local AI is on, but Ollama is not running', text: `So it reads no requests${second ? ' and gives no second opinion' : ''}. AgentWarden keeps checking as usual. Start Ollama, or turn the local AI off.` };
  }
  if (ai && ai.enabled && !(ai.models || []).includes(ai.model)) {
    return { title: 'The model of the local AI is gone', text: `“${ai.model}” is no longer in Ollama. AgentWarden keeps checking as usual. Choose another model.` };
  }
  if (!second || (i.ready && !i.trouble)) return null;
  return { title: 'Second opinion is on, but questions get none right now', text: (i.ready ? i.trouble.plain : 'The local AI is off. Turn it on, or turn the second opinion off.') + usual };
}

/** The numbers since the start, in one sentence. */
function numbers(i) {
  const n = i.since_start, all = n.looked + n.without;
  if (!all) return h('p', { class: 'muted' }, 'Since AgentWarden started, no question has come up that the local AI could look at.');
  const count = (k, text) => [h('strong', {}, String(k)), ' ' + text];
  return h('p', { class: 'muted' }, 'Since AgentWarden started: ',
    count(n.looked, n.looked === 1 ? 'question looked at, ' : 'questions looked at, '), count(n.warned, n.warned === 1 ? 'warning added' : 'warnings added'),
    i.mode === 'refuse' || n.refused ? [', ', count(n.refused, 'refused without asking you')] : null,
    n.without ? [', ', count(n.without, 'without a second opinion (you were asked as usual)')] : null, '.');
}

/** Step 2: whether, and how far, it has a say in questions. */
function second() {
  const i = st.info;
  if (!i) {
    return st.loadError
      ? note('warn', h('strong', {}, 'The setting could not be loaded. '), st.loadError,
        h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { type: 'button', class: 'btn btn-sm', disabled: st.loading, onclick: load }, AW.icon('refresh'), 'Try again')))
      : h('p', { class: 'muted', role: 'status' }, 'Loading…');
  }
  const on = i.mode !== 'off';
  return [
    h('p', { class: 'muted' }, 'Before AgentWarden asks you a question, the local AI can look at the action and add one sentence of warning.'),
    i.ready ? null : note(on ? 'warn' : '', h('strong', {}, on ? 'Second opinion is on, but it does nothing yet. ' : 'This needs the local AI. '), 'Turn the local AI on in step 1 first.'),
    on && i.ready && i.trouble ? note('warn', h('strong', {}, 'Most questions get no second opinion right now. '), i.trouble.plain, ' You are asked as usual.') : null,
    h('div', { class: 'aw-rv-modes', role: 'radiogroup', 'aria-label': 'Second opinion' }, i.modes.map(m => h('label', { class: 'agent-opt', key: 'rv-' + m.id },
      h('input', { type: 'radio', name: 'aw-rv-mode', value: m.id, checked: m.id === (st.saving || i.mode), disabled: !!st.saving, 'data-fkey': 'aw-rv-' + m.id, onchange: () => choose(m) }),
      h('span', { class: 'box' }, h('strong', {}, m.name), h('small', {}, m.plain))))),
    on && i.ready ? h('p', { class: 'hint' }, `Using ${i.local_ai.model}, the model you chose for the local AI.`) : null,
  ];
}
/** What it did, as the activity record says it; nothing while it is off and never did anything. */
function lately() {
  const i = st.info, ai = localAi(), second = !!i && i.mode !== 'off' && i.ready;
  if (!st.events.length && !second && !(ai && ai.enabled)) return null;
  return [
    second ? numbers(i) : null,
    st.events.length ? h('ul', { class: 'aw-rv-log' }, st.events.map(e => h('li', { key: 'e-' + e.seq },
      h('time', { datetime: e.ts, title: AW.fmtDateTime ? AW.fmtDateTime(e.ts) : null }, AW.fmtAgo ? AW.fmtAgo(e.ts) : e.ts), h('span', { class: AW.toneClass ? AW.toneClass(e) : '' }, e.summary))))
      : second ? null : h('p', { class: 'muted' }, 'Nothing yet. The next time you ask a protected AI tool for something, you see here what the local AI made of it.'),
  ];
}
function limits() {
  const l = (st.info && st.info.limits) || {};
  return fold('local-ai-limits', 'Good to know: what it cannot do', h('ul', {},
    h('li', {}, 'The local AI can be wrong, and text hidden in a file or website can mislead it. Whatever it says, an action is never allowed because of it.'),
    h('li', {}, 'A question without a warning does not mean the action was checked and found safe. The local AI may have found nothing, been unsure, or not looked at all. Activity shows which.'),
    l.longest_seconds ? h('li', {}, `It gets at most ${l.longest_seconds} seconds and answers one question at a time. If the model is slow, busy or not in memory, you are asked without a second opinion.`) : null,
    h('li', {}, 'While the second opinion is on, the model stays in your PC’s memory for 5 minutes after AgentWarden last used it, so that the next question is answered in time.'),
    h('li', {}, 'Passwords and keys are removed from an action before the model sees it. The action never leaves this PC.')));
}

const PARTS = { second, lately, limits };
function draw(root) {
  for (const b of root.querySelectorAll('.aw-rv-body')) patch(b, PARTS[b.getAttribute('data-part')]());
  const log = root.querySelector('.aw-rv-lately'); // a card without a word in it is not shown
  if (log) log.hidden = !lately();
  // patch keeps a field that has the focus as it is. After a save that did not work, the
  // choice that was clicked must not stay marked.
  const i = st.info;
  if (i) for (const m of i.modes) for (const r of document.querySelectorAll(`[data-fkey="aw-rv-${m.id}"]`)) r.checked = m.id === (st.saving || i.mode);
}

function render() {
  for (const el of document.querySelectorAll('.aw-rv')) draw(el);
  // The sidebar is drawn again only when its word changes.
  const bad = !!trouble();
  if (badgeShown !== bad) { badgeShown = bad; AW.renderChrome(); }
}

const block = (title, iconName, part, cls) => h('section', { class: ('card ' + (cls || '')).trim() },
  h('div', { class: 'card-head' }, h('h2', {}, AW.icon(iconName), title)), h('div', { class: 'aw-rv-body', 'data-part': part }));
const page = {
  mount(el) {
    el.append(h('div', { class: 'aw-rv page' },
      h('div', {}, h('h1', { id: 'aw-rv-h', class: 'same-name' }, 'Local AI'),
        h('p', { class: 'aw-rv-lead' }, 'An AI model on your own PC helps AgentWarden judge what your AI tools do. It can never allow anything. It blocks an action without asking you only if you choose that below.')),
      AW.localai && AW.localai.card ? h('div', { class: 'aw-rv-one' }) : null,
      block('Step 2: Get a second opinion before you are asked', 'eye', 'second'),
      block('What it did lately', 'activity', 'lately', 'aw-rv-lately'),
      h('div', { class: 'aw-rv-body', 'data-part': 'limits' })));
  },
  update(el) {
    fresh(5000);
    const one = el.querySelector('.aw-rv-one');
    if (one) patch(one, AW.localai.card());
    draw(el);
  },
};

// ------------------------------------------------------------ for the Protection page
/** For "Needs your decision": null unless something was turned on and does not work. */
function notice() {
  fresh(20000);
  const t = trouble();
  return t && { id: 'trouble', title: t.title, text: t.text, buttons: [{ id: 'open', label: 'Open Local AI', onclick: () => AW.goPage(PAGE) }] };
}
/** The setting in one line. Null while nothing is known, and with a service that has no local AI. */
function row() {
  fresh(20000);
  const ai = localAi(), i = st.info, own = ai || (i && i.local_ai);
  if (!own) return null;
  const second = !!i && i.mode !== 'off' && i.ready;
  return h('div', { class: 'gd-row' }, h('div', { class: 'gd-row-top' },
    h('div', {}, h('h2', {}, 'Local AI'), h('div', { class: 'gd-sub' },
      !own.enabled ? 'Off. Reads your task and asks about steps that do not fit.'
        : trouble() ? 'On, but not working right now.'
        : ai && ai.last_error ? `On, but the last time it did not work. ${ai.last_error}`
        : `On, using ${own.model}. Reads your task and asks about steps that do not fit${second ? ', and adds a second opinion to questions' : ''}.`)),
    h('button', { type: 'button', class: 'btn', 'data-fkey': 'gd-localai', 'aria-label': `${own.enabled ? 'Change' : 'Set up'} the local AI`, onclick: () => AW.goPage(PAGE) }, own.enabled ? 'Change' : 'Set up')));
}

// The sidebar has a word for it only when the person turned something on and it cannot work.
const badge = () => (trouble() ? h('span', { class: 'badge st-partial', style: 'margin-left:auto' }, 'Not working') : null);

AW.registerPage(PAGE, 'Local AI', page, { icon: 'cpu', badge, order: 50 });
AW.review = { notice, row };
load();
})();
