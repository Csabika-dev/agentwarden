// AgentWarden dashboard: local AI (event week). Extends the dashboard only through window.AW.
//
// AW.localai.card() is step 1 of the Local AI page (ui-review.js): turn it on, choose one of the
// Ollama models already on this PC, try it with a task and see in plain words what that task
// normally needs. The setting itself is `local_ai` in Guard mode's config
// (GET / PUT /api/guard/config); the status and the preview come from /api/localai.
// AW.localai.status() is the last answer of GET /api/localai, for the row on the Protection page;
// null while it is not known.
//
// The state lives here, not in the element: card() builds a fresh card with a fixed key, so the
// page may call it on every render and AW.patch keeps the one on screen (and the focus in it).
// Everything from the server is inserted as text with AW.h(...), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, patch } = AW;
const fold = (AW.guard && AW.guard.fold) || ((id, label, ...body) => h('details', {}, h('summary', {}, label), ...body));

const MAX_TASK = 8000;
// Risky steps the local AI can call normal for a task (warden_core::guard::Category).
// Everything else (passwords and keys, system settings, downloaded programs, hidden commands)
// it never can.
const STEPS = [
  ['delete', 'deleting files'],
  ['install', 'installing packages or programs'],
  ['outside_project', 'changing files outside the project'],
  ['upload', 'sending files or data to a website'],
  ['unknown_site', 'visiting other websites'],
  ['mcp_action', 'making changes in connected services'],
];
const EXAMPLE = 'Make me a website for my Minecraft server';

document.head.append(h('style', {}, `
.aw-lai { display: flex; flex-direction: column; gap: 12px; }
.aw-lai p { margin: 0; }
.aw-lai textarea.input { height: auto; min-height: 64px; padding: 8px 10px; resize: vertical; font: inherit; }
.aw-lai .aw-lai-set { display: flex; gap: 8px; align-items: flex-end; flex-wrap: wrap; }
.aw-lai .aw-lai-set .field { flex: 1 1 220px; max-width: 420px; }
.aw-lai .aw-lai-result { border-top: 1px solid var(--border); padding-top: 10px; display: flex; flex-direction: column; gap: 6px; }
.aw-lai ul { margin: 0; padding-left: 18px; }
.aw-lai .hint { font-size: 13px; line-height: 19px; color: var(--muted); }
`));

const st = {
  info: null,        // GET /api/localai
  loadError: null,
  loading: false,
  loadedAt: 0,
  saving: false,
  picked: '',        // model chosen in the list, not saved yet
  task: '',
  trying: false,
  result: null,      // {expectation, ms, model}
  tryError: null,
};
let timer = null;

async function load() {
  st.loading = true;
  try { st.info = await api('GET', '/api/localai'); st.loadError = null; }
  catch (e) { st.loadError = e.message; }
  st.loading = false; st.loadedAt = Date.now();
  render();
}

async function save(enabled, model) {
  st.saving = true; render();
  const ok = await act(enabled ? 'turn on the local AI' : 'turn off the local AI', async () => {
    const cur = await api('GET', '/api/guard/config');
    await api('PUT', '/api/guard/config', Object.assign({}, cur.config, { local_ai: { enabled, model } }));
  }, enabled ? `Local AI is on, using ${model}` : 'Local AI is off');
  st.saving = false;
  if (ok) { st.picked = ''; st.result = null; st.tryError = null; }
  await load();
}

async function tryIt() {
  const task = st.task.trim();
  if (!task || st.trying) return;
  const model = st.info && st.info.model;
  st.trying = true; st.result = null; st.tryError = null; render();
  try {
    const r = await api('POST', '/api/localai/try', { task });
    st.result = { expectation: r.expectation, ms: r.ms, model };
  } catch (e) {
    st.tryError = e.message;
  }
  st.trying = false;
  load();
}

const note = (kind, ...kids) => h('div', { class: 'callout' + (kind ? ' ' + kind : '') }, ...kids);
const checkAgain = () => h('button', { type: 'button', class: 'btn btn-sm', disabled: st.loading, onclick: load }, AW.icon('refresh'), 'Check again');
const turnOff = () => h('button', { type: 'button', class: 'btn', disabled: st.saving, onclick: () => save(false, st.info.model) }, 'Turn off local AI');

function view() {
  const i = st.info;
  const intro = h('p', { class: 'muted' },
    'It reads your request and works out what it normally needs. ',
    'If the AI tool then tries something risky that does not fit, AgentWarden can ask you. Your request stays on this PC. ',
    'It uses your graphics card or processor for a few seconds per request.');
  if (!i) {
    return [intro, st.loadError
      ? note('warn', h('strong', {}, 'The local AI settings could not be loaded. '), st.loadError, h('div', { class: 'row', style: 'margin-top:8px' }, checkAgain()))
      : h('p', { class: 'muted', role: 'status' }, 'Looking for Ollama on this PC…')];
  }
  const state = h('div', { class: 'row' },
    h('span', { class: 'badge' + (i.enabled ? ' badge-ai' : '') }, i.enabled ? 'On' : 'Off'),
    h('span', { class: 'muted' }, i.enabled ? `Using ${i.model}` : 'Off until you turn it on.'));

  if (!i.running) {
    return [intro, state, note('warn',
      h('strong', {}, 'Ollama is not running. '),
      'The local AI uses Ollama, a free program that runs AI models on your own PC. AgentWarden does not install, start or change it. Start Ollama, then check again.',
      i.enabled ? h('p', { style: 'margin-top:6px' }, 'Until then the local AI does nothing. AgentWarden keeps checking as usual.') : null,
      h('div', { class: 'row', style: 'margin-top:8px' }, checkAgain(), i.enabled ? turnOff() : null))];
  }

  const online = (i.online_models || []).length
    ? h('p', { class: 'hint' }, `${i.online_models.length === 1 ? 'One model runs' : i.online_models.length + ' models run'} on Ollama’s own servers and ${i.online_models.length === 1 ? 'is' : 'are'} not offered, because your requests would leave this PC.`)
    : null;
  if (!i.models.length) {
    return [intro, state, note('warn',
      h('strong', {}, 'Ollama has no model on this PC yet. '),
      'Download a model in Ollama, then check again. AgentWarden never downloads one itself.',
      h('div', { class: 'row', style: 'margin-top:8px' }, checkAgain(), i.enabled ? turnOff() : null)), online];
  }

  const saved = i.models.includes(i.model) ? i.model : '';
  // When the saved model is gone, nothing is preselected: choosing the shown one would change nothing.
  const chosen = st.picked || saved || (!i.model && i.models.length === 1 ? i.models[0] : '');
  const select = h('select', { id: 'aw-lai-model', class: 'input', 'data-fkey': 'aw-lai-model', disabled: st.saving, value: chosen,
    onchange: ev => { const m = ev.target.value; if (!m) return; if (i.enabled) save(true, m); else { st.picked = m; render(); } } },
    chosen ? null : h('option', { value: '' }, 'Choose a model'),
    i.models.map(m => h('option', { value: m }, m)));
  const parts = [intro, state,
    h('div', { class: 'aw-lai-set' },
      h('div', { class: 'field' }, h('label', { for: 'aw-lai-model' }, 'Model'), select),
      i.enabled ? turnOff() : h('button', { type: 'button', class: 'btn btn-primary', disabled: !chosen || st.saving, onclick: () => save(true, chosen) }, 'Turn on local AI')),
    fold('localai-cost', 'Which models, and how long it takes',
      h('p', { class: 'hint' }, 'Only models already on this PC are listed. The first answer can take up to half a minute, while the model loads. It is unloaded again 30 seconds later, or 5 minutes later while the second opinion is on.'),
      online)];
  if (i.model && !saved) {
    parts.push(note('warn', `The model you chose before, “${i.model}”, is no longer in Ollama. Choose another one.`));
  }
  if (!i.enabled) return parts;
  if (i.last_error) {
    parts.push(note('warn', h('strong', {}, 'Last time it did not work. '), i.last_error, ' AgentWarden kept checking as usual.'));
  }
  if (saved) parts.push(tryView(saved));
  return parts;
}

function tryView(model) {
  const box = h('textarea', { id: 'aw-lai-task', class: 'input', rows: 2, maxlength: MAX_TASK, 'data-fkey': 'aw-lai-task',
    placeholder: 'For example: ' + EXAMPLE, value: st.task,
    oninput: ev => { const had = !!st.task.trim(); st.task = ev.target.value; if (had !== !!st.task.trim()) render(); },
    onkeydown: ev => { if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); tryIt(); } } });
  return h('div', { class: 'field' },
    h('label', { for: 'aw-lai-task' }, 'Try it: type what you would ask an AI tool'),
    box,
    h('div', { class: 'row' },
      h('button', { type: 'button', class: 'btn', disabled: st.trying || !st.task.trim(), onclick: tryIt }, 'See what it expects'),
      st.trying ? h('span', { class: 'muted', role: 'status', style: 'font-size:13px' }, `Asking ${model}… the first answer can take up to half a minute.`) : null),
    st.tryError ? note('warn', h('strong', {}, 'That did not work. '), st.tryError) : null,
    st.result ? resultView(st.result) : null);
}

function resultView(r) {
  const e = r.expectation;
  const by = h('p', { class: 'hint' }, `Answered in ${(r.ms / 1000).toFixed(1)} seconds by ${r.model}. This was only a preview: nothing was changed.`);
  if (!e) {
    return h('div', { class: 'aw-lai-result', role: 'status' },
      h('p', {}, 'The model found no task in this text, so it would not change anything. Describe what you want an AI tool to do, for example “' + EXAMPLE + '”.'), by);
  }
  const normal = new Set(e.normal || []);
  const stands = STEPS.filter(([id]) => !normal.has(id)).map(([, words]) => words);
  return h('div', { class: 'aw-lai-result', role: 'status' },
    h('p', {}, h('strong', {}, e.summary)),
    stands.length
      ? [h('p', {}, 'These would stand out for this task, so AgentWarden can ask you first:'), h('ul', {}, stands.map(s => h('li', {}, s)))]
      : h('p', {}, 'None of the usual risky steps would stand out for this task.'),
    h('p', { class: 'hint' }, 'Reading passwords and keys, changing Windows settings, running downloaded programs and hidden commands are never treated as normal, whatever the task.'),
    by);
}

function render() {
  for (const b of document.querySelectorAll('.aw-lai')) patch(b, view());
}

/** Loads again when what is known is older than this, and while the card is on screen. */
function fresh(ms) {
  if (!timer) timer = setInterval(() => { if (document.querySelector('.aw-lai') && !document.hidden && !st.trying && !st.saving) load(); }, 15000);
  if (!st.loading && Date.now() - st.loadedAt > ms) load();
}
// Step 1 of the Local AI page. Safe to call on every render.
function card() {
  fresh(5000);
  return h('section', { class: 'card', key: 'aw-localai-card' },
    h('div', { class: 'card-head' }, h('h2', {}, AW.icon('cpu'), 'Step 1: Choose a model and turn it on')), h('div', { class: 'aw-lai' }, view()));
}
function status() {
  fresh(20000);
  return st.info;
}

AW.localai = { card, status };
})();
