// AgentWarden dashboard: unusual behaviour (event week, part B). Extends the dashboard only
// through window.AW. One card in Settings: what AgentWarden knows about each AI tool in each
// project, what counts as normal there, and a way to forget a project.
// Folder names come from what an AI tool reported, so they are inserted as text (AW.h), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, card, confirmDialog } = AW;

let data = null;     // the last answer of GET /api/anomaly
let failed = null;   // why the last load did not work
let loading = false;
const picked = {};   // profile id -> the key chosen in its "mark as normal" list
const opened = {};   // profile id (or "sessions") -> that list is unfolded (a re-render must not fold it again)

function redraw() { if (AW.S.view === 'system') AW.updateMounted(); }

async function load() {
  if (loading) return;
  loading = true;
  try { data = await api('GET', '/api/anomaly'); failed = null; }
  catch (err) { failed = (err && err.message) || 'The AgentWarden service could not be reached.'; }
  loading = false;
  redraw();
}

// Every change answers with the new state, so nothing is loaded twice.
async function change(what, okMsg, method, path, body) {
  const r = await act(what, () => api(method, path, body), okMsg);
  if (r && typeof r === 'object') { data = r; failed = null; redraw(); }
}

const plural = (n, one) => `${Number(n || 0).toLocaleString()} ${one}${Number(n) === 1 ? '' : 's'}`;
const url = (p, rest) => `/api/anomaly/profiles/${encodeURIComponent(p.id)}/${rest}`;

function normalLine(p, n) {
  const how = n.by === 'answers' ? 'you allowed it on two different days' : 'you marked it';
  return h('li', {},
    String(n.plain || ''), ' ',
    h('span', { class: 'faint' }, `(${how}, ${String(n.since || '')}${n.everywhere ? `; holds for ${String(p.tool_name || 'this tool')} in every project` : ''}) `),
    h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': `an-ask-${p.id}-${n.key}`,
      onclick: () => change('change this', 'AgentWarden will ask about this again', 'DELETE', url(p, 'normal/' + encodeURIComponent(n.key))) }, 'Ask again'));
}

function profileBlock(p) {
  const ready = p.state === 'ready';
  const need = p.need || {};
  const status = ready
    ? `AgentWarden has watched it here since ${String(p.since || '')} (${plural(p.sessions, 'session')}). It now asks you first when ${String(p.tool_name || 'the tool')} does something that is unusual for it here.`
    : `Still getting to know it: ${Number(p.sessions || 0)} of ${Number(need.sessions || 0)} sessions, on ${Number(p.days || 0)} of ${Number(need.days || 0)} different days. Until then it only watches and never asks.`;
  const canMark = Array.isArray(p.can_mark) ? p.can_mark : [];
  const normal = Array.isArray(p.normal) ? p.normal : [];
  const learned = Array.isArray(p.learned) ? p.learned : [];
  const everywhere = normal.filter(n => n.everywhere).length;
  if (!canMark.some(k => k.key === picked[p.id])) picked[p.id] = canMark.length ? canMark[0].key : '';
  const selId = 'anSel-' + p.id;
  return h('div', { class: 'section', key: 'an-' + p.id },
    h('div', { class: 'row' },
      h('strong', {}, String(p.tool_name || 'AI tool')), ' in ', h('code', { title: String(p.project || '') }, String(p.folder || p.project || '')),
      // A word, not a colour alone.
      h('span', { class: 'badge' }, ready ? 'Asks when unusual' : 'Learning'),
      h('span', { class: 'spacer' }),
      h('button', { type: 'button', class: 'btn btn-sm btn-danger-outline', 'data-fkey': 'an-forget-' + p.id, onclick: async () => {
        const yes = await confirmDialog({ title: 'Forget what AgentWarden learned here?', confirm: 'Forget this project',
          body: [`AgentWarden forgets what is normal for ${String(p.tool_name || 'this tool')} in "${String(p.folder || '')}" and starts getting to know it again. Until it does, it does not ask about unusual behaviour there. The fixed rules are not affected.`,
            everywhere ? `What you allowed for ${String(p.tool_name || 'this tool')} in every project stays. To have AgentWarden ask about that again, use "Ask again" next to it.` : null].filter(Boolean) });
        if (yes) change('forget this project', 'Forgotten. AgentWarden starts getting to know it again', 'POST', url(p, 'reset'), {});
      } }, 'Forget this project')),
    h('p', { class: 'muted', style: 'font-size:13px;margin:4px 0' }, status),
    learned.length ? h('p', { style: 'font-size:13px;margin:4px 0' }, 'Normal here, learned by watching: ', learned.map(String).join('; '), '.') : null,
    normal.length ? h('div', { style: 'font-size:13px' }, 'Normal here because you said so:', h('ul', { style: 'margin:4px 0;padding-left:20px' }, normal.map(n => normalLine(p, n)))) : null,
    canMark.length ? h('details', { style: 'font-size:13px', open: !!opened[p.id], ontoggle: ev => { opened[p.id] = ev.target.open; } },
      h('summary', {}, 'Tell AgentWarden what else is normal here'),
      h('div', { class: 'row', style: 'margin-top:6px' },
        h('label', { for: selId }, 'This is normal here:'),
        h('select', { class: 'input', id: selId, style: 'max-width:460px', value: picked[p.id], onchange: ev => { picked[p.id] = ev.target.value; } },
          canMark.map(k => h('option', { value: String(k.key) }, String(k.plain || k.key)))),
        h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'an-mark-' + p.id,
          onclick: () => { if (picked[p.id]) change('mark this as normal', 'Marked as normal. AgentWarden will not ask about it', 'POST', url(p, 'normal'), { key: picked[p.id] }); } }, 'Mark as normal')),
      h('p', { class: 'faint', style: 'font-size:12px;margin:4px 0 0' }, 'This only stops the extra question about unusual behaviour. Keys, passwords, system settings and everything else the fixed rules check cannot be marked as normal.')) : null);
}

// Why sessions taught nothing, so that "still learning" after weeks of use can be understood.
function sessionsBlock(s) {
  const why = s && Array.isArray(s.not_learned) ? s.not_learned : [];
  if (!why.length) return null;
  const total = why.reduce((n, w) => n + Number(w.count || 0), 0);
  return h('details', { style: 'font-size:13px;margin-top:8px', open: !!opened.sessions, ontoggle: ev => { opened.sessions = ev.target.open; } },
    h('summary', {}, `AgentWarden learned from ${plural(s.counted, 'session')}. ${plural(total, 'session')} taught it nothing`),
    h('p', { class: 'muted', style: 'margin:6px 0 2px' }, 'It learns only from sessions in which nothing went wrong:'),
    h('ul', { style: 'margin:4px 0;padding-left:20px' }, why.map(w => h('li', {}, `${plural(w.count, 'session')}: ${String(w.plain || w.why || '')}`))));
}

// The card, or null when there is nothing to say. opts.always: also show it before anything
// was learned (Settings does, so the person can see that this exists).
function cardEl(opts) {
  const profiles = data && Array.isArray(data.profiles) ? data.profiles : [];
  const notes = data && Array.isArray(data.notes) ? data.notes : [];
  if (!profiles.length && !notes.length && !(opts && opts.always)) return null;
  const body = [];
  body.push(h('p', { class: 'muted', style: 'font-size:13px' },
    'AgentWarden watches what each protected AI tool does in each project. Once it knows what is normal there, it asks you first when the tool does something it does not normally do, such as opening files in your Documents folder.'));
  if (failed && !data) body.push(h('div', { class: 'callout bad' }, `Couldn't load this: ${failed}`));
  else if (!data) body.push(h('p', { class: 'muted' }, 'Loading…'));
  for (const n of notes) body.push(h('div', { class: 'callout warn', style: 'margin-top:8px' }, String(n)));
  if (data && !profiles.length) body.push(h('p', { style: 'font-size:13px' }, 'Nothing learned yet. This starts by itself once a protected AI tool has worked in a project.'));
  for (const p of profiles) body.push(profileBlock(p));
  body.push(sessionsBlock(data && data.sessions));
  body.push(h('p', { class: 'faint', style: 'font-size:12px;margin-top:12px' },
    'Learning only makes AgentWarden ask more, never less. What it blocks stays blocked whatever it learns. It knows only what an AI tool reports about its own actions, and it cannot see which files a typed command touches.'));
  return card('What is normal for your AI tools', 'shield', null, ...body);
}

AW.anomaly = { card: cardEl, reload: load };

// Settings: one card at the end of the page.
const sys = AW.VIEWS.system;
if (sys) {
  const mount = sys.mount, update = sys.update;
  sys.mount = function (el, sb) {
    mount.call(this, el, sb);
    el.append(h('div', { class: 'section', 'data-slot': 'anomaly' }));
    load();
  };
  sys.update = function (el, sb) {
    if (update) update.call(this, el, sb);
    AW.slot(el, 'anomaly', cardEl({ always: true }));
  };
}
AW.hooks.events.push(e => { if (e && e.category === 'anomaly') load(); });
if (AW.S.view === 'system') AW.remount();
})();
