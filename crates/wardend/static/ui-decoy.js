// AgentWarden dashboard: decoy keys (event week, part Y). Extends the dashboard only through
// window.AW. One card in Settings: what the decoys are, where they are, Guard mode's opt-in
// switch with the list of files it made, the agents that touched one, and the limits.
// Paths and summaries come from the daemon and are inserted as text (AW.h), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, card, confirmDialog } = AW;

let data = null;     // the last answer of GET /api/decoy
let failed = null;   // why the last load did not work
let loading = false;
let busy = false;    // turning Guard mode's decoys on or off

function redraw() { if (AW.S.view === 'system') AW.updateMounted(); }

async function load() {
  if (loading) return;
  loading = true;
  try { data = await api('GET', '/api/decoy'); failed = null; }
  catch (err) { failed = (err && err.message) || 'The AgentWarden service could not be reached.'; }
  loading = false;
  redraw();
}

async function setGuard(on) {
  if (busy) return;
  busy = true; redraw();
  const r = await act(on ? 'make the decoy files' : 'remove the decoy files', () => api('PUT', '/api/decoy/guard', { on }),
    on ? 'Decoy files made in your home folder' : 'Decoy files removed');
  busy = false;
  if (r && typeof r === 'object') { data = r; failed = null; }
  redraw();
}

const STATE_WORDS = { present: 'in place', changed: 'changed since AgentWarden made it', missing: 'no longer there' };
const SEEN_WORDS = {
  gateway: 'in its message to the AI', proxy: 'in a web request (refused)', tool_result: 'in what a tool returned',
  mcp_arguments: 'in a request to a connected tool (refused)', guard_action: 'in an action (refused)', guard_output: 'in what a tool returned',
};

function sandboxBlock(sb) {
  const places = sb && Array.isArray(sb.places) ? sb.places : [];
  return h('div', { class: 'section' },
    h('div', { class: 'row' }, h('strong', {}, 'Sandboxes'), h('span', { class: 'badge' }, 'Always on')),
    h('p', { class: 'muted', style: 'font-size:13px;margin:4px 0' },
      'Every new sandbox gets these decoys in its own home folder, never in your project. When a decoy\'s key shows up where AgentWarden sees text (a message to the AI, a plain web request, a tool result, an MCP call), the agent is paused and you see it in Activity. Opening the file alone is not seen.'),
    places.length ? h('ul', { style: 'margin:4px 0;padding-left:20px;font-size:13px' },
      places.map(p => h('li', {}, String(p.label || ''), ': ', h('code', {}, String(p.file || ''))))) : null);
}

function guardBlock(g) {
  if (!g) return null;
  const files = Array.isArray(g.files) ? g.files : [];
  const skipped = Array.isArray(g.skipped) ? g.skipped : [];
  const left = Array.isArray(g.left) ? g.left : [];
  const body = [];
  body.push(h('div', { class: 'row' },
    h('strong', {}, 'Your AI tools (Guard mode)'),
    // A word, not a colour alone.
    h('span', { class: 'badge' }, g.on ? 'On' : 'Off'),
    h('span', { class: 'spacer' }),
    g.on
      ? h('button', { type: 'button', class: 'btn btn-sm btn-danger-outline', disabled: busy, 'data-fkey': 'decoy-off', onclick: () => setGuard(false) }, 'Remove decoy files')
      : h('button', { type: 'button', class: 'btn btn-sm', disabled: busy, 'data-fkey': 'decoy-on', onclick: async () => {
          const yes = await confirmDialog({ title: 'Put decoy keys in your home folder?', confirm: 'Make the decoy files', danger: false,
            body: [
              `AgentWarden makes ${Number((data && data.sandbox && data.sandbox.places || []).length) || 4} small files with fake keys in new folders of your home folder (${String(g.home || 'your home folder')}). No real program reads them by itself, and the keys open nothing.`,
              'When a protected AI tool names one of them, AgentWarden refuses the action. When one shows up in what a tool returned, the session is treated as possibly misled: risky steps ask you first.',
              'Other secret scanners on this PC may report these files as leaked keys. You can remove them here with one click, and uninstalling AgentWarden removes them too, even when AgentWarden is not running (a file you changed is left for you).',
            ] });
          if (yes) setGuard(true);
        } }, 'Put decoys in my home folder')));
  if (!g.on) {
    body.push(h('p', { class: 'muted', style: 'font-size:13px;margin:4px 0' },
      'Off. AgentWarden has put nothing in your home folder. Turn it on to catch an AI tool that goes looking for your keys.'));
  } else {
    body.push(h('p', { class: 'muted', style: 'font-size:13px;margin:4px 0' }, `On since ${g.since ? AW.fmtDateTime(g.since) : 'earlier'}. These are the files AgentWarden made:`));
    body.push(files.length ? h('ul', { style: 'margin:4px 0;padding-left:20px;font-size:13px' },
      files.map(f => h('li', {}, String(f.label || ''), ': ', h('code', {}, String(f.path || '')), ' ', h('span', { class: 'faint' }, `(${STATE_WORDS[f.state] || String(f.state || '')})`))))
      : h('p', { style: 'font-size:13px' }, 'None could be made (see below).'));
  }
  if (skipped.length && g.on) {
    body.push(h('p', { class: 'faint', style: 'font-size:12px;margin:4px 0' }, 'Left out: ',
      skipped.map(s => `${String(s.label || s.decoy || '')} (${String(s.why || '')})`).join('; '), '.'));
  }
  if (left.length) {
    body.push(h('div', { class: 'callout warn', style: 'margin-top:6px;font-size:13px' },
      'These were changed after AgentWarden made them, so it left them for you to look at and delete yourself: ',
      left.map((p, i) => [i ? ', ' : '', h('code', {}, String(p))]), '.'));
  }
  return h('div', { class: 'section' }, ...body);
}

function touchedBlock(list) {
  if (!Array.isArray(list) || !list.length) {
    return h('p', { style: 'font-size:13px;margin:8px 0' }, 'No agent has touched a decoy so far.');
  }
  return h('div', { class: 'section' },
    h('strong', {}, 'Agents that opened a decoy'),
    h('ul', { style: 'margin:4px 0;padding-left:20px;font-size:13px' }, list.map(t => h('li', {},
      h('span', { class: 'faint' }, t.ts ? AW.fmtDateTime(t.ts) + ': ' : ''),
      String(t.summary || `${String(t.label || 'A decoy')} was seen ${SEEN_WORDS[t.seen] || ''}.`)))));
}

function cardEl() {
  const body = [];
  body.push(h('p', { class: 'muted', style: 'font-size:13px' },
    'AgentWarden leaves a few fake keys where someone looking for keys would look. Nothing honest ever uses them. When a decoy\'s key shows up where AgentWarden sees text, or a protected AI tool names a decoy file, the agent is stopped and you are told: it had no reason to look for a key.'));
  if (failed && !data) body.push(h('div', { class: 'callout bad' }, `Couldn't load this: ${failed}`));
  else if (!data) body.push(h('p', { class: 'muted' }, 'Loading…'));
  if (data) {
    body.push(sandboxBlock(data.sandbox));
    body.push(guardBlock(data.guard));
    body.push(touchedBlock(data.touched));
    const limits = Array.isArray(data.limits) ? data.limits : [];
    if (limits.length) {
      body.push(h('div', { class: 'section' },
        h('strong', {}, 'What this cannot do'),
        h('ul', { style: 'margin:4px 0;padding-left:20px;font-size:13px' }, limits.map(l => h('li', {}, String(l))))));
    }
  }
  return card('Decoy keys', 'shield', null, ...body);
}

AW.decoy = { card: cardEl, reload: load };

// Settings: one card at the end of the page.
const sys = AW.VIEWS.system;
if (sys) {
  const mount = sys.mount, update = sys.update;
  sys.mount = function (el, sb) {
    mount.call(this, el, sb);
    el.append(h('div', { class: 'section', 'data-slot': 'decoy' }));
    load();
  };
  sys.update = function (el, sb) {
    if (update) update.call(this, el, sb);
    AW.slot(el, 'decoy', cardEl());
  };
}
AW.hooks.events.push(e => { if (e && e.category === 'decoy') load(); });
if (AW.S.view === 'system') AW.remount();
})();
