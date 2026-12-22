// AgentWarden dashboard: the Protection page (Guard mode), the first page a person sees.
// Extends the dashboard only through window.AW. Names, paths, tasks and sentences come from
// AI tools and the files they read: they are always inserted as text (AW.h), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { S, $, h, api, toast, icon, card, slot, slotDiv, openDialog, confirmDialog, chipEditor, fmtAgo, fmtBytes, fmtDateTime, fmtTime, base } = AW;

const PAGE = 'protection';
const SESSIONS_SHOWN = 5, FILES_SHOWN = 50;
const plural = (n, one, many) => `${(Number(n) || 0).toLocaleString()} ${Number(n) === 1 ? one : many}`;

// ------------------------------------------------------------------ styles (static, no data)
document.head.append(h('style', {}, `
.gd { max-width: 1040px; display: flex; flex-direction: column; gap: 16px; }
.gd [data-slot]:empty { display: none; }
.gd h1 { font-size: 20px; }
.gd h1:focus-visible, .gd h3:focus-visible { box-shadow: none; outline: 2px solid var(--accent-strong); outline-offset: 4px; }
.gd p { max-width: 75ch; overflow-wrap: anywhere; }
.gd-top { display: grid; grid-template-columns: 56px minmax(0,1fr) auto; gap: 8px 16px; align-items: center; }
.gd-light { width: 56px; height: 56px; border-radius: 50%; display: flex; align-items: center; justify-content: center; border: 2px solid; }
.gd-light svg.i { width: 28px; height: 28px; }
.gd-light.green { color: var(--ok); background: var(--ok-soft); }
.gd-light.yellow { color: var(--warn); background: var(--warn-soft); border-radius: 14px; }
.gd-light.red { color: var(--danger-strong); background: var(--danger-soft); border-radius: 6px; }
.gd-light.off { color: var(--muted); border-style: dashed; }
.gd-top h2 { font-size: 20px; }
.gd-top p { margin: 4px 0 0; color: var(--muted); }
.gd-actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
.gd-today { display: flex; flex-wrap: wrap; gap: 4px 20px; margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
.gd-today b { color: var(--text); font-variant-numeric: tabular-nums; }
.gd-list { list-style: none; margin: 0; padding: 0; }
.gd-list > li { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 8px 16px; align-items: center; padding: 12px 0; border-top: 1px solid var(--border); }
.gd-list > li:first-child { border-top: 0; padding-top: 0; } .gd-list > li:last-child { padding-bottom: 0; }
.gd-name { font-weight: 600; overflow-wrap: anywhere; }
.gd-sub { font-size: 13px; color: var(--muted); overflow-wrap: anywhere; margin-top: 2px; }
.gd-task { display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
.gd-meta { display: flex; gap: 4px 8px; flex-wrap: wrap; align-items: center; margin-top: 6px; font-size: 12.5px; color: var(--muted); }
.gd-path { font: 12.5px/1.4 var(--mono); overflow-wrap: anywhere; unicode-bidi: isolate; }
.gd-versions { grid-column: 1 / -1; list-style: none; margin: 0; padding: 0 0 0 16px; border-left: 2px solid var(--border); }
.gd-versions li { display: flex; gap: 8px; align-items: center; justify-content: space-between; flex-wrap: wrap; padding: 4px 0; font-size: 13px; }
.gd-acts { list-style: none; margin: 0; padding: 0; }
.gd-act { display: grid; grid-template-columns: 76px minmax(0,1fr) auto; gap: 4px 12px; padding: 8px 0; border-top: 1px solid var(--border); font-size: 13.5px; align-items: start; }
.gd-act:first-child { border-top: 0; }
.gd-act time { color: var(--muted); font-size: 12.5px; font-variant-numeric: tabular-nums; padding-top: 1px; }
.gd-act .gd-said { overflow-wrap: anywhere; }
.gd-cards { display: grid; gap: 10px; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }
.gd-cards .agent-opt .box { padding: 12px 14px; }
.gd-cards .agent-opt .box small { color: var(--muted); font-size: 13px; margin-top: 4px; }
.gd-cards .agent-opt .box strong { display: flex; gap: 6px; align-items: center; justify-content: space-between; }
.gd-cards .agent-opt .gd-on { visibility: hidden; color: var(--accent-strong); }
.gd-cards .agent-opt input:checked + .box .gd-on { visibility: visible; }
.gd-rule { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 8px 16px; align-items: center; padding: 10px 0; border-top: 1px solid var(--border); }
.gd-rule small { display: block; color: var(--muted); font-size: 12.5px; overflow-wrap: anywhere; }
.gd .seg input:checked + span { text-decoration: underline; text-underline-offset: 4px; }
.gd .hint { color: var(--muted); }
.gd-back svg.i { transform: rotate(180deg); } /* not the Undo arrow: going back undoes nothing */
@media (max-width: 820px) {
  .gd-top { grid-template-columns: 56px minmax(0,1fr); }
  .gd-top .gd-actions { grid-column: 1 / -1; justify-content: flex-start; }
  .gd .btn-sm { height: 34px; }
}
@media (max-width: 560px) {
  .gd-list > li, .gd-rule { grid-template-columns: minmax(0,1fr); }
  .gd-list .gd-actions { justify-content: flex-start; }
  .gd-act { grid-template-columns: minmax(0,1fr) auto; }
  .gd-act .gd-said { grid-column: 1 / -1; grid-row: 2; }
  .gd .btn { height: 40px; }
  .gd .seg span { padding: 10px 16px; }
  .gd .kv { grid-template-columns: minmax(0,1fr); gap: 2px; }
  .gd .kv dd { margin-bottom: 8px; }
  .gd-top { align-items: start; }
}
`));

// ------------------------------------------------------------------ data
// What the page shows, one entry per route. `missing`: this service does not have the route.
const part = url => ({ url, data: null, error: null, missing: false, seq: 0 });
const G = {
  state: part('/api/guard/state'),
  sessions: part('/api/guard/sessions'),
  config: part('/api/guard/config'),
  tools: part('/api/integrations'),
  open: null,        // the session that is shown instead of the overview, see openSession
  allSessions: false,
  picked: null,      // profile chosen but not saved yet
};
const isList = p => p === G.sessions || p === G.tools;

async function load(p) {
  const my = ++p.seq;
  try {
    const d = await api('GET', p.url);
    if (my !== p.seq) return;
    const usable = isList(p) ? Array.isArray(d) : d && typeof d === 'object' && (p !== G.config || d.config);
    p.missing = !usable; p.data = usable ? d : null; p.error = null;
  } catch (err) {
    if (my !== p.seq) return;
    p.missing = err.status === 404 || err.status === 405;
    p.error = p.missing ? null : err.message;
  }
}

const shown = () => S.view === PAGE;
const redraw = () => { if (shown()) AW.updateMounted(); };

let lastSign = '';
/** Asks for the light, and for the sessions too if something happened since the last time. */
async function refreshState(force) {
  await load(G.state);
  const d = G.state.data || {};
  const sign = JSON.stringify([d.light, d.paused, d.today, d.last, d.protected, d.changes_noted]);
  const changed = sign !== lastSign;
  lastSign = sign;
  if (changed) AW.renderChrome(); // the mark next to "Protection" in the sidebar
  if (shown() && (changed || force)) await Promise.all([load(G.sessions), G.open ? loadOpen() : null]);
  redraw();
}
async function loadAll() {
  await Promise.all([refreshState(true), load(G.config).then(redraw), load(G.tools).then(redraw)]);
}

// The wait is chosen after each look, and again when the page is shown, so the page never
// keeps the long wait of a moment when it was not shown.
let pollTimer = null;
function schedule() {
  clearTimeout(pollTimer);
  if (S.unauth) return; // stopped until the page is reloaded, like the rest of the dashboard
  pollTimer = setTimeout(poll, G.state.missing ? 60000 : shown() && !document.hidden ? 4000 : 20000);
}
function poll() {
  if (S.online === false) schedule(); else refreshState().then(schedule, schedule);
}
poll();

// An AI tool at work makes many events: refresh at most every 2 seconds.
// Many events, one refresh: if any of them asks for the sessions too, they are fetched.
let eventTimer = null, eventForce = false;
AW.hooks.events.push(e => {
  if (!e || !['guard', 'integration', 'expect', 'approval'].includes(e.category)) return;
  if (e.category === 'integration') load(G.tools).then(redraw);
  if (e.action === 'guard.config') load(G.config).then(redraw);
  if (e.category !== 'approval') eventForce = true;
  if (!eventTimer) eventTimer = setTimeout(() => { const force = eventForce; eventTimer = null; eventForce = false; refreshState(force); }, 2000);
});

/** Runs a change the user asked for and says what went wrong if it fails. Returns null then. */
async function change(what, fn) {
  try { return (await fn()) || {}; } catch (err) {
    if (err.status !== 401) toast('error', `Couldn't ${what}`, err.message, 'Try again in a moment.');
    return null;
  }
}

// ------------------------------------------------------------------ wording
/** Untrusted text. Characters that reorder text could make a path or a command look like another one. */
const unbidi = s => String(s ?? '').replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '\ufffd');
/** One line of untrusted text. */
const clean = s => unbidi(s).replace(/\s+/g, ' ').trim();
const short = (s, n) => AW.trunc(clean(s), n);
const folderName = s => short(s.project || base(String(s.cwd || '').replace(/[\\/]+$/, '')), 80);
function toolName(id, name) {
  const known = [...(G.tools.data || []), ...(G.sessions.data || []).map(s => ({ id: s.tool, name: s.tool_name }))].find(t => t.id === id);
  return short((known && known.name) || name || id || 'Your AI tool', 60);
}
/** "15:20", or "tomorrow at 09:10" / a full date when it is not today. */
function clock(ts) {
  const d = new Date(ts);
  if (isNaN(d)) return 'later';
  const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const day = n => { const x = new Date(); x.setDate(x.getDate() + n); return x.toDateString(); };
  return d.toDateString() === day(0) ? time : d.toDateString() === day(1) ? `tomorrow at ${time}` : d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
}
function timeLeft(ts) {
  const min = Math.ceil((new Date(ts) - Date.now()) / 60000);
  return !(min > 0) ? 'ending now' : min < 90 ? `${plural(min, 'minute', 'minutes')} left` : `about ${plural(Math.round(min / 60), 'hour', 'hours')} left`;
}
// From the lockdown part's last look (GET /api/lockdown); null while it is not known.
const lockedDown = () => !!(AW.lockdown && AW.lockdown.on && AW.lockdown.on());
const protectedIds = () => (G.state.data && Array.isArray(G.state.data.protected) ? G.state.data.protected : []);

/** The big light: which one, its picture (not only a colour), a headline and one sentence. */
function light() {
  const d = G.state.data;
  if (S.online === false) return { tone: 'off', icon: 'power', title: 'AgentWarden is not running', text: 'This page cannot see your AI tools until the AgentWarden service is back.' };
  if (lockedDown()) {
    const tools = protectedIds().length ? 'Your protected AI tools may only read: new commands and file changes are refused when the tool asks. ' : '';
    return { tone: 'red', icon: 'lock', title: 'Lockdown is on', text: `${tools}Sandboxes are frozen and no agent can be started. They stay paused after lockdown ends, until you resume each one.` };
  }
  if (G.state.missing) return { tone: 'off', icon: 'power', title: 'Not available yet', text: 'The AgentWarden service that is running cannot protect the AI tools you already use. Install the newest version, or run an agent in a sandbox.' };
  if (!d) return G.state.error
    ? { tone: 'off', icon: 'alert', title: 'The protection status could not be loaded', text: G.state.error }
    : { tone: 'off', icon: 'clock', title: 'Checking your protection…', text: 'This takes a moment.' };
  const why = clean(d.light_reason);
  if (d.paused) {
    const who = d.paused.tool ? `${toolName(d.paused.tool)} is` : 'Your AI tools are';
    return { tone: d.light === 'red' ? 'red' : 'yellow', icon: 'pause', title: `Protection${d.paused.tool ? ` for ${toolName(d.paused.tool)}` : ''} is paused until ${clock(d.paused.until)}`, text: `${who} not stopped or asked right now. Protection turns itself back on (${timeLeft(d.paused.until)}).` };
  }
  if (d.light === 'red') return { tone: 'red', icon: 'x', title: 'Something needs a look', text: why || 'AgentWarden blocked something or found a warning.' };
  if (d.light === 'yellow') return { tone: 'yellow', icon: 'alert', title: 'Something is waiting for you', text: why || 'Look at the items below.' };
  // Whether anything can be protected here is known only once the tools are: no advice before.
  if (!protectedIds().length && !G.tools.data && !G.tools.error && !G.tools.missing) return { tone: 'off', icon: 'clock', title: 'Checking your protection…', text: 'This takes a moment.' };
  if (!protectedIds().length && (G.tools.data || []).some(t => t.can_protect === false)) return { tone: 'off', icon: 'power', title: 'Guard mode works on Windows only', text: 'In this build AgentWarden cannot check the AI tools you already use on this system. Run an agent in a sandbox instead.' };
  if (!protectedIds().length) return { tone: 'off', icon: 'power', title: 'Nothing is protected yet', text: 'Choose the AI tools you use. AgentWarden then checks what they do and asks you before something risky happens.' };
  return { tone: 'green', icon: 'shield', title: 'Protection is on', text: why || 'Nothing needs your attention.' };
}

// ------------------------------------------------------------------ actions
async function markSeen() {
  if (await change('mark this as seen', () => api('POST', '/api/guard/seen'))) refreshState(true);
}
async function resume() {
  if (!await change('turn protection back on', () => api('POST', '/api/guard/resume'))) return;
  toast('ok', 'Protection is back on');
  refreshState(true);
}
async function pause() {
  const ids = protectedIds();
  const choice = { minutes: 15, tool: '' };
  const end = m => clock(Date.now() + m * 60000);
  const label = () => `Pause until ${end(choice.minutes)}`;
  const ok = await openDialog(close => {
    const submit = h('button', { type: 'submit', class: 'btn btn-primary' }, label());
    return h('form', { class: 'dlg-body', onsubmit: ev => { ev.preventDefault(); close(true); } },
      h('h2', {}, 'Pause protection?'),
      h('p', { class: 'muted' }, 'While it is paused, AgentWarden does not stop or question what your AI tools do. It still keeps a record, and it still protects its own files and the keys it hid from an AI. Protection turns itself back on.'),
      h('fieldset', {}, h('legend', {}, 'For how long'), h('div', { class: 'stack' },
        [[15, '15 minutes'], [60, '1 hour'], [480, '8 hours']].map(([m, text]) => h('label', { class: 'check' },
          h('input', { type: 'radio', name: 'gd-pause', value: m, checked: m === choice.minutes, onchange: () => { choice.minutes = m; submit.textContent = label(); } }),
          h('span', {}, text, h('span', { class: 'muted' }, ` (until ${end(m)})`)))))),
      ids.length > 1 ? h('div', { class: 'field' }, h('label', { for: 'gd-pause-tool' }, 'Which AI tool'),
        h('select', { class: 'input', id: 'gd-pause-tool', onchange: ev => { choice.tool = ev.target.value; } },
          h('option', { value: '' }, 'All of them'), ids.map(id => h('option', { value: id }, `Only ${toolName(id)}`)))) : null,
      h('div', { class: 'dlg-actions' }, h('button', { type: 'button', class: 'btn', onclick: () => close(false) }, 'Keep protection on'), submit));
  });
  if (!ok) return;
  const body = choice.tool ? { minutes: choice.minutes, tool: choice.tool } : { minutes: choice.minutes };
  if (!await change('pause protection', () => api('POST', '/api/guard/pause', body))) return;
  toast('ok', `Paused until ${end(choice.minutes)}`, 'Protection turns itself back on.');
  refreshState(true);
}
async function trust(s) {
  const ok = await confirmDialog(byMemory(s) ? {
    title: 'Did you check this folder?',
    body: [`Hidden instructions for the AI were found in ${folderName(s) || 'this folder'} before, so AgentWarden asks before every risky action of ${toolName(s.tool)} here.`,
      'Clear it only if you looked at the file security memory names and it is harmless. To stop the warning for every session, mark it as a false alarm instead.'],
    confirm: 'Clear the warning', danger: false,
  } : {
    title: 'Did you check the warning?',
    body: [`${toolName(s.tool)} read something that looked like hidden instructions for the AI. Until you clear the warning, AgentWarden asks before every risky action in this session.`,
      'Clear it only if you looked at what was read and it is harmless.'],
    confirm: 'Clear the warning', danger: false,
  });
  if (!ok || !await change('clear the warning', () => api('POST', sessionUrl(s.key, '/trust')))) return;
  toast('ok', 'Warning cleared', 'Your normal rules apply to this session again.');
  refreshState(true);
}
/** Takes the supply chain part's "not trusted" mark off the project that holds `folder`. */
async function trustProject(folder) {
  const marked = AW.chain && AW.chain.markedFor ? AW.chain.markedFor(folder) : null;
  const path = (marked && marked.path) || folder;
  if (!path) return;
  const ok = await confirmDialog({
    title: 'Trust this project again?',
    body: [h('p', { class: 'gd-path' }, clean(path)),
      'AI tools that work here are then asked about the same things as anywhere else: your rules decide again. A question that is open now still waits for your answer.'],
    confirm: 'Trust it again', danger: false,
  });
  if (!ok || !await change('trust this project again', () => api('PUT', '/api/chain/projects', { path, state: 'trusted' }))) return;
  toast('ok', 'This project is trusted again', 'Your normal rules apply to AI tools working here.');
  if (AW.chain && AW.chain.refresh) await AW.chain.refresh();
  redraw();
}
/** Marks what security memory remembers about a session's place as a false alarm. */
async function falseAlarm(hit) {
  const ok = await confirmDialog({
    title: 'Mark as a false alarm?',
    body: [`AgentWarden stops warning about ${clean(hit.label) || 'this place'}, and the same finding does not come back.`, 'If something different is found there later, you are told again.'],
    confirm: 'Yes, a false alarm', danger: false,
  });
  if (!ok || !await change('mark this as a false alarm', () => api('POST', `/api/memory/${encodeURIComponent(hit.id)}/dismiss`))) return;
  toast('ok', 'Marked as a false alarm', 'New sessions there start without the warning. Clear it for this session with “Clear the warning”.');
  await Promise.all([G.open ? loadOpen() : null, load(G.sessions)]);
  redraw();
}
function focusFirst(root) {
  const el = root && root.querySelector('button, input, select, a[href], summary');
  if (el) { el.focus(); el.scrollIntoView({ block: 'nearest' }); }
}
/** Moves the focus to the heading of a part of the page that may have nothing to click. */
function goTo(root) {
  const el = root && (root.querySelector('h2, h3') || root.firstElementChild);
  if (!el) return;
  el.setAttribute('tabindex', '-1');
  el.focus({ preventScroll: true });
  el.scrollIntoView({ block: 'start' });
}

// ------------------------------------------------------------------ overview: light, decisions
function lightCard() {
  const l = light(), d = G.state.data || {}, t = d.today || {};
  // During lockdown the light shows lockdown, not what "Mark as seen" would clear, and pausing
  // or resuming is refused.
  const ready = !!G.state.data && S.online !== false && !G.state.missing && !lockedDown();
  const on = ready && protectedIds().length > 0;
  const btn = (key, cls, ic, label, onclick) => h('button', { type: 'button', key, class: 'btn ' + cls, 'data-fkey': 'gd-' + key, onclick }, icon(ic), label);
  const asked = S.approvals.length;
  const last = ready && d.last;
  // Yellow without a question, a pause or a tool to repair: a problem the light reports (actions
  // that went unchecked, say). Looking at it is what "Mark as seen" records. A problem only a
  // restart mends (problem_stays) gets no button: clicking it would change nothing.
  const problem = ready && d.light === 'yellow' && !Number(d.pending) && !asked && !d.paused && !d.problem_stays && !(G.tools.data || []).some(t => t.status === 'needs_attention');
  return h('section', { class: 'card', 'aria-label': 'Protection status' },
    h('div', { class: 'gd-top' },
      h('div', { class: 'gd-light ' + l.tone }, icon(l.icon)),
      h('div', { role: 'status' }, h('h2', {}, l.title), h('p', {}, l.text)),
      h('div', { class: 'gd-actions' },
        ready && asked ? btn('answer', 'btn-primary', 'approval', asked === 1 ? 'Answer the question' : `Answer ${asked} questions`, () => focusFirst($('#approvals'))) : null,
        ready && (d.light === 'red' || problem) ? btn('seen', asked ? '' : 'btn-primary', 'check', 'Mark as seen', markSeen) : null,
        ready && d.paused ? btn('resume', 'btn-primary', 'shield', 'Turn protection back on', resume) : null,
        on && !d.paused ? btn('pause', '', 'pause', 'Pause', pause) : null,
        !G.state.missing && G.state.error && !G.state.data ? btn('retry', '', 'refresh', 'Try again', loadAll) : null)),
    last || on ? h('div', { class: 'gd-today' },
      on ? (Number(t.checked)
        ? [h('span', {}, 'Today: ', h('b', {}, (Number(t.checked) || 0).toLocaleString()), ` ${Number(t.checked) === 1 ? 'action' : 'actions'} checked`),
          h('span', {}, h('b', {}, String(Number(t.asked) || 0)), ' asked you'),
          h('span', {}, h('b', {}, String(Number(t.blocked) || 0)), ' blocked'),
          h('span', {}, h('b', {}, String(Number(t.injections) || 0)), Number(t.injections) === 1 ? ' warning' : ' warnings')]
        : h('span', {}, 'Nothing to check yet today. Actions of your AI tools are counted here.')) : null,
      last ? h('span', { style: 'flex-basis:100%' }, 'Latest: ', h('span', { class: AW.toneClass(last) }, short(last.summary, 400)), ` (${fmtAgo(last.ts)}) `,
        last.session ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-last', onclick: () => openSession(last.session) }, 'Show details') : null) : null) : null,
    G.state.data && G.state.error ? h('div', { class: 'callout warn', style: 'margin-top:12px' }, `This may be out of date: ${G.state.error}`) : null);
}

/** Why a session asks about more: it read hidden instructions itself, or security memory
 *  remembers that they were found where it works (and it read nothing of the kind itself). */
const byMemory = s => !!s.tainted && Array.isArray(s.tainted_by) && s.tainted_by.length > 0 && s.tainted_by.every(b => b === 'memory');
const memoryHit = s => (s.memory && s.memory.hit && !s.memory.hit.cleared ? s.memory.hit : null);

/** Things only the user can settle. Waiting questions are in the bar above every page. */
function decisions() {
  const items = (G.sessions.data || []).filter(s => s.tainted).map(s => byMemory(s)
    ? h('li', { key: 'taint-' + s.key },
      h('div', {}, h('div', { class: 'gd-name' }, `${toolName(s.tool)} works where hidden instructions were found before`),
        h('div', { class: 'gd-sub' }, memoryHit(s) ? short(memoryHit(s).plain, 400) : `Security memory remembers ${folderName(s) || 'this folder'}.`, ' Until you check it, AgentWarden asks before every risky action there.')),
      h('div', { class: 'gd-actions' },
        h('button', { type: 'button', class: 'btn btn-sm btn-primary', 'data-fkey': 'gd-tl-' + s.key, onclick: () => openSession(s.key) }, icon('eye'), 'Show why'),
        lockedDown() ? null : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-tt-' + s.key, onclick: () => trust(s) }, 'I checked it')))
    : h('li', { key: 'taint-' + s.key },
      h('div', {}, h('div', { class: 'gd-name' }, `${toolName(s.tool)} may have read hidden instructions`),
        h('div', { class: 'gd-sub' }, `Something it read in ${folderName(s) || 'this session'} looks like orders for the AI, not information for you. Until you check it, AgentWarden asks before every risky action there.`)),
      h('div', { class: 'gd-actions' },
        h('button', { type: 'button', class: 'btn btn-sm btn-primary', 'data-fkey': 'gd-tl-' + s.key, onclick: () => openSession(s.key, 'actions') }, icon('eye'), 'See what it read'),
        lockedDown() ? null : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-tt-' + s.key, onclick: () => trust(s) }, 'It is harmless'))));
  for (const t of G.tools.data || []) {
    if (t.status !== 'needs_attention') continue;
    items.push(h('li', { key: 'tool-' + t.id },
      h('div', {}, h('div', { class: 'gd-name' }, `${toolName(t.id)} is not fully protected`),
        h('div', { class: 'gd-sub' }, clean(t.next_step) || 'Its settings changed, so it may no longer ask AgentWarden. Protect it again.')),
      h('div', { class: 'gd-actions' }, h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-ta-' + t.id, onclick: () => goTo($('[data-slot="gd-tools"]')) }, 'Go to your AI tools'))));
  }
  return items.length ? card('Needs your decision', 'alert', null, h('ul', { class: 'gd-list' }, items)) : null;
}

// ------------------------------------------------------------------ overview: tools (part I) and local AI (part L)
/** Something another script draws. Called on every update like the Overview cards, so it must
 *  return a new element made from its own state, or always the same element. */
function fillFrom(el, name, draw) {
  const box = el.querySelector(`[data-slot="${name}"]`);
  let node = null;
  try { node = draw(); } catch (err) { console.error(err); }
  if (node && node.parentNode === box) return;
  slot(el, name, node || null);
}
const STATUS = { protected: 'Protected', off: 'Not protected', needs_attention: 'Needs attention', not_installed: 'Not installed', not_supported: 'Not supported' };
let toolsEl = null; // the integrations part's section: asked for once per mount, it repaints itself
function toolsSection() {
  if (AW.integrations && AW.integrations.section) return toolsEl || (toolsEl = AW.integrations.section());
  const list = G.tools.data || [];
  if (!list.length) return G.tools.error ? card('Your AI tools', 'shield', null, h('div', { class: 'callout bad' }, `Your AI tools could not be loaded: ${G.tools.error}`)) : null;
  return card('Your AI tools', 'shield', null, h('ul', { class: 'gd-list' }, list.map(t => h('li', { key: t.id, style: 'grid-template-columns:minmax(0,1fr) auto' },
    h('span', { class: 'gd-name' }, toolName(t.id)),
    h('span', { class: 'badge' + (t.status === 'protected' ? ' st-working' : t.status === 'needs_attention' ? ' st-partial' : '') }, STATUS[t.status] || 'Unknown')))));
}

/** Cards of other parts that only appear when there is something to look at or decide. */
const NOTICES = [
  ['auditcheck', () => AW.auditcheck && AW.auditcheck.card()],
  ['chain', () => AW.chain && AW.chain.card()],
  ['netwatch', () => AW.netwatch && AW.netwatch.card()],
  ['memory', () => AW.memory && AW.memory.card()],
  ['review', () => AW.review && AW.review.card()],
  ['update', () => AW.update && AW.update.notice && AW.update.notice()],
];
function notices() {
  return NOTICES.map(([name, draw]) => {
    let node = null;
    try { node = draw() || null; } catch (err) { console.error(err); }
    if (node) node._key = node._key || 'gd-n-' + name;
    return node;
  });
}
/** The emergency switch: right below the light while lockdown is on, near the end otherwise. */
function lockdownControl(on) {
  if (!AW.lockdown || lockedDown() !== on) return null;
  let node = null;
  try { node = AW.lockdown.control(); } catch (err) { console.error(err); }
  if (!node) return null;
  return on ? node : card('In an emergency', 'lock', null, node);
}

// ------------------------------------------------------------------ overview: sessions
const sessionName = s => `${toolName(s.tool, s.tool_name)}${folderName(s) ? ` in ${folderName(s)}` : ''}`;
const sessionUrl = (key, rest) => `/api/guard/sessions/${encodeURIComponent(key)}${rest || ''}`;
const isLive = s => Date.now() - new Date(s.last_seen) < 120000;
function counts(s) {
  return [
    Number(s.blocked) ? h('span', { class: 'badge res-blocked' }, `${s.blocked} blocked`) : null,
    s.tainted ? h('span', { class: 'badge st-partial' }, 'Warning to check') : Number(s.injections) ? h('span', { class: 'badge' }, plural(s.injections, 'warning', 'warnings')) : null,
    Number(s.asked) ? h('span', { class: 'badge' }, plural(s.asked, 'question', 'questions')) : null,
    h('span', {}, plural(s.checked, 'action', 'actions') + ' checked'),
  ];
}
function reportButton(s, fkey) {
  if (!AW.incident || !AW.incident.open) return null;
  return h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': fkey, title: 'What happened, what was stopped and what to do now', onclick: () => AW.incident.open('guard', s.key) }, icon('file'), 'Open the report');
}
function sessionsCard() {
  const p = G.sessions;
  if (p.missing || G.state.missing) return null;
  if (!p.data) return card('Recent sessions', 'clock', null, p.error
    ? h('div', { class: 'callout bad' }, `The sessions could not be loaded: ${p.error}`)
    : h('p', { class: 'muted' }, 'Loading…'));
  if (!p.data.length && !protectedIds().length) return null; // the light already says what to do
  const list = G.allSessions ? p.data : p.data.slice(0, SESSIONS_SHOWN);
  return card('Recent sessions', 'clock', null,
    p.error ? h('div', { class: 'callout warn', style: 'margin-bottom:12px' }, `This list may be out of date: ${p.error}`) : null,
    list.length ? h('ul', { class: 'gd-list' }, list.map(s => h('li', { key: 's-' + s.key },
      h('div', {},
        h('div', { class: 'gd-name' }, sessionName(s), AW.chain && s.cwd ? [' ', AW.chain.badge(s.cwd)] : null),
        s.task ? h('div', { class: 'gd-sub gd-task' }, `“${short(s.task, 300)}”`) : null,
        AW.plan ? AW.plan.line(s) : null,
        h('div', { class: 'gd-meta' }, h('span', { title: fmtDateTime(s.last_seen) }, isLive(s) ? 'Active now' : fmtAgo(s.last_seen)), counts(s), AW.trust ? AW.trust.badge('session', s.key) : null)),
      h('div', { class: 'gd-actions' },
        Number(s.changes) ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-su-' + s.key, onclick: () => openSession(s.key, 'files') }, icon('restore'), `Undo changes (${s.changes})`) : null,
        Number(s.blocked) || Number(s.injections) ? reportButton(s, 'gd-sr-' + s.key) : null,
        h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-sd-' + s.key, 'aria-label': `Show details of ${sessionName(s)}`, onclick: () => openSession(s.key) }, 'Show details')))))
      : h('p', { class: 'muted', style: 'margin:0' }, protectedIds().length
        ? 'No sessions yet. Start one of your protected AI tools and work as usual: it shows up here.'
        : 'When a protected AI tool works on this PC, you see here what it did, what was stopped, and you can undo its changes.'),
    p.data.length > SESSIONS_SHOWN ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', style: 'margin-top:12px', 'data-fkey': 'gd-allsess', onclick: () => { G.allSessions = !G.allSessions; redraw(); } },
      G.allSessions ? 'Show fewer' : `Show all ${p.data.length} sessions`) : null);
}

// ------------------------------------------------------------------ one session
/** Shows one session instead of the overview. `at`: 'files' or 'actions' jumps there. */
async function openSession(key, at) {
  const o = G.open = { key, data: null, changes: null, error: null, filesError: null, all: null, allFiles: false, versions: new Set(), skipped: [], busy: false, back: document.activeElement && document.activeElement.dataset.fkey };
  AW.goPage(PAGE);
  focusOn('#gd-h');
  await loadOpen();
  redraw();
  if (at && G.open === o) focusOn(at === 'files' ? '#gd-files' : '#gd-acts');
}
function closeSession() {
  const back = G.open && G.open.back;
  G.open = null;
  AW.goPage(PAGE);
  focusOn(back ? `[data-fkey="${CSS.escape(back)}"]` : '#gd-h');
}
function focusOn(sel) {
  const el = $(sel, $('#content')) || $('#gd-h');
  if (!el) return;
  el.focus({ preventScroll: true });
  el.scrollIntoView({ block: sel === '#gd-h' ? 'nearest' : 'start' });
}
async function loadOpen() {
  const o = G.open;
  if (!o) return;
  const get = async (rest, ok, failed) => { try { ok(await api('GET', sessionUrl(o.key, rest))); } catch (err) { failed(err.status === 404 ? 'AgentWarden no longer has this session.' : err.message); } };
  await Promise.all([
    get('', d => { o.data = d; o.error = null; }, e => { o.error = e; }),
    get('/runs-later', d => { o.later = d; }, () => { o.later = null; }),
    get('/changes', d => { o.changes = Array.isArray(d) ? d : []; o.filesError = null; }, e => { o.filesError = e; }),
  ]);
}

const mattered = a => (a.rule && a.rule !== 'allow') || (a.findings || []).length > 0 || ['danger', 'warning', 'blocked'].includes(a.tone);
/** Who or what decided, in plain words (`decided_by` of Guard core's record). */
function decided(a) {
  const blocked = a.rule === 'block', allowed = a.rule === 'allow';
  switch (a.decided_by) {
    case 'rule': return blocked ? 'Blocked by your rules.' : null; // an allowed action needs no line
    case 'you': return blocked ? 'You said no.' : allowed ? 'You allowed it.' : 'You were asked.';
    case 'tool': return a.rule === 'ask' ? 'The AI tool asked you, with AgentWarden\'s reasons.' : null;
    case 'no_answer': return 'Nobody answered in time, so it was blocked.';
    case 'self_protect': return 'Always blocked: it would have changed or stopped AgentWarden itself.';
    case 'lockdown': return 'Refused because lockdown was on.';
    case 'review': return 'Blocked on the second opinion of your local AI.';
    case 'paused': return 'Protection was paused, so it was not stopped.';
    case 'off': return 'AgentWarden was not running. Blocked, as you chose for that case.';
    case 'copy_slow': return 'Not allowed: saving copies of the files first took longer than the AI tool could wait.';
    // Records of older versions.
    case 'user': return 'You decided.';
    case 'timeout': return 'Nobody answered in time.';
    default: return null;
  }
}
function actionRow(a) {
  const why = (a.findings || []).map(f => clean(f.what)).filter(Boolean);
  const said = short(a.summary || a.target || a.tool, 500);
  const target = short(a.target, 300);
  return h('li', { class: 'gd-act', key: 'a-' + a.ts + target },
    h('time', { datetime: a.ts, title: fmtDateTime(a.ts) }, fmtTime(a.ts)),
    h('div', { class: 'gd-said' }, h('div', { class: mattered(a) ? AW.toneClass(a) : '' }, said),
      target && !said.includes(target) ? h('div', { class: 'gd-path muted' }, target) : null,
      why.length ? h('div', { class: 'gd-sub' }, `Why: this would ${why.join(', and ')}.`) : null,
      decided(a) ? h('div', { class: 'gd-sub' }, decided(a)) : null),
    a.rule === 'block' ? h('span', { class: 'badge res-blocked' }, 'Blocked') : a.rule === 'ask' ? h('span', { class: 'badge st-partial' }, 'Asked') : h('span', { class: 'badge' }, 'Allowed'));
}
function actionsCard(o) {
  const list = (o.data && Array.isArray(o.data.actions) ? o.data.actions : []).slice().sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
  const key = list.filter(mattered);
  const all = o.all ?? !key.length; // start with what mattered, if anything did
  const rows = all ? list : key;
  const choose = (v, text) => h('label', {}, h('input', { type: 'radio', name: 'gd-all', checked: all === v, 'data-fkey': 'gd-all-' + v, onchange: () => { o.all = v; redraw(); } }), h('span', {}, text));
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h3', { id: 'gd-acts', tabindex: '-1' }, icon('activity'), 'What it did')),
    list.length ? h('div', { class: 'seg', role: 'radiogroup', 'aria-label': 'Which actions to show', style: 'margin-bottom:8px' },
      choose(false, `What mattered (${key.length})`), choose(true, `Everything (${list.length})`)) : null,
    rows.length ? h('ul', { class: 'gd-acts' }, rows.map(actionRow)) : h('p', { class: 'muted', style: 'margin:0' }, list.length ? 'Nothing was blocked, asked about or warned about.' : 'No actions recorded.'),
    list.length >= 200 ? h('p', { class: 'muted', style: 'margin:12px 0 0' }, 'The last 200 actions are shown.') : null);
}

const OP = {
  create: { name: 'New file', undo: 'Remove', before: 'before it was created' },
  modify: { name: 'Changed', undo: 'Put back', before: 'before this change' },
  delete: { name: 'Deleted', undo: 'Bring back', before: 'before it was deleted' },
};
const opOf = c => OP[c.op] || OP.modify;
/** The changes of each file together, oldest first (the oldest leads back to how the file was);
 *  the files that changed last come first. */
function byFile(changes) {
  const files = new Map();
  for (const c of changes.slice().sort((a, b) => a.n - b.n)) {
    const k = String(c.path || '').toLowerCase();
    if (files.has(k)) files.get(k).push(c); else files.set(k, [c]);
  }
  return [...files.values()].sort((a, b) => String(b.at(-1).ts).localeCompare(String(a.at(-1).ts)));
}
/** How many files some changes belong to (one file can have several changes). */
const filesOf = (o, ns) => new Set(ns.map(n => ((o.changes || []).find(c => c.n === n) || { path: '#' + n }).path).map(p => String(p).toLowerCase())).size;
async function restore(o, items, question, force) {
  if (question && !await confirmDialog(question)) return;
  o.busy = true; redraw();
  const r = await change('undo this', () => api('POST', sessionUrl(o.key, '/restore'), force ? { items, force: true } : { items }));
  o.busy = false;
  if (r) {
    o.skipped = Array.isArray(r.skipped) ? r.skipped : [];
    // Counted in files, as the question before it: the service says how many files it put back.
    const n = Number(r.files ?? r.restored) || 0;
    const left = filesOf(o, o.skipped.map(x => x.n));
    if (o.skipped.length) toast('warn', n ? `Undone for ${plural(n, 'file', 'files')}, ${plural(left, 'file', 'files')} left as ${left === 1 ? 'it is' : 'they are'}` : 'Nothing was undone', 'The list says why.');
    else toast('ok', `Undone for ${plural(n, 'file', 'files')}`);
  }
  await Promise.all([loadOpen(), load(G.sessions)]); // also after a failure: part of it may be done
  redraw();
}
const SAFE_NOTE = 'AgentWarden first saves the files as they are now. A file you changed yourself since then is left alone.';
function undoAll(o, files) {
  const n = k => files.filter(f => f[0].op === k).length;
  const what = [n('create') ? `remove ${plural(n('create'), 'new file', 'new files')}` : null, n('modify') ? `put ${plural(n('modify'), 'changed file', 'changed files')} back` : null, n('delete') ? `bring back ${plural(n('delete'), 'deleted file', 'deleted files')}` : null].filter(Boolean);
  return restore(o, null, {
    title: `Undo every change in this session?`,
    body: [`This will ${what.length > 1 ? what.slice(0, -1).join(', ') + ' and ' + what.at(-1) : what[0]}.`, SAFE_NOTE],
    confirm: `Undo ${plural(files.length, 'file', 'files')}`,
  });
}
function undoOne(o, c, name) {
  return restore(o, [c.n], {
    title: `${opOf(c).undo}: ${short(base(c.path), 80)}`,
    body: [c.op === 'create' ? 'The AI tool created this file. It will be removed.' : `The file goes back to how it was ${opOf(c).before} (${fmtDateTime(c.ts)}).`, h('p', { class: 'gd-path' }, name), SAFE_NOTE],
    confirm: opOf(c).undo, danger: c.op !== 'delete',
  });
}
function undoButton(o, c, fkey) {
  if (c.restored) return h('span', { class: 'badge st-working' }, icon('check'), 'Undone');
  if (!c.can_restore) return h('span', { class: 'badge' }, 'Cannot be undone');
  const name = clean(c.path);
  return h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': fkey, disabled: o.busy, 'aria-label': `${opOf(c).undo} ${name}`, onclick: () => undoOne(o, c, name) }, icon(c.op === 'create' ? 'trash' : 'restore'), opOf(c).undo);
}
function fileRow(o, f, cwd) {
  const first = f[0], last = f[f.length - 1], path = clean(first.path), open = o.versions.has(path);
  // The oldest change that is not undone leads back to how the file was, also when the
  // AI tool changed it again after an earlier Undo.
  const target = f.find(c => !c.restored) || last;
  const inside = cwd && path.toLowerCase().startsWith(cwd.toLowerCase() + '\\') ? path.slice(cwd.length + 1) : path;
  const kind = first.op === 'create' && last.op === 'delete' ? 'Created and deleted again' : last.op === 'delete' ? OP.delete.name : opOf(first).name;
  return h('li', { key: 'f-' + path },
    h('div', {}, h('div', { class: 'gd-path', title: path }, inside),
      h('div', { class: 'gd-meta' }, h('span', {}, kind), last.size != null && last.op !== 'delete' ? h('span', {}, fmtBytes(last.size)) : null, h('span', { title: fmtDateTime(last.ts) }, fmtAgo(last.ts)),
        f.length > 1 ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-fv-' + first.n, 'aria-expanded': String(open), onclick: () => { if (open) o.versions.delete(path); else o.versions.add(path); redraw(); } }, `${open ? 'Hide' : 'Show'} its ${f.length} changes`) : null),
      !target.can_restore && !target.restored && target.why_not ? h('div', { class: 'gd-sub' }, clean(target.why_not)) : null),
    h('div', { class: 'gd-actions' }, undoButton(o, target, 'gd-fu-' + first.n)),
    open ? h('ul', { class: 'gd-versions' }, f.map(c => h('li', { key: 'v-' + c.n },
      h('span', {}, `${opOf(c).name} at ${fmtTime(c.ts)}`, !c.can_restore && !c.restored && c.why_not ? h('span', { class: 'muted' }, `: ${clean(c.why_not)}`) : null),
      undoButton(o, c, 'gd-vu-' + c.n)))) : null);
}
function skippedNote(o) {
  if (!o.skipped.length) return null;
  const find = n => (o.changes || []).find(c => c.n === n) || { path: `Change ${n}` };
  const again = o.skipped.map(x => x.n).filter(n => find(n).can_restore);
  const left = filesOf(o, o.skipped.map(x => x.n));
  return h('div', { class: 'callout warn', style: 'margin-bottom:12px' },
    h('strong', {}, `${plural(left, 'file was', 'files were')} left as ${left === 1 ? 'it is' : 'they are'}:`),
    h('ul', { style: 'margin:6px 0;padding-left:20px;max-height:180px;overflow:auto', tabindex: left > 5 ? '0' : null },
      // One line per file: the first reason given for it.
      o.skipped.filter((x, i, all) => all.findIndex(y => String(find(y.n).path).toLowerCase() === String(find(x.n).path).toLowerCase()) === i)
        .map(x => h('li', { key: 'k-' + x.n }, h('span', { class: 'gd-path' }, clean(find(x.n).path)), ` ${clean(x.why)}`))),
    h('div', { class: 'row' },
      again.length ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-force', disabled: o.busy, onclick: () => restore(o, again, {
        title: 'Replace these files anyway?',
        body: [`${plural(filesOf(o, again), 'file', 'files')} may contain your own newer work. The version from before the AI tool's change replaces it.`, 'AgentWarden first saves the files as they are now.'],
        confirm: `Replace ${plural(filesOf(o, again), 'file', 'files')}`,
      }, true) }, 'Undo these too') : null,
      h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-skipok', onclick: () => { o.skipped = []; redraw(); } }, 'Leave them')));
}
function filesCard(o) {
  const files = byFile(o.changes || []);
  const open = files.filter(f => f.some(c => c.can_restore && !c.restored));
  const list = o.allFiles ? files : files.slice(0, FILES_SHOWN);
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h3', { id: 'gd-files', tabindex: '-1' }, icon('file'), 'Files it changed'),
      open.length > 1 ? h('button', { type: 'button', class: 'btn btn-sm btn-danger-outline', 'data-fkey': 'gd-undoall', disabled: o.busy, onclick: () => undoAll(o, open) }, icon('restore'), 'Undo everything') : null),
    skippedNote(o),
    o.filesError ? h('div', { class: 'callout bad' }, `The changes could not be loaded: ${o.filesError}`)
      : !o.changes ? h('p', { class: 'muted' }, 'Loading…')
      : files.length ? [h('ul', { class: 'gd-list' }, list.map(f => fileRow(o, f, clean((o.data || {}).cwd).replace(/[\\/]+$/, '')))),
        files.length > list.length ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', style: 'margin-top:12px', 'data-fkey': 'gd-allfiles', onclick: () => { o.allFiles = true; redraw(); } }, `Show all ${files.length} files`) : null,
        o.data && o.data.cwd ? h('p', { class: 'muted', style: 'margin:12px 0 0;font-size:13px' }, 'Files are shown from the project folder ', h('span', { class: 'gd-path' }, clean(o.data.cwd)), '.') : null,
        h('p', { class: 'muted', style: 'margin:12px 0 0;font-size:13px' }, 'This list has the changes the AI tool announced. A program it started can change more files without AgentWarden knowing.')]
      : h('p', { class: 'muted', style: 'margin:0' }, 'No changed files that AgentWarden knows of.'));
}
function sessionHead(o) {
  const s = o.data || (G.sessions.data || []).find(x => x.key === o.key) || {};
  const dt = (k, ...v) => [h('dt', {}, k), h('dd', {}, ...v)];
  const hit = memoryHit(s);
  const marked = AW.chain && AW.chain.markedFor && s.cwd ? AW.chain.markedFor(s.cwd) : null;
  const clear = () => lockedDown() ? null : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-o-trust', onclick: () => trust(Object.assign({}, s, { key: o.key })) }, 'Clear the warning');
  return [
    o.error ? h('div', { class: 'callout bad' }, `This session could not be loaded: ${o.error}`) : null,
    s.tainted && !byMemory(s) ? h('div', { class: 'callout warn' }, h('strong', {}, 'It may have read hidden instructions. '), 'Look for the warning under “What it did”. Until you clear it, AgentWarden asks before every risky action in this session.',
      h('div', { class: 'row', style: 'margin-top:8px' }, clear())) : null,
    // Security memory: where this session works, hidden instructions were found before.
    hit ? h('section', { class: 'card', key: 'gd-o-mem' },
      h('div', { class: 'card-head' }, h('h3', {}, icon('clock'), 'Security memory')),
      h('p', { style: 'margin:0' }, short(hit.plain, 600)),
      h('p', { class: 'muted', style: 'margin:8px 0 0' }, s.tainted && byMemory(s)
        ? 'So AgentWarden asks before every risky action in this session (deleting, uploading, secrets, system changes, downloads that run, unknown sites). Memory never blocks anything by itself.'
        : 'This session was told about it. Memory never blocks anything by itself.'),
      h('div', { class: 'row', style: 'margin-top:10px' },
        s.tainted && byMemory(s) ? clear() : null,
        lockedDown() || !hit.id ? null : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-o-falsealarm', onclick: () => falseAlarm(hit) }, icon('check'), 'This was a false alarm'),
        h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-o-memory', onclick: () => AW.goPage('memory') }, 'Open Memory'))) : null,
    // The supply chain check: the person marked this project as not trusted.
    marked ? h('div', { class: 'callout warn', key: 'gd-o-chain' }, h('strong', {}, 'You marked this project as not trusted. '),
      'AI tools working here are asked about more: uploads, secrets, downloads that run, system changes, unknown sites and deletes.',
      lockedDown() ? null : h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-o-chaintrust', onclick: () => trustProject(s.cwd) }, 'Trust this project again'))) : null,
    s.tool ? card('Session', 'clock', reportButton({ key: o.key }, 'gd-o-report'),
      h('dl', { class: 'kv', style: 'margin:0' },
        dt('AI tool', toolName(s.tool, s.tool_name)),
        s.cwd ? dt('Folder', h('span', { class: 'gd-path' }, clean(s.cwd))) : null,
        s.task ? dt('What you asked', short(s.task, 1000)) : null,
        s.expected && s.expected.summary ? dt('Local AI expected', short(s.expected.summary, 600)) : null,
        dt('Started', fmtDateTime(s.started)),
        dt('Last activity', isLive(s) ? 'Active now' : fmtAgo(s.last_seen)),
        dt('In short', h('span', { class: 'gd-meta', style: 'margin:0' }, counts(s))))) : null,
    s.tool && AW.trust ? AW.trust.card('session', o.key) : null,
  ];
}

// ------------------------------------------------------------------ how careful: profiles and own rules
/** Saves part of the settings on top of what is stored now, so a change made elsewhere is kept. */
async function saveConfig(fields) {
  const now = await api('GET', G.config.url);
  const d = await api('PUT', G.config.url, Object.assign({}, now.config, fields));
  G.config.seq++; // an older answer still on its way must not replace this one
  G.config.data = d && d.config ? d : Object.assign({}, now, { config: Object.assign({}, now.config, fields) });
}
const profileOf = id => ((G.config.data && G.config.data.profiles) || []).find(p => p.id === id);
const profileName = id => (id === 'custom' ? 'My own rules' : (profileOf(id) || {}).name || id);
function rulesOf(cfg) {
  if (cfg.profile !== 'custom') return Object.assign({}, (profileOf(cfg.profile) || {}).rules);
  return Object.assign({}, (profileOf('developer') || {}).rules, cfg.custom);
}

let pickTimer = null;
/** Waits a moment before saving, so moving through the cards with the arrow keys saves once. */
function pickProfile(id) {
  G.picked = id;
  clearTimeout(pickTimer);
  pickTimer = setTimeout(async () => {
    const ok = id === G.config.data.config.profile || await change('change the rules', () => saveConfig({ profile: id }));
    if (G.picked !== id) return; // another card was chosen meanwhile
    G.picked = null;
    if (ok) toast('ok', `Saved: ${profileName(id)}`);
    redraw();
  }, 600);
  redraw();
}
function profileCards() {
  const p = G.config;
  if (!p.data) return p.error
    ? [h('div', { class: 'callout bad' }, `The settings could not be loaded: ${p.error}`), h('button', { type: 'button', class: 'btn btn-sm', style: 'margin-top:8px', 'data-fkey': 'gd-cfg-retry', onclick: () => load(G.config).then(redraw) }, icon('refresh'), 'Try again')]
    : h('p', { class: 'muted' }, 'Loading…');
  const cfg = p.data.config, current = G.picked || cfg.profile;
  const list = (p.data.profiles || []).filter(x => x.id !== 'custom');
  if (cfg.profile === 'custom' || Object.keys(cfg.custom || {}).length) list.push({ id: 'custom', name: 'My own rules', plain: 'What you chose under “Adjust the rules”.' });
  return h('div', { class: 'gd-cards', role: 'radiogroup', 'aria-label': 'How careful AgentWarden is' }, list.map(x => h('label', { class: 'agent-opt', key: 'p-' + x.id },
    h('input', { type: 'radio', name: 'gd-profile', value: x.id, checked: x.id === current, 'data-fkey': 'gd-p-' + x.id, onchange: () => pickProfile(x.id) }),
    h('span', { class: 'box' }, h('strong', {}, x.name, h('span', { class: 'gd-on' }, icon('check'))), h('small', {}, x.plain)))));
}

const lines = s => [...new Set(String(s).split(/\r?\n/).map(x => x.trim()).filter(Boolean))];
/** The form behind "Adjust the rules". Built once per stored version and never patched, so that
 *  a refresh of the page cannot touch what the user is typing. */
function drawAdjust(box) {
  const data = G.config.data, stored = data && JSON.stringify(data.config);
  if (!box || !data || box._stored === stored) return;
  if (box._dirty && box._dirty()) return;
  const cfg = JSON.parse(stored), before = rulesOf(cfg);
  const d = { rules: { ...before }, trusted_sites: [...(cfg.trusted_sites || [])], programs: (cfg.trusted_programs || []).join('\n'), paths: (cfg.protected_paths || []).join('\n'), scan_content: cfg.scan_content !== false, backups: cfg.backups !== false, when_off: cfg.when_off || 'allow' };
  const start = JSON.stringify(d);
  box._stored = stored;
  box._dirty = () => JSON.stringify(d) !== start;
  const rulesChanged = () => JSON.stringify(d.rules) !== JSON.stringify(before);

  const note = h('p', { class: 'muted', style: 'margin:0' }), err = h('div', { role: 'alert' });
  const save = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save changes');
  const onEdit = () => { note.textContent = rulesChanged() && cfg.profile !== 'custom' ? `Saving switches from “${profileName(cfg.profile)}” to your own rules.` : box._dirty() ? 'You have changes that are not saved.' : ''; err.replaceChildren(); };
  const discard = () => { box._stored = null; box._dirty = null; drawAdjust(box); focusFirst(box); };
  const submit = async () => {
    // A site typed without choosing "Add" would be lost: add it the same way, or stop at its error.
    const site = box.querySelector('#gd-sites');
    if (site.value.trim()) site.nextElementSibling.click();
    if (site.value.trim()) { site.focus(); return; }
    const fields = { trusted_sites: d.trusted_sites, trusted_programs: lines(d.programs), protected_paths: lines(d.paths), scan_content: d.scan_content, backups: d.backups, when_off: d.when_off };
    if (rulesChanged()) { fields.profile = 'custom'; fields.custom = d.rules; }
    save.disabled = true; err.replaceChildren();
    try {
      await saveConfig(fields);
      toast('ok', 'Your rules are saved');
      box._stored = null; box._dirty = null; // draw again from what is stored now
      redraw();
      focusFirst(box);
    } catch (e) {
      save.disabled = false;
      err.replaceChildren(h('div', { class: 'callout bad' }, `The changes could not be saved: ${e.message}`));
    }
  };
  const ruleRow = c => {
    const id = 'gd-r-' + c.id, choices = [['allow', 'Allow'], ['ask', 'Ask me'], ['block', 'Block']];
    return h('div', { class: 'gd-rule' },
      h('div', {}, h('b', { id }, c.name), h('small', {}, c.plain), c.example ? h('small', {}, `Example: ${c.example}`) : null),
      c.fixed ? h('span', { class: 'badge' }, icon('lock'), 'Always blocked') : h('div', { class: 'seg', role: 'radiogroup', 'aria-labelledby': id },
        choices.map(([v, text]) => h('label', {}, h('input', { type: 'radio', name: id, value: v, checked: (d.rules[c.id] || 'allow') === v, onchange: () => { d.rules[c.id] = v; } }), h('span', {}, text)))));
  };
  const area = (id, label, key, hint, ph) => h('div', { class: 'field' }, h('label', { for: id }, label),
    h('textarea', { class: 'input mono', id, rows: 3, spellcheck: 'false', placeholder: ph, 'aria-describedby': id + '-h', oninput: ev => { d[key] = ev.target.value; } }, d[key]), h('div', { class: 'hint', id: id + '-h' }, hint));
  const check = (key, text, hint) => h('div', {}, h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: d[key], onchange: ev => { d[key] = ev.target.checked; } }), text), h('div', { class: 'muted', style: 'font-size:12.5px;margin-left:24px' }, hint));

  // The fields update `d` first; then the events reach the form. The list of sites only has clicks and Enter.
  const form = h('form', { class: 'stack', style: 'gap:14px', novalidate: true, onsubmit: ev => { ev.preventDefault(); submit(); }, oninput: onEdit, onchange: onEdit, onclick: onEdit, onkeyup: onEdit },
    h('p', { class: 'muted', style: 'margin:0' }, 'Allow: it happens and is recorded. Ask me: you decide each time. Block: it never happens.'),
    h('div', {}, (data.categories || []).map(ruleRow)),
    chipEditor({ label: 'Websites you trust', values: d.trusted_sites, id: 'gd-sites', hint: 'Your AI tools may open these without a question, also addresses that end in them, such as docs.github.com.' }),
    area('gd-paths', 'More files and folders to protect', 'paths', 'One per line. AgentWarden treats them like passwords and keys.', 'C:\\Users\\me\\Documents\\Taxes'),
    area('gd-programs', 'Programs you trust', 'programs', 'One per line. Normal use of these does not ask about installing or new websites.', 'npm'),
    check('scan_content', 'Look for hidden instructions in what AI tools read', 'Websites and files can contain text that tries to give the AI orders.'),
    check('backups', 'Save a copy of a file before an AI tool changes or deletes it', 'Undo needs this.'),
    h('div', { class: 'field' }, h('label', { for: 'gd-off' }, 'When AgentWarden is not running'),
      h('select', { class: 'input', id: 'gd-off', value: d.when_off, onchange: ev => { d.when_off = ev.target.value; } },
        h('option', { value: 'allow' }, 'AI tools work normally, without checks'), h('option', { value: 'block_risky' }, 'Block everything that would need a question'))),
    err, note,
    h('div', { class: 'row' }, save, h('button', { type: 'button', class: 'btn', onclick: discard }, 'Discard changes')));
  box.replaceChildren(form);
}

function honestNote() {
  return h('div', { class: 'callout' }, h('strong', {}, 'What this can and cannot do. '),
    'Your AI tools ask AgentWarden before they act. That stops many mistakes and attacks, but it is not a wall: a program on your PC could get around it. For work you do not trust, run the agent in a sandbox, where Windows itself sets the limits.',
    h('div', { style: 'margin-top:8px;display:flex;gap:8px;flex-wrap:wrap' },
      h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-sandbox', onclick: () => AW.openNewSandbox() }, icon('plus'), 'Create a sandbox'),
      // [attack lab] the card is on the Test lab page
      h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-lab', onclick: () => AW.goTab('testlab') }, icon('shield'), 'Test it with pretend attacks')));
}

// ------------------------------------------------------------------ the page
const view = {
  mount(el) {
    if (G.open) {
      el.append(h('div', { class: 'gd' },
        h('div', {}, h('button', { type: 'button', class: 'btn btn-sm btn-ghost gd-back', onclick: closeSession }, icon('chevron'), 'Back to Protection')),
        h('h1', { id: 'gd-h', tabindex: '-1' }),
        slotDiv('gd-o-head', { class: 'stack', style: 'gap:16px' }), slotDiv('gd-o-later'), slotDiv('gd-o-files'), slotDiv('gd-o-actions')));
      return;
    }
    toolsEl = null;
    el.append(h('div', { class: 'gd' },
      h('h1', { id: 'gd-h', tabindex: '-1' }, 'Protection'),
      slotDiv('gd-light'), slotDiv('gd-lock-on'), slotDiv('gd-tools'), slotDiv('gd-todo'), slotDiv('gd-more', { class: 'stack', style: 'gap:16px' }), slotDiv('gd-sessions'),
      h('section', { class: 'card', 'data-rules': '' },
        h('div', { class: 'card-head' }, h('h3', {}, icon('policy'), 'How careful should AgentWarden be?')),
        slotDiv('gd-profiles'),
        h('details', { class: 'adv', style: 'margin-top:12px' }, h('summary', {}, icon('chevron'), 'Adjust the rules'), h('div', { class: 'adv-body', 'data-adjust': '' }))),
      slotDiv('gd-localai'), slotDiv('gd-lock-off'), slotDiv('gd-note')));
    loadAll().then(schedule);
  },
  update(el) {
    const o = G.open;
    if (o) {
      const s = o.data || (G.sessions.data || []).find(x => x.key === o.key);
      $('#gd-h', el).textContent = s && s.tool ? sessionName(s) : 'Session';
      slot(el, 'gd-o-head', sessionHead(o));
      // Files that something runs by itself later (ui-runlater.js).
      slot(el, 'gd-o-later', AW.runlater && o.later ? AW.runlater.sessionCard(o.later, s && s.cwd, x => undoButton(o, x, 'gd-later-' + x.n)) : null);
      slot(el, 'gd-o-files', o.data || o.changes ? filesCard(o) : null);
      slot(el, 'gd-o-actions', o.data ? actionsCard(o) : o.error ? null : h('p', { class: 'muted' }, 'Loading…'));
      return;
    }
    slot(el, 'gd-light', lightCard());
    slot(el, 'gd-lock-on', lockdownControl(true));
    fillFrom(el, 'gd-tools', toolsSection);
    slot(el, 'gd-todo', decisions());
    slot(el, 'gd-more', notices());
    slot(el, 'gd-sessions', sessionsCard());
    const rules = el.querySelector('[data-rules]');
    rules.hidden = G.config.missing;
    rules.querySelector('details').hidden = !G.config.data;
    slot(el, 'gd-profiles', profileCards());
    drawAdjust(el.querySelector('[data-adjust]'));
    fillFrom(el, 'gd-localai', () => AW.localai && AW.localai.card ? AW.localai.card() : null);
    slot(el, 'gd-lock-off', lockdownControl(false));
    slot(el, 'gd-note', honestNote());
  },
};

// Says in words what the light says in colour, for people who are on another page.
function badge() {
  const d = G.state.data;
  if (!d || G.state.missing) return null;
  const text = d.light === 'red' ? ['res-blocked', 'Look'] : d.paused ? ['st-partial', 'Paused'] : d.light === 'yellow' ? ['st-partial', 'Waiting'] : null;
  return text ? h('span', { class: 'badge ' + text[0], style: 'margin-left:auto' }, text[1]) : null;
}

// Questions from a protected AI tool: there is no sandbox, so name the tool.
AW.hooks.approvalKinds.guard = (a, decide) => {
  // The daemon names the session as sandbox_id "guard:<key>" and the tool in kind_label ("Codex, Guard mode").
  const key = a.session || String(a.sandbox_id || '').replace(/^guard:/, '');
  const s = (G.sessions.data || []).find(x => x.key === key);
  const who = short(a.tool_name || (s && s.tool_name) || String(a.kind_label || '').replace(/, Guard mode$/, ''), 60) || 'An AI tool';
  const btn = (key, cls, label, allow, remember, ic) => h('button', { type: 'button', class: 'btn btn-sm ' + cls, 'data-fkey': `ap-${key}-${a.id}`, onclick: () => decide(a, allow, remember) }, ic ? icon(ic) : null, label);
  // The question carries the supply chain part's opinion: the person marked this project as
  // not trusted. Taking the mark off is offered next to the answer, never instead of it.
  const fromChain = Array.isArray(a.advice) && a.advice.some(x => x && x.source === 'chain');
  // The title is what the tool wants to do ("send a file to …"), or, when one of AgentWarden's
  // parts is why it asks, that part's sentence ("You marked this project …"): that one is not
  // put after "wants to", and not repeated in the details.
  const reasonTitle = /^[A-Z]/.test(String(a.title || ''));
  const detail = reasonTitle ? String(a.detail || '').split('\n').filter(l => l.replace(/\.$/, '') !== String(a.title).replace(/\.$/, '')).join('\n') : a.detail;
  // The bar can be drawn before the sessions are loaded: the folder is then looked up on click.
  const folder = async () => (s && s.cwd) || (await api('GET', sessionUrl(key)).catch(() => null) || {}).cwd || '';
  return h('div', { key: 'ap-' + a.id, class: 'approval', 'data-aid': a.id },
    icon('approval'),
    h('div', { class: 'what' },
      h('div', {}, h('span', { class: 'muted' }, `${who}${s && folderName(s) ? ` in ${folderName(s)}` : ''} ${reasonTitle ? 'waits for your answer: ' : 'wants to '}`), h('strong', {}, clean(a.title) || 'do something that needs your approval')),
      detail ? h('pre', { class: 'ap-detail', tabindex: '0' }, unbidi(detail)) : null,
      h('div', { class: 'ttl', 'data-ttl': '' }, '')),
    h('div', { class: 'row' },
      btn('once', '', 'Allow once', true, false, 'check'),
      a.can_remember ? btn('always', 'btn-primary', 'Always allow', true, true) : null,
      btn('block', 'btn-danger-outline', 'Block', false, false, 'x'),
      a.can_remember ? btn('blockall', 'btn-ghost', 'Always block', false, true) : null,
      fromChain && key && !lockedDown() ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': `ap-chain-${a.id}`, title: 'You marked this project as not trusted, which is one reason for this question', onclick: async () => trustProject(await folder()) }, 'Trust this project again') : null));
};

AW.registerPage(PAGE, 'Protection', view, { icon: 'shield', badge, main: true });
// The sidebar button always leads to the overview, also from a session.
$('#navMain').addEventListener('click', ev => { if (ev.target.closest(`[data-fkey="page-${PAGE}"]`)) G.open = null; }, true);

// Start here when there are no sandboxes, or when the link asks for it (…/auth?t=…#protection).
// Never when the user already went somewhere else.
const asked = location.hash === '#' + PAGE;
if (asked) history.replaceState(null, '', location.pathname);
const untouched = () => S.view === 'sandbox' && S.tab === 'overview';
if (asked) AW.goPage(PAGE);
else if (!S.sbLoaded) AW.hooks.ready.push(() => { if (untouched() && !S.sandboxes.length) { S.view = PAGE; } });
else if (untouched() && !S.sandboxes.length) AW.goPage(PAGE);

// For other parts: the report or a notification can lead to a session.
AW.guard = { openSession };
})();
