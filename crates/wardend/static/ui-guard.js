// AgentWarden dashboard: the Protection page, the first page a person sees.
// Extends the dashboard only through window.AW. Names, paths, tasks and sentences come from
// AI tools and the files they read: they are always inserted as text (AW.h), never as HTML.
//
// From top to bottom: the light, what needs a decision, the latest sessions, the AI tools, and
// one card with what is rarely touched (how careful, local AI, emergency). A part that has
// nothing to say is not shown, so on a quiet day the page is short.
//
// ROWS OF "NEEDS YOUR DECISION". Another part of the dashboard (see PARTS) puts a row there with
// a function notice(), for example AW.netwatch.notice(). It is asked at every redraw, answers
// from what the part has already loaded, and returns null, one row, or a list of rows:
//   { id, title, text, detail, rank, buttons: [{ id, label, icon, onclick }] }
//     title    what is the matter, without a full stop
//     text     one or two sentences (always text, never markup)
//     detail   optional: a path or an address, in the fixed-width font
//     rank     optional: the place in the list (smaller first), when it is not the one in PARTS
//     buttons  what the person can do, the likely choice first: it is the green one when the row
//              is the first of the list. { href, download } instead of onclick makes a link, and
//              `disabled` is passed on.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { S, $, h, api, toast, icon, slot, slotDiv, openDialog, confirmDialog, chipEditor, when, fmtAgo, fmtAt, fmtBytes, fmtDateTime, fmtSeconds, fmtFull, fmtWas, base } = AW;

const PAGE = 'protection';
const SESSIONS_SHOWN = 3, FILES_SHOWN = 50;
const plural = (n, one, many) => `${(Number(n) || 0).toLocaleString()} ${Number(n) === 1 ? one : many}`;
/** "Claude Code, Codex CLI and Cursor" */
const listed = a => (a.length < 2 ? a.join('') : `${a.slice(0, -1).join(', ')} and ${a.at(-1)}`);

// ------------------------------------------------------------------ styles (static, no data)
// Type sizes: 20 for the page and the light, 15 for headings, 14 for text, 13 for what stands
// under it, 12 for badges.
document.head.append(h('style', {}, `
.gd { max-width: 920px; display: flex; flex-direction: column; gap: 16px; container: gd / inline-size; }
.gd > *, .gd-col > * { min-width: 0; }
/* The overview has its parts in two groups, which show only where there is room beside each other: see the end. */
.gd-col { display: contents; }
.gd [data-slot]:empty { display: none; }
.gd h1 { font-size: 20px; line-height: 28px; }
.gd h2, .gd h3 { font-size: 15px; line-height: 22px; }
.gd h1:focus-visible, .gd h2:focus-visible, .gd h3:focus-visible, .gd li:focus-visible, .awi-tool:focus-visible { box-shadow: none; outline: 2px solid var(--accent-strong); outline-offset: 4px; }
.gd p { max-width: var(--line); overflow-wrap: anywhere; }
.gd .card { padding: 16px 20px; }
.gd .card-head { margin-bottom: 8px; }
.gd .card-head h2, .gd .card-head h3 { flex: 1; display: flex; align-items: center; gap: 8px; }
.gd .badge { font-size: 12px; text-transform: none; letter-spacing: 0; }
.gd .callout, .gd .kv, .gd .check { font-size: 14px; }
.gd .hint { color: var(--muted); font-size: 13px; }
.gd-top { display: grid; grid-template-columns: 56px minmax(0,1fr) auto; gap: 8px 16px; align-items: center; }
.gd-light { width: 56px; height: 56px; border-radius: 50%; display: flex; align-items: center; justify-content: center; border: 2px solid; }
.gd-light svg.i { width: 28px; height: 28px; }
.gd-light.green { color: var(--ok); background: var(--ok-soft); }
.gd-light.yellow { color: var(--warn); background: var(--warn-soft); border-radius: 14px; }
.gd-light.red { color: var(--danger-strong); background: var(--danger-soft); border-radius: 6px; }
.gd-light.off { color: var(--muted); border-style: dashed; }
.gd .gd-top h2 { font-size: 20px; line-height: 28px; }
.gd-top p { margin: 2px 0 0; color: var(--muted); }
.gd-top p.gd-strong { color: var(--text); }
.gd-actions { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
.gd-top .gd-actions { max-width: 340px; }
.gd .gd-big { height: 44px; padding: 0 20px; font-size: 15px; font-weight: 600; }
.gd-today { display: flex; flex-wrap: wrap; gap: 4px 20px; align-items: center; margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--border); font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
.gd-today b { color: var(--text); font-variant-numeric: tabular-nums; }
.gd-latest { flex: 1 1 340px; min-width: 0; display: flex; align-items: center; gap: 4px; }
.gd-latest > span { min-width: 0; }
.gd-latest.gd-wide { flex-basis: 100%; } /* a long sentence gets its own line instead of a narrow column */
.gd-latest .btn-sm { height: 22px; padding: 0 8px; }
.gd-list { list-style: none; margin: 0; padding: 0; }
.gd-list > li { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 8px 16px; align-items: center; padding: 8px 0; border-top: 1px solid var(--border); }
.gd-list > li:first-child { border-top: 0; padding-top: 0; } .gd-list > li:last-child { padding-bottom: 0; }
.gd-list > li > .gd-actions { max-width: 400px; }
.gd-name { font-weight: 600; overflow-wrap: anywhere; display: flex; flex-wrap: wrap; gap: 4px 8px; align-items: center; }
.gd-sub { font-size: 13px; line-height: 19px; color: var(--muted); overflow-wrap: anywhere; margin-top: 2px; max-width: var(--line); }
.gd-task { max-width: min(100%, 52ch); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.gd-meta { display: flex; gap: 2px 8px; flex-wrap: wrap; align-items: center; margin-top: 2px; font-size: 13px; line-height: 19px; color: var(--muted); }
.gd-meta > :not(button, :last-child)::after { content: "\\00b7"; margin-left: 8px; } /* at the end, so no line starts with a dot */
.gd-path { font: 13px/1.45 var(--mono); overflow-wrap: anywhere; unicode-bidi: isolate; }
.gd-nw { white-space: nowrap; }
.gd-after { margin: 10px 0 0; font-size: 13px; line-height: 19px; color: var(--muted); }
/* A card another part drew by itself, standing in a row of the list. */
/* The settings: one card, one row each. */
.gd .gd-set { padding-top: 0; padding-bottom: 0; }
.gd-set > :not([hidden], :empty) ~ :not([hidden], :empty) { border-top: 1px solid var(--border); }
.gd-set:not(:has(> :not([hidden], :empty))) { display: none; }
.gd-row { padding: 10px 0; }
.gd-row-top { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 8px 24px; align-items: center; }
.gd-fold { margin-top: 6px; font-size: 13px; }
.gd-fold > summary { display: flex; align-items: center; gap: 4px; width: fit-content; min-height: 24px; cursor: pointer; color: var(--muted); list-style: none; }
.gd-fold > summary::-webkit-details-marker { display: none; }
.gd-fold > summary:hover { color: var(--text); }
.gd-fold > summary svg.i { width: 14px; height: 14px; transition: transform .15s; }
.gd-fold[open] > summary svg.i { transform: rotate(90deg); }
.gd-fold > .gd-fold-body { padding: 6px 0 2px 18px; line-height: 19px; }
/* The same in a line of text: a small button at the end of the sentence, and what it opens below. */
.gd-more { display: inline-flex; align-items: baseline; gap: 4px; margin: 0; padding: 0; border: 0; background: none; color: var(--muted); font: inherit; cursor: pointer; white-space: nowrap; text-decoration: underline; text-decoration-color: var(--border-strong); text-underline-offset: 3px; }
.gd-more:hover { color: var(--text); }
.gd-more svg.i { position: relative; top: 2px; width: 12px; height: 12px; transition: transform .15s; }
.gd-more[aria-expanded="true"] svg.i { transform: rotate(90deg); }
.gd-more-body { margin-top: 10px; font-size: 13px; line-height: 19px; color: var(--muted); }
.gd-fold-body > :first-child, .gd-more-body > :first-child { margin-top: 0; } .gd-fold-body > :last-child, .gd-more-body > :last-child { margin-bottom: 0; }
.gd-fold-body p, .gd-more-body p { margin: 0 0 6px; }
.gd-fold-body ul { margin: 0 0 8px; padding-left: 18px; }
.gd-note { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 8px 24px; align-items: center; padding: 0 20px; color: var(--muted); font-size: 13px; line-height: 19px; }
.gd-note p { margin: 0; }
.gd-versions { grid-column: 1 / -1; list-style: none; margin: 0; padding: 0 0 0 16px; border-left: 2px solid var(--border); }
.gd-versions li { display: flex; gap: 8px; align-items: center; justify-content: space-between; flex-wrap: wrap; padding: 4px 0; font-size: 13px; }
.gd-acts { list-style: none; margin: 0; padding: 0; }
.gd-act { display: grid; grid-template-columns: 76px minmax(0,1fr) auto; gap: 4px 12px; padding: 8px 0; border-top: 1px solid var(--border); align-items: start; }
.gd-act:first-child { border-top: 0; }
.gd-act time { color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; padding-top: 1px; }
.gd-act .gd-said { overflow-wrap: anywhere; }
.gd-times { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 2px 14px; color: var(--muted); font-variant-numeric: tabular-nums; }
/* What a file or a website told the AI. */
.gd-quote { margin-top: 8px; font-size: 13px; }
.gd-quote pre { margin: 4px 0 0; padding: 8px 10px; max-height: 12em; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; unicode-bidi: isolate; font: 13px/1.45 var(--mono); background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius-sm); }
.gd-quote pre + pre { margin-top: 6px; }
.gd-save { position: sticky; bottom: 0; display: grid; gap: 8px; padding: 10px 0; background: var(--panel); border-top: 1px solid var(--border); }
/* A field that is reached with the keyboard comes into view above that bar, not behind it. It is said to
   what scrolls: for a field of several lines the browser looks at the line with the cursor, not at the field.
   --save is the bar's height: that depends on the system's letters and on the note in it. The rest is the
   room for the lines of the field below the first one. */
:is(html, #scroll):has(.gd-save) { scroll-padding-bottom: calc(var(--save, 100px) + 70px); }
.gd-rule { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 8px 16px; align-items: center; padding: 10px 0; border-top: 1px solid var(--border); }
.gd-rule small { display: block; color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
.gd .seg input:checked + span { text-decoration: underline; text-underline-offset: 4px; }
.gd-back svg.i { transform: rotate(180deg); } /* not the Undo arrow: going back undoes nothing */
/* Nothing but the light is true once the page has lost its connection for good. */
.gd-cut [data-slot]:not([data-slot="gd-light"]), .gd-cut .gd-set { display: none; }
/* The question of a protected AI tool, in the bar above every page: index.html has its look. The bar
   scrolls, so a ring outside the question would be cut off. */
.approval:focus-visible { box-shadow: inset 0 0 0 2px var(--accent-strong); border-radius: 0; }
.approval .ask-title strong { font-family: inherit; font-size: inherit; word-break: normal; }
/* How things are laid out follows the width of this column, not of the window: beside the sidebar a
   small window leaves little of it. Two or three buttons then go below their text, in every row of
   the list; a single one keeps its place on the right. */
@container gd (480px < width <= 720px) {
  .gd-top:has(.gd-actions > :nth-child(2)) { grid-template-columns: 56px minmax(0,1fr); }
  .gd-top:has(.gd-actions > :nth-child(2)) .gd-actions { grid-column: 2; }
  .gd-rows:has(> li > .gd-actions > :nth-child(2)) > li { grid-template-columns: minmax(0,1fr); }
  .gd-top .gd-actions, .gd-rows > li > .gd-actions { justify-content: flex-start; max-width: none; }
  .gd-note { grid-template-columns: minmax(0,1fr); }
}
@container gd (width <= 480px) {
  .gd-top { grid-template-columns: 56px minmax(0,1fr); align-items: start; }
  .gd-top .gd-actions { grid-column: 1 / -1; justify-content: flex-start; max-width: none; }
  .gd-list:not(.gd-files) > li, .gd-rule, .gd-row-top, .gd-note { grid-template-columns: minmax(0,1fr); }
  .gd-list:not(.gd-files) .gd-actions { justify-content: flex-start; max-width: none; }
  .gd .card { padding: 14px 16px; } .gd .gd-set { padding-top: 0; padding-bottom: 0; } .gd-note { padding: 0 4px; }
  .gd-act { grid-template-columns: minmax(0,1fr) auto; }
  .gd-act .gd-said { grid-column: 1 / -1; grid-row: 2; }
  .gd .gd-big, .gd-row-top > .btn { width: 100%; }
  /* Below its text a button without a frame looks like more text that was pushed in. */
  .gd-actions > .btn-ghost { border-color: var(--border-strong); }
  .gd .seg { display: flex; } .gd .seg label { flex: 1 1 auto; text-align: center; } .gd .seg span { padding: 10px 12px; }
  .gd .kv { grid-template-columns: minmax(0,1fr); gap: 2px; }
  .gd .kv dd { margin-bottom: 8px; }
}
/* On a wide screen: what happens now on the left, what is set up once on the right. The order for the
   keyboard and for screen readers is the one of a single column. */
@media (min-width: 1600px) {
  .content.page:has(> .gd-home:not(.gd-cut)) { max-width: 1400px; }
  .gd-home:not(.gd-cut) { max-width: none; display: grid; grid-template-columns: minmax(0,1fr) 420px; gap: 16px 20px; align-items: start; }
  .gd-home:not(.gd-cut) > h1 { grid-column: 1 / -1; }
  .gd-home:not(.gd-cut) > .gd-col { display: flex; flex-direction: column; gap: 16px; container: gd / inline-size; }
}
/* What fingers press follows the window. */
@media (max-width: 820px) {
  .gd .btn-sm, .gd-latest .btn-sm { height: 34px; }
  .gd-fold > summary { min-height: 34px; }
  .gd-more { display: flex; align-items: center; min-height: 34px; } .gd-more svg.i { top: 1px; }
}
@media (max-width: 560px) {
  .gd .btn { height: 44px; } .gd .btn-sm { height: 40px; }
  .gd-dlg .btn { flex: 1 1 auto; height: 44px; } .gd-dlg .check { min-height: 34px; align-items: center; }
}
`));

// After an action the button that was pressed is often gone, and the focus with it. This puts it
// on the first of these places that exists, unless something has it already.
AW.focusAfter = AW.focusAfter || ((...places) => setTimeout(() => {
  const at = document.activeElement;
  if (at && at !== document.body) return;
  const el = places.map(p => document.querySelector(p)).find(Boolean);
  if (!el) return;
  if (el.tabIndex < 0 && !el.hasAttribute('tabindex')) el.setAttribute('tabindex', '-1');
  el.focus({ preventScroll: true });
  el.scrollIntoView({ block: 'nearest' });
}, 0));

/** A card with a heading. */
const block = (title, iconName, actions, ...body) => h('section', { class: 'card' },
  h('div', { class: 'card-head' }, h('h2', {}, icon(iconName), title), actions), ...body);
const folds = new Set();
/** Something that is closed until the person opens it, and stays open when the page is drawn again. */
const fold = (id, label, ...body) => h('details', { class: 'gd-fold', key: 'fold-' + id, open: folds.has(id), ontoggle: ev => { if (ev.target.open) folds.add(id); else folds.delete(id); } },
  h('summary', { 'data-fkey': 'gd-fold-' + id }, icon('chevron'), label), h('div', { class: 'gd-fold-body' }, ...body));

/** The same in a line of text: more() is the button, moreBody() what it opens. */
const more = (id, label) => h('button', { type: 'button', class: 'gd-more', 'data-fkey': 'gd-more-' + id, 'aria-expanded': String(folds.has(id)), 'aria-controls': 'gd-more-' + id, onclick: () => { if (!folds.delete(id)) folds.add(id); redraw(); } }, icon('chevron'), label);
const moreBody = (id, ...body) => h('div', { class: 'gd-more-body', id: 'gd-more-' + id, hidden: !folds.has(id) }, ...body);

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
/** Sessions that ask something and are not in the list yet, so that their question cannot name the folder. */
const unknown = new Set();

async function load(p) {
  const my = ++p.seq;
  try {
    const d = await api('GET', p.url);
    if (my !== p.seq) return;
    const usable = isList(p) ? Array.isArray(d) : d && typeof d === 'object' && (p !== G.config || d.config);
    p.missing = !usable; p.data = usable ? d : null; p.error = null;
    if (p === G.sessions && usable && d.some(s => unknown.has(s.key))) { unknown.clear(); redrawQuestions(); }
  } catch (err) {
    if (my !== p.seq) return;
    p.missing = err.status === 404 || err.status === 405;
    p.error = p.missing ? null : err.message;
  }
}

const shown = () => S.view === PAGE;
const redraw = () => { if (shown()) AW.updateMounted(); };

let lastSign = '', lastTools = null;
/** Asks for the light, and for the sessions too if something happened since the last time. */
async function refreshState(force) {
  await load(G.state);
  const d = G.state.data || {};
  const sign = JSON.stringify([d.light, d.light_reason, d.alarm, d.paused, d.pending, d.problem, d.todo, d.today, d.last, d.protected, d.attention, d.copies, d.changes_noted]);
  const changed = sign !== lastSign;
  lastSign = sign;
  if (changed) AW.renderChrome(); // the mark next to "Protection" in the sidebar
  // The card of the AI tools has a list of its own, which it reads now and then. After another level
  // was chosen, for one, it says at once which check has to be written again.
  const tools = JSON.stringify([d.protected, d.attention, d.profile]), other = lastTools !== null && tools !== lastTools;
  if (G.state.data) lastTools = tools;
  if (other && AW.integrations && AW.integrations.refresh) AW.integrations.refresh();
  if (shown() && (changed || force)) await Promise.all([load(G.sessions), load(G.tools), G.open ? loadOpen() : null]);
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

// Nobody tells the page that the service is gone, and a green light would then be a lie: it looks
// for itself, and asks at once when the service is back.
const link = () => (S.unauth ? 'out' : S.online === false ? 'off' : 'on');
let lastLink = link();
setInterval(() => {
  const now = link();
  if (now === lastLink) return;
  lastLink = now;
  AW.renderChrome();
  redraw();
  if (now === 'on') { clearTimeout(pollTimer); poll(); }
}, 700);

// An AI tool at work makes many events. The first is shown at once, so that no question waits under
// a green light; those after it at most every 2 seconds, and one look is for all of them: if any
// asks for the sessions too, they are fetched.
let eventTimer = null, eventForce = false, eventAt = 0;
AW.hooks.events.push(e => {
  if (!e || !['guard', 'integration', 'expect', 'approval', 'lockdown'].includes(e.category)) return;
  if (e.category === 'integration' || e.action === 'guard.config') load(G.tools).then(redraw);
  if (e.action === 'guard.config') load(G.config).then(redraw);
  if (e.category !== 'approval') eventForce = true;
  if (!eventTimer) eventTimer = setTimeout(() => { const force = eventForce; eventTimer = null; eventForce = false; eventAt = Date.now(); refreshState(force); }, Math.max(100, eventAt + 2000 - Date.now()));
});

/** Runs a change the user asked for and says what went wrong if it fails. Returns null then. */
async function change(what, fn) {
  try { return (await fn()) || {}; } catch (err) {
    if (err.status !== 401) toast('error', `Couldn't ${what}`, err.message, err.status === 423 ? '' : 'Try again in a moment.');
    return null;
  }
}

// ------------------------------------------------------------------ wording
/** Untrusted text. Characters that reorder text could make a path or a command look like another one. */
const unbidi = s => String(s ?? '').replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '\ufffd');
/** One line of untrusted text. */
const clean = s => unbidi(s).replace(/\s+/g, ' ').trim();
const short = (s, n) => AW.trunc(clean(s), n);
/** An error of the service, which can start small and end without a full stop, as a sentence. */
const sentence = s => { const t = clean(s); return t ? t[0].toUpperCase() + t.slice(1) + (/[.!?]$/.test(t) ? '' : '.') : ''; };
const folderName = s => short(s.project || base(String(s.cwd || '').replace(/[\\/]+$/, '')), 80);
function toolName(id, name) {
  const known = [...(G.tools.data || []), ...(G.sessions.data || []).map(s => ({ id: s.tool, name: s.tool_name }))].find(t => t.id === id);
  return short((known && known.name) || name || id || 'Your AI tool', 60).replace(/ \([^()]*\)$/, ''); // "Cursor / Grok Build (app and cursor-agent)" is the list's name for it
}
/** A sentence with the folders of known sessions cut down to their name: "webshop\src\app.js". */
function nearby(text) {
  let t = clean(text);
  for (const s of G.sessions.data || []) {
    const at = clean(s.cwd).replace(/[\\/]+$/, '');
    if (at.length > 3) t = t.replace(new RegExp(at.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?![\\w-])', 'i'), () => folderName(s));
  }
  return t;
}
function timeLeft(ts) {
  const min = Math.ceil((new Date(ts) - Date.now()) / 60000);
  return !(min > 0) ? 'ending now' : min < 90 ? `${plural(min, 'minute', 'minutes')} left` : `about ${plural(Math.round(min / 60), 'hour', 'hours')} left`;
}
/** "2 GB", not "2.00 GB", and never "2" at the end of one line and "GB" on the next. */
const size = n => h('span', { class: 'gd-nw' }, fmtBytes(n).replace(/\.0+(?= )/, ''));
/** A path that breaks after its folders first, for `.gd-path`. */
const pathText = p => clean(p).split(/(?<=[\\/])(?=[^\\/])/).flatMap((x, i) => (i ? [h('wbr'), x] : [x]));
// From the lockdown part's last look (GET /api/lockdown); null while it is not known.
const lockedDown = () => !!(AW.lockdown && AW.lockdown.on && AW.lockdown.on());
const protectedIds = () => (G.state.data && Array.isArray(G.state.data.protected) ? G.state.data.protected : []);
/** Tools that need something from the person. One whose check still works is protected as well. */
const waitingIds = () => (G.state.data && Array.isArray(G.state.data.attention) ? G.state.data.attention : []);
const stillChecked = t => t.level === 'full' || t.level === 'partial';
/** The AI tools on this PC that are not protected and could be. */
const protectable = () => (AW.integrations && AW.integrations.canProtect ? (G.tools.data || []).filter(t => t.status === 'off' && AW.integrations.canProtect(t)) : []);

/** Is there no AI tool on this PC at all? */
const noTools = () => !!G.tools.data && !G.tools.data.some(t => t.installed);

/** Is this a system where Guard mode does not work at all? The service then says so for every tool. */
const notHere = () => !!(G.tools.data || []).length && G.tools.data.every(t => t.can_protect === false);

/** A sentence with a path in it, which may be long: it breaks after its folders. */
const FILE = /((?:[A-Za-z]:\\|\/)\S.*?\.json\b)/;
const pathsIn = text => clean(text).split(FILE).map((x, i) => (i % 2 ? h('span', { class: 'gd-path' }, pathText(x)) : x));

/** What the service says the light is about. Its sentences are those of the icon next to the clock
 *  too (warden-core/src/hz_light.rs). */
const reason = d => clean(d.light_reason).replace(/ And (\d+) more\.$/, ' And\u00a0$1\u00a0more.');
/** The alarm, but only while it is what the light is about: a changed record goes before it, an open
 *  question before one nobody answered. The light's reason then has the alarm's text word for word. */
function alarmOf(d) {
  const text = d.alarm && typeof d.alarm === 'object' ? clean(d.alarm.text) : '';
  return text && reason(d).includes(text) ? d.alarm : null;
}
/** The service names these last, so nothing else is up. */
const PAUSED = /^(?:Guard mode|Protection) is paused\b/, REPAIR = / needs attention\.$/;

// The words of the menu of the icon next to the clock (crates/warden-tray); where there is none, setup.sh does it.
const restart = () => AW.onWindows() ? 'To restart: right-click the AgentWarden icon next to the clock, choose Quit AgentWarden, then open AgentWarden from the Start menu.'
  : 'To restart: in AgentWarden\'s bin folder, run setup.sh --stop, then setup.sh --open.';

/** Gaps in the protection the light reports (the state's `problem`): what is wrong, and what the person
 *  can do about it. Without `text` the service's reason says it: how many actions of which AI tool
 *  went unchecked, for one.
 *    activity  Activity knows when it was: a button leads there
 *    folder    the person has to look after AgentWarden's data folder: its path is shown
 *    restart   only a restart mends it: how to do that is shown
 *    todo      what to do (the state's `todo`) stands apart from what is wrong
 *    rows      what to do stands in the rows below the light */
const GAPS = {
  missed: { title: 'Not everything was checked', activity: true },
  put_back: { title: 'Some actions may not have been checked', text: 'A file AgentWarden needs for its checks was missing and is back now. Activity says when: look in your AI tool at what it did before that.', activity: true },
  copies: { title: 'Some changes cannot be undone', text: 'AgentWarden could not save copies of those files first. Check that the disk is not full and that its data folder can be written.', folder: true },
  record: { title: 'The activity record is not complete', text: 'AgentWarden cannot write down what your AI tools do. Check that the disk is not full and that its data folder can be written.', folder: true },
  record_end: { title: 'The activity record needs a look', folder: true },
  hook_file: { title: 'Protection is not complete', restart: true },
  no_start: { title: 'Protection is not complete' },
  failed: { title: 'Protection is not complete', restart: true },
  notes: { title: 'Some changes may not be undone', folder: true },
  settings: { title: 'Check your protection settings', folder: true },
  settings_held: { title: 'Your protection settings cannot be read', folder: true },
  marks: { title: 'Projects you do not trust: mark them again' },
  marks_held: { title: 'Your “not trusted” marks cannot be read', folder: true },
  memory: { title: 'The security memory starts again', folder: true },
  memory_held: { title: 'The security memory cannot be read', folder: true },
  review: { title: 'Second opinion is off' },
  review_held: { title: 'Second opinion is off for now', folder: true },
  state: { title: 'Something may be missing here', activity: true },
  sessions: { title: 'Some earlier sessions are missing' },
  tool_off: { title: 'An AI tool is not checked', todo: true },
  project_off: { title: 'Not checked everywhere', rows: true },
};
function gapOf(d) {
  if (!Object.hasOwn(GAPS, d.problem)) return null;
  const gap = GAPS[d.problem], todo = clean(d.todo), all = reason(d);
  const why = (gap.todo || gap.rows) && todo && all.endsWith(todo) ? all.slice(0, -todo.length).trim() : all;
  // "2 actions of Codex were not checked: AgentWarden was not running. …" brings its own headline.
  const [, title, text] = /^([^:.]+ not checked): (.+)$/.exec(gap.text ? '' : why) || [];
  return { ...gap, title: title || gap.title, text: text || gap.text || why };
}

/** The big light: which one, its picture (not only a colour), a headline and what it means. */
function light() {
  const d = G.state.data, off = { tone: 'off', icon: 'power' };
  if (S.unauth) return { ...off, title: 'Not connected', text: `AgentWarden was restarted, so this page is no longer connected. Open it again: ${AW.onWindows() ? 'click the AgentWarden icon next to the clock (maybe behind the small arrow ^), or Start menu > AgentWarden' : AW.howToStart()}. You can close this tab.` };
  if (S.online === false) {
    // What the hook program does by itself while the service is gone: refuse during lockdown, and what
    // would need a question when that was chosen. The second only for Claude Code: its format is the
    // one built into that program (crates/wardend/src/bin/warden-guard.rs).
    const ids = protectedIds(), strict = G.config.data && G.config.data.config.when_off === 'block_risky' && ids.includes('claude-code');
    return { ...off, title: 'AgentWarden is not running', text: `${lockedDown() ? 'Lockdown was on, so your protected AI tools are still refused.'
      : !strict ? 'So nothing your AI tools do is checked or saved.'
      : ids.length === 1 ? 'Until it is back, everything that would need a question is blocked, as you chose.'
      : 'Until it is back, Claude Code cannot do what would need a question, as you chose. Your other AI tools are not checked.'} Start it: ${AW.howToStart()}.` };
  }
  if (lockedDown()) {
    const since = AW.lockdown.since && AW.lockdown.since();
    return { tone: 'red', icon: 'lock', title: since ? `Lockdown is on since ${fmtDateTime(since)}` : 'Lockdown is on', at: since, text: AW.lockdown.meaning() };
  }
  if (G.state.missing) return { ...off, title: 'Not available yet', text: 'The AgentWarden service that is running cannot protect the AI tools you already use. Install the newest version, or run an agent in a sandbox.' };
  if (!d) return G.state.error
    ? { ...off, icon: 'alert', title: 'The protection status could not be loaded', text: sentence(G.state.error) }
    : { ...off, icon: 'clock', title: 'Checking your protection…', text: 'This takes a moment.' };
  const why = reason(d), alarm = alarmOf(d), gap = gapOf(d);
  if (d.paused) {
    const who = d.paused.tool ? toolName(d.paused.tool) : '';
    return { tone: d.light === 'red' ? 'red' : 'yellow', icon: 'pause', title: `Protection${who ? ` for ${who}` : ''} is paused until ${fmtDateTime(d.paused.until)}`, at: d.paused.until,
      text: `${who ? `${who} is` : 'Your AI tools are'} not stopped or asked right now. Protection turns itself back on (${timeLeft(d.paused.until)}).`,
      more: gap ? `${gap.title}. ${gap.text}` : PAUSED.test(why) ? '' : why };
  }
  if (d.light === 'red') return { tone: 'red', icon: 'x', title: 'Something needs a look', text: why || 'Something was blocked, or a warning was found. See below.' };
  if (d.light === 'yellow') {
    const say = (title, text, more) => ({ tone: 'yellow', icon: 'alert', title, text, more });
    // The answers stand next to the question, in the bar above the page. A sandbox's questions wait there too, which the service does not count here.
    const asked = Number(d.pending), up = Math.max(asked, S.approvals.length);
    if (asked > 0) return say('Something is waiting for you', `${up > asked ? `${up} questions are waiting for your answer.` : why || 'A question is open.'} ${up === 1 ? 'It is' : 'They are'} at the top of this page.`);
    // A question more than the bar above takes at once was not asked: the service has a sentence of its own for it.
    const full = /^(Too many questions were waiting for you already), so AgentWarden blocked a step without asking you: /;
    if (alarm && full.test(why)) return say('A step was blocked without asking you', why.replace(full, '$1. '));
    if (alarm) return say('A question was not answered in time', why.replace('Nobody answered in time, so it was blocked.', 'It was blocked.'));
    // A gap in the protection is not something that waits in an inbox: it is said as what it is.
    const folder = gap && gap.folder && clean((S.status || {}).data_dir);
    if (gap && gap.todo) return say(gap.title, gap.text, pathsIn(d.todo));
    if (gap) return say(gap.title, gap.text, folder ? ['Its data folder: ', h('span', { class: 'gd-path' }, pathText(folder))] : gap.restart && d.problem_stays !== false ? restart() : '');
    if (REPAIR.test(why)) return say('Protection is not complete', why);
    const [, title, text] = /^(The activity record needs a look)\. (.+)$/.exec(why) || [];
    return say(title || 'Something needs a look', text || why || 'Look at the items below.');
  }
  const ids = protectedIds();
  if (ids.length) return { tone: 'green', icon: 'shield', title: 'Protection is on', text: ids.length < 4 ? `AgentWarden is checking ${listed(ids.map(id => toolName(id)))}.` : `AgentWarden is checking ${ids.length} AI tools.` };
  // Whether anything can be protected here is known only once the tools are: no advice before.
  if (!G.tools.data && !G.tools.error && !G.tools.missing) return { ...off, icon: 'clock', title: 'Checking your protection…', text: 'This takes a moment.' };
  if (AW.isDemo()) return { ...off, icon: 'sandbox', title: 'This is the demo', text: 'An AI agent that hidden instructions have turned runs in a sandbox here, and AgentWarden stops what it tries. The AI tools you use on this PC are not checked by the demo.' };
  if (notHere()) return { ...off, title: 'AI tools cannot be protected on this system', text: 'In this build AgentWarden cannot check the AI tools you already use here. Run an agent in a sandbox instead.' };
  const found = protectable(), none = noTools();
  return { ...off, title: 'Nothing is protected yet', more: none ? 'You can still see what it does: it can try harmless pretend attacks on itself.' : '',
    text: found.length ? `AgentWarden can check what ${found.length < 4 ? listed(found.map(t => toolName(t.id))) : 'your AI tools'} ${found.length === 1 ? 'does' : 'do'} on this PC, and ask you before something risky happens.`
      : none ? 'AgentWarden did not find an AI tool it can protect on this PC. When you install one, such as Claude Code or Codex, it shows up here.'
      : 'Choose the AI tools you use. AgentWarden then checks what they do and asks you before something risky happens.' };
}

// ------------------------------------------------------------------ actions
async function markSeen() {
  if (!await change('mark this as seen', () => api('POST', '/api/guard/seen'))) return;
  await refreshState(true);
  AW.focusAfter('#gd-h');
}
async function resume() {
  if (!await change('turn protection back on', () => api('POST', '/api/guard/resume'))) return;
  toast('ok', 'Protection is back on');
  await refreshState(true);
  AW.focusAfter('#gd-h');
}
async function pause() {
  const ids = protectedIds();
  const choice = { minutes: 15, tool: '' };
  const end = m => fmtDateTime(Date.now() + m * 60000);
  const label = () => `Pause until ${end(choice.minutes)}`;
  const ok = await openDialog(close => {
    const submit = h('button', { type: 'submit', class: 'btn btn-primary' }, label());
    return h('form', { class: 'dlg-body gd-dlg', onsubmit: ev => { ev.preventDefault(); close(true); } },
      h('h2', { id: 'dlgTitle' }, 'Pause protection?'),
      h('p', { class: 'muted' }, 'While paused, AgentWarden stops nothing and asks nothing. It still records actions, still protects itself and the keys it hid, and never lets a whole drive or your home folder be deleted. Protection turns itself back on.'),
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
  await refreshState(true);
  AW.focusAfter('[data-fkey="gd-resume"]', '#gd-h');
}
async function trust(s) {
  const ok = await confirmDialog(byMemory(s) ? {
    title: 'Did you check this folder?',
    body: [`Hidden instructions for the AI were found in ${folderName(s) || 'this folder'} before, so AgentWarden asks before every risky action of ${toolName(s.tool)} here.`,
      'Clear the warning only if you looked at the file named there and it is harmless. To stop it for every session, mark it as a false alarm instead.'],
    confirm: 'Clear the warning', danger: false,
  } : {
    title: 'Did you check the warning?',
    body: [`${toolName(s.tool)} read something that looked like hidden instructions for the AI. Until you clear the warning, AgentWarden asks before every risky action in this session.`,
      'Clear it only if you looked at what was read and it is harmless.'],
    confirm: 'Clear the warning', danger: false,
  });
  // The service clears the same warning in the other sessions of the folder too, and counts it as one look.
  if (!ok || !await change('clear the warning', () => api('POST', sessionUrl(s.key, '/trust')))) return;
  toast('ok', 'Warning cleared', byMemory(s) ? 'Your normal rules apply to the sessions in this folder again.' : 'Your normal rules apply to this session again.');
  await refreshState(true);
  AW.focusAfter('#gd-h');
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
  AW.focusAfter('#gd-h');
}
/** Marks what security memory remembers about a session's place as a false alarm. */
async function falseAlarm(hit, s) {
  // What the session met is as old as the session. The question names what is remembered now.
  const now = await change('read security memory', () => api('GET', '/api/memory'));
  if (!now) return;
  const entry = (now.entries || []).find(e => e.id === hit.id);
  if (!entry) return toast('error', 'Couldn\'t mark this as a false alarm', 'It is no longer in security memory.', '');
  const shown = await AW.memory.askFalseAlarm(entry, s && byMemory(s) ? 'The warning goes from the sessions that work there now, too.' : null);
  if (!shown || !await change('mark this as a false alarm', () => api('POST', `/api/memory/${encodeURIComponent(hit.id)}/dismiss`, shown))) return;
  // Whoever says that it was a false alarm does not want to be asked because of it any more.
  if (s && byMemory(s) && !await change('clear the warning', () => api('POST', sessionUrl(s.key, '/trust')))) return;
  toast('ok', 'Marked as a false alarm', 'Sessions there go on without the warning.');
  await refreshState(true);
  AW.focusAfter('#gd-h');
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
const runSandbox = () => (AW.openProtect ? AW.openProtect() : AW.openNewSandbox());
// [attack lab] a page of its own (ui-attacklab.js). Nothing starts by itself there.
const openLab = () => AW.attacklab.open();

// ------------------------------------------------------------------ overview: the light
const btn = (key, cls, ic, label, onclick) => h('button', { type: 'button', key, class: ('btn ' + cls).trim(), 'data-fkey': 'gd-' + key, onclick }, icon(ic), label);
/** At most two, what helps first comes first. Open questions have their answers in the bar above this
 *  page: no button leads there. `lead`: nothing below asks for a decision, so the first is the green one. */
function lightButtons(lead) {
  const d = G.state.data || {};
  // Without the service no button can work.
  if (S.unauth || S.online === false) return [];
  // During lockdown the light shows lockdown, not what "Mark as seen" would clear, and pausing
  // or resuming is refused.
  if (lockedDown()) return [btn('unlock', '', 'unlock', 'End lockdown', AW.lockdown.end)];
  if (!G.state.data) return G.state.error && !G.state.missing ? [btn('retry', '', 'refresh', 'Try again', loadAll)] : [];
  const out = [], first = () => (lead && !out.length && !d.paused && !S.approvals.length ? 'btn-primary' : '');
  const alarm = alarmOf(d);
  // Hidden instructions have their own row below, which opens them.
  const inList = alarm && alarm.kind === 'injection' && (G.sessions.data || []).some(s => s.key === alarm.session && warned(s));
  if (alarm && alarm.session && !inList) out.push(btn('happened', first(), 'eye', 'See what happened', () => openSession(alarm.session, 'actions')));
  // What looking at it takes off the light. An open question, a pause and a tool to repair stay, and
  // so does a problem only a restart mends (problem_stays): clicking would change nothing.
  const seen = d.light === 'red' || (d.light === 'yellow' && !Number(d.pending) && !d.problem_stays && !PAUSED.test(reason(d)) && !REPAIR.test(reason(d)));
  // What was stopped or missed while AgentWarden was off belongs to no session.
  if (seen && (alarm ? !alarm.session : (gapOf(d) || {}).activity)) out.push(btn('activity', first(), 'activity', 'Open Activity', () => AW.goPage('record')));
  if (seen) out.push(btn('seen', first(), 'check', d.light === 'red' ? 'Mark as seen' : 'Got it', markSeen));
  // Only the person can mend that file. (During a pause its row below says so.)
  const file = !d.paused && (gapOf(d) || {}).todo && (FILE.exec(clean(d.todo)) || [])[1];
  if (file) out.push(btn('copy', first(), 'file', 'Copy the path', () => AW.copyPath(file)));
  // Turning it back on goes before marking something as seen: that can be done afterwards.
  if (d.paused) return [...out.slice(0, 1), btn('resume', 'btn-primary', 'shield', 'Turn protection back on', resume)];
  if (protectedIds().length) return out.length < 2 ? [...out, pauseButton('btn-ghost')] : out; // else see pauseRow
  const found = protectable();
  if (out.length) return out;
  const agent = AW.isDemo() && S.sandboxes.at(-1); // the first one made: Demo.ps1's
  if (agent) return [btn('demo', 'btn-primary gd-big', 'sandbox', 'Open the demo agent', () => AW.selectSandbox(agent.id))];
  if (found.length) return [btn('protect', 'btn-primary gd-big', 'shield', found.length === 1 ? `Protect ${toolName(found[0].id)}` : `Protect ${found.length} AI tools`, () => AW.integrations.protect(found))];
  // Nothing to protect here, but something to see.
  if (noTools() && !notHere()) return [btn('lab', 'btn-primary gd-big', 'shield', 'Try pretend attacks', openLab),
    AW.integrations && AW.integrations.refresh ? btn('look', 'btn-ghost', 'refresh', 'Check again', () => { AW.integrations.refresh(); load(G.tools).then(redraw); }) : null].filter(Boolean);
  return [];
}
const pauseButton = cls => btn('pause', cls, 'pause', 'Pause protection', pause);
/** While the light has two other buttons, pausing has its row with the settings: it can always be reached. */
const pauseRow = () => h('div', { class: 'gd-row' }, h('div', { class: 'gd-row-top' },
  h('div', {}, h('h2', {}, 'Pause'), h('div', { class: 'gd-sub' }, 'For a while nothing is stopped or asked. Protection turns itself back on.')), pauseButton('')));

// The service's words for an action that changes files (warden-core/src/hz_guard.rs).
const CHANGES_FILES = /\bwanted to (delete|change a file|run a command: .*\b(rm|rmdir|rd|del|erase|unlink|mv|move|Remove-Item|Move-Item)\b)/i;
/** A long path as its last two names, which say more than where it begins: "…/work/old-photos". */
const pathEnds = s => s.replace(/"[^"\n]+"|'[^'\n]+'|[^\s"']+/g, w => {
  const parts = w.split(/(?=[\\/])/);
  return /:\/\/|[;&|]|\s-\S/.test(w) || parts.length < 5 ? w : `${/^["']/.test(w) ? w[0] : ''}…${parts.slice(-2).join('')}`;
});
/** A long event in less words: what was wanted, and in the last sentence how it ended ("Nobody answered
 *  …, so it was blocked."). What stands between the two ("This would …") goes first; the command has
 *  room of its own, because a command cut in the middle says nothing. */
function brief(s, n) {
  if (s.length > n) s = pathEnds(s);
  const end = s.length > n ? (/\. ([^.]{4,90}\.)$/.exec(s) || [])[1] || '' : '';
  if (!end || /^This would /.test(end)) return short(s, n);
  return `${short(s.slice(0, -end.length).replace(/ This would .*$/, '').trim(), 130)} ${end}`;
}
/** What was counted today and the latest event, in one line under the light. */
function todayLine(d) {
  if (S.unauth || S.online === false || lockedDown() || G.state.missing || !d) return null;
  // What the light above has just said is not said again.
  const alarm = alarmOf(d), told = !!alarm && !!d.last && (d.last.session || '') === (alarm.session || '') && ['blocked', 'danger', 'warning'].includes(d.last.tone);
  const t = d.today || {}, n = k => Number(t[k]) || 0, on = protectedIds().length > 0, last = told ? null : d.last;
  if (!on && !last) return null;
  const count = (k, one, many) => (n(k) ? h('span', { key: k }, k === 'checked' ? 'Today: ' : null, h('b', {}, n(k).toLocaleString()), ` ${n(k) === 1 ? one : many}`) : null);
  const s = last && last.session ? (G.sessions.data || []).find(x => x.key === last.session) : null;
  // Undo stands next to an event that changed files, not next to every one.
  const undo = s && undoOf(s).left > 0 && !['blocked', 'danger'].includes(last.tone) && CHANGES_FILES.test(last.summary);
  // The button beside it says that there are copies.
  const said = last ? nearby(last.summary).replace(/ (?:Nothing risky was found|Allowed: nothing risky found)\.$/, '').replace(undo ? / AgentWarden saved the files? first, so Undo can put (?:it|them) back\.$/ : /$^/, '') : '';
  return h('div', { class: 'gd-today' },
    on ? (n('checked') ? [count('checked', 'action checked', 'actions checked'), count('asked', 'asked you', 'asked you'), count('blocked', 'blocked', 'blocked'), count('injections', 'warning', 'warnings')]
      : h('span', {}, 'Nothing checked yet today.')) : null,
    last ? h('div', { class: `gd-latest${said.length > 60 ? ' gd-wide' : ''}`, key: 'latest' }, h('span', {}, 'Latest: ', h('span', { class: AW.toneClass(last), title: said.length > 110 ? short(said, 600) : null }, brief(said, 110)), ' ', h('span', { class: 'gd-nw' }, '(', when(last.ts, fmtAgo), ')')),
      undo ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-last', onclick: () => openSession(last.session, 'files') }, icon('restore'), 'Undo')
        : last.session ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-last', 'aria-label': 'Show details of the latest event', onclick: () => openSession(last.session) }, 'Show details') : null) : null);
}
function lightCard(buttons) {
  const l = light(), d = G.state.data, locked = lockedDown() && !S.unauth && S.online !== false;
  return h('section', { class: 'card', 'aria-label': 'Protection status' },
    h('div', { class: 'gd-top' },
      h('div', { class: 'gd-light ' + l.tone }, icon(l.icon)),
      h('div', { role: 'status' }, h('h2', { id: 'gd-said', tabindex: '-1', title: l.at ? fmtFull(l.at) : null }, l.title), h('p', {}, l.text), l.more ? h('p', { class: 'gd-strong' }, l.more) : null),
      h('div', { class: 'gd-actions' }, buttons)),
    locked && AW.lockdown.more ? AW.lockdown.more() : null,
    todayLine(d),
    d && G.state.error && S.online !== false && !S.unauth ? h('div', { class: 'callout warn', style: 'margin-top:12px' }, `This may be out of date: ${G.state.error}`) : null);
}

// ------------------------------------------------------------------ overview: what needs a decision
/** Why a session asks about more: it read hidden instructions itself, or security memory
 *  remembers that they were found where it works (and it read nothing of the kind itself). */
const byMemory = s => !!s.tainted && Array.isArray(s.tainted_by) && s.tainted_by.length > 0 && s.tainted_by.every(b => b === 'memory');
const placeOf = s => AW.pathKey(s.cwd) || s.key;
const memoryHit = s => (s.memory && s.memory.hit && !s.memory.hit.cleared ? s.memory.hit : null);
/** Does a session work under a warning? In one that is over nothing is asked any more: its page still shows it. */
const warned = s => !!s.tainted && !s.ended;

/** The other parts that may have something to decide, and the place of their rows. */
const PARTS = { memory: 15, auditcheck: 20, chain: 30, netwatch: 40, lockdown: 45, review: 50, update: 60 };
/** Things only the person can settle. Waiting questions are in the bar above every page. */
function decisions() {
  const rows = [];
  const places = new Set();
  for (const s of (G.sessions.data || []).filter(warned)) {
    const hit = memoryHit(s);
    // The same warning about the same folder is one row, however many sessions work there.
    if (byMemory(s)) { const at = JSON.stringify([placeOf(s), hit && hit.plain]); if (places.has(at)) continue; places.add(at); }
    // The service refuses to clear a warning during lockdown.
    const clear = lockedDown() ? null : { id: 'tt-' + s.key, label: 'Clear the warning', onclick: () => trust(s) };
    rows.push(byMemory(s) ? { id: 'taint-' + s.key, rank: 12, title: `${toolName(s.tool)} is in a folder where hidden instructions were found before`,
      text: `${hit ? short(hit.plain, 400) : `They were found in ${folderName(s) || 'this folder'}.`} AgentWarden asks before risky actions there until you clear this. A new session can get the same warning, unless it was a false alarm.`,
      buttons: [{ id: 'tl-' + s.key, label: 'Show why', icon: 'eye', onclick: () => openSession(s.key) }, clear,
        hit && hit.id && !lockedDown() ? { id: 'tf-' + s.key, label: 'It was a false alarm', onclick: () => falseAlarm(hit, s) } : null] }
      : { id: 'taint-' + s.key, rank: 10, title: `${toolName(s.tool)} may have read hidden instructions`,
        text: `Something it read in ${folderName(s) || 'this session'} looks like orders for the AI${s.task ? ` (your request: “${short(s.task, 60)}”)` : ''}. AgentWarden asks before risky actions in this session until you clear this.`,
        buttons: [{ id: 'tl-' + s.key, label: 'See what it read', icon: 'eye', onclick: () => openSession(s.key) }, clear] });
  }
  const d = G.state.data || {}, parts = AW.integrations;
  for (const t of G.tools.data || []) {
    if (parts && parts.unchecked) rows.push(...parts.unchecked(t));
    // The light says already what to do about this one.
    const said = d.problem === 'tool_off' && !d.paused && !lockedDown() && clean(d.todo) === clean(t.next_step);
    if (t.status !== 'needs_attention' || said) continue;
    // Where Protect is all that is left to do, the button is here.
    const again = /^Click Protect\b/.test(clean(t.next_step)) && parts && parts.canProtect && parts.canProtect(t);
    rows.push({ id: 'tool-' + t.id, rank: 14, title: !stillChecked(t) ? `${toolName(t.id)} is not fully protected` : again ? `The check for ${toolName(t.id)} should be written again` : `${toolName(t.id)} needs one more step`,
      text: [clean(t.why), clean(t.next_step)].filter(Boolean).join(' ') || 'Its settings changed, so it may no longer ask AgentWarden. Protect it again.',
      buttons: [again ? { id: 'ta-' + t.id, label: 'Protect again', onclick: () => parts.protect([t]) } : { id: 'ta-' + t.id, label: 'Go to your AI tools', onclick: () => goTo($('[data-slot="gd-tools"]')) }] });
  }
  const remembered = rows.some(r => r.rank === 12);
  for (const [name, rank] of Object.entries(PARTS)) {
    const p = AW[name];
    // The row of the session names the same place, and what to do about it.
    if (!p || !p.notice || (name === 'memory' && remembered)) continue;
    let got = null;
    try { got = p.notice(); } catch (err) { console.error(err); }
    [].concat(got || []).forEach((r, i) => rows.push({ rank, ...r, id: `${name}-${r.id ?? i}` }));
  }
  return rows.sort((a, b) => a.rank - b.rank);
}
function decisionRow(r, first) {
  const title = clean(r.title), all = clean(r.text), text = title && all.startsWith(title + '.') ? all.slice(title.length + 1).trim() : all; // the title is not said twice
  return h('li', { key: 'd-' + r.id },
    h('div', {}, h('div', { class: 'gd-name' }, title), text ? h('div', { class: 'gd-sub' }, text) : null, r.detail ? h('div', { class: 'gd-path muted' }, pathText(r.detail)) : null),
    h('div', { class: 'gd-actions' }, (r.buttons || []).filter(Boolean).map((b, i) => {
      const props = { class: 'btn btn-sm' + (first && !i ? ' btn-primary' : ''), 'data-fkey': 'gd-' + (b.id || `${r.id}-${i}`) };
      const kids = [b.icon ? icon(b.icon) : null, b.label];
      return b.href ? h('a', { ...props, href: b.href, download: b.download }, ...kids) : h('button', { ...props, type: 'button', disabled: b.disabled, onclick: b.onclick }, ...kids);
    })));
}
const decisionsCard = rows => (rows.length ? block(`Needs your decision (${rows.length})`, 'alert', null, h('ul', { class: 'gd-list gd-rows' }, rows.map((r, i) => decisionRow(r, i === 0)))) : null);

// ------------------------------------------------------------------ overview: tools (ui-integrations.js)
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
  if (G.tools.missing || AW.isDemo()) return null; // an older service, or the demo: the light says that it does not check AI tools
  if (AW.integrations && AW.integrations.section) return toolsEl || (toolsEl = AW.integrations.section());
  // A plain list until that part has loaded. Its key keeps the two apart: AW.patch would take the
  // section for a newer version of this list, copy it into this one, and leave out the element itself,
  // the only one that is repainted.
  const plain = (...body) => h('section', { class: 'card', key: 'plain' }, h('div', { class: 'card-head' }, h('h2', {}, icon('shield'), 'AI tools on this PC')), ...body);
  const list = G.tools.data || [];
  if (!list.length) return G.tools.error ? plain(h('div', { class: 'callout bad' }, `Your AI tools could not be loaded: ${G.tools.error}`)) : null;
  return plain(h('ul', { class: 'gd-list' }, list.map(t => h('li', { key: t.id, style: 'grid-template-columns:minmax(0,1fr) auto' },
    h('div', { class: 'gd-name' }, toolName(t.id)),
    h('span', { class: 'badge' + (t.status === 'protected' ? ' st-working' : t.status === 'needs_attention' ? ' st-partial' : '') }, STATUS[t.status] || 'Unknown')))));
}

// ------------------------------------------------------------------ overview: sessions
const sessionName = s => `${toolName(s.tool, s.tool_name)}${folderName(s) ? ` in ${folderName(s)}` : ''}`;
const sessionUrl = (key, rest) => `/api/guard/sessions/${encodeURIComponent(key)}${rest || ''}`;
const isLive = s => !s.ended && Date.now() - new Date(s.last_seen) < 120000;
/** "Active now", "Finished 3 min ago" when the AI tool said that it is done, or when it was last seen. */
const whenSeen = s => (isLive(s) ? 'Active now' : s.ended ? `Finished ${fmtWas(typeof s.ended === 'boolean' ? s.last_seen : s.ended)}` : fmtAgo(s.last_seen));
/** How many changes a session made and how many can still be undone. Older services only count them all. */
const undoOf = s => { const all = Number(s.changes) || 0; return { all, left: Number.isFinite(s.undoable) ? s.undoable : all }; };
/** What stands out about a session, as badges, and the rest in words. */
const marks = s => [
  Number(s.blocked) ? h('span', { class: 'badge res-blocked' }, `${s.blocked} blocked`) : null,
  s.tainted ? h('span', { class: 'badge st-partial' }, 'Warning to check') : null,
];
const counts = s => [
  h('span', {}, plural(s.checked, 'action checked', 'actions checked')),
  Number(s.asked) ? h('span', {}, plural(s.asked, 'question', 'questions')) : null,
  !s.tainted && Number(s.injections) ? h('span', {}, plural(s.injections, 'warning', 'warnings')) : null,
];
/** The trust score, when it says something: "New" and "Good" would stand on every row. */
function trustMark(s) {
  const b = AW.trust ? AW.trust.badge('session', s.key) : null;
  return b && /\btr-(watch|risky)\b/.test(b.className) ? b : null;
}
function reportButton(s, fkey) {
  if (!AW.incident || !AW.incident.open) return null;
  return h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': fkey, title: 'What happened, what was stopped and what to do now', onclick: () => AW.incident.open('guard', s.key) }, icon('file'), 'Open the report');
}
function undoLink(s) {
  const u = undoOf(s);
  if (!u.all) return null;
  return h('button', { type: 'button', class: 'btn btn-sm' + (u.left ? '' : ' btn-ghost'), 'data-fkey': 'gd-su-' + s.key, onclick: () => openSession(s.key, 'files') },
    icon(u.left ? 'restore' : 'check'), u.left ? `Undo changes (${u.left})` : `Undone: ${plural(u.all, 'change', 'changes')}`);
}
/** What the copies for Undo take up, so that nobody finds them by accident. */
function copiesLine() {
  const c = (G.state.data || {}).copies;
  if (!c || !(Number(c.bytes) > 0)) return null;
  return h('p', { class: 'gd-after' }, 'Copies for Undo use ', c.bytes < 1048576 ? 'less than 1\u00a0MB' : size(c.bytes), '.', Number(c.limit_bytes) > 0 ? [' The oldest are removed at ', size(c.limit_bytes), '.'] : null);
}
function sessionsCard() {
  const p = G.sessions;
  if (p.missing || G.state.missing) return null;
  if (!p.data) return block('Recent sessions', 'clock', null, p.error
    ? h('div', { class: 'callout bad' }, `The sessions could not be loaded: ${p.error}`)
    : h('p', { class: 'muted' }, 'Loading…'));
  if (!p.data.length && !protectedIds().length) return null; // the light already says what to do
  // While the light is red because something was stopped, the session it is about is in the list, however old.
  const stopped = (G.state.data || {}).light === 'red' ? p.data.find(s => Number(s.blocked)) : null;
  const list = G.allSessions ? p.data : p.data.filter((s, i) => i < SESSIONS_SHOWN || s === stopped);
  const marked = new Set(); // "Not trusted" is about the folder: said once, not on each of its sessions
  const folderMark = s => {
    const b = AW.chain && s.cwd ? AW.chain.badge(s.cwd) : null, at = AW.pathKey(s.cwd);
    if (!b || marked.has(at)) return null;
    marked.add(at);
    return b;
  };
  return block('Recent sessions', 'clock', null,
    p.error ? h('div', { class: 'callout warn', style: 'margin-bottom:12px' }, `This list may be out of date: ${p.error}`) : null,
    list.length ? h('ul', { class: 'gd-list gd-rows' }, list.map((s, i) => h('li', { key: 's-' + s.key },
      h('div', {},
        h('div', { class: 'gd-name' }, h('span', {}, sessionName(s)), marks(s), folderMark(s), trustMark(s)),
        h('div', { class: 'gd-meta' }, s.task ? h('span', { class: 'gd-task', title: short(s.task, 600) }, `“${short(s.task, 300)}”`) : null, h('span', { title: fmtFull(s.last_seen) }, whenSeen(s)), counts(s)),
        // What the task may do matters while the AI tool works on it.
        !i && !s.ended && AW.plan ? AW.plan.line(s) : null),
      h('div', { class: 'gd-actions' }, undoLink(s),
        Number(s.blocked) || Number(s.injections) ? reportButton(s, 'gd-sr-' + s.key) : null,
        h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-sd-' + s.key, 'aria-label': `Show details of ${sessionName(s)}`, onclick: () => openSession(s.key) }, 'Show details')))))
      : h('p', { class: 'muted', style: 'margin:0' }, protectedIds().length
        ? 'No sessions yet. Work with your AI tool as usual: what it does shows up here, and you can undo its changes.'
        : 'When a protected AI tool works on this PC, you see here what it did, what was stopped, and you can undo its changes.'),
    p.data.length > SESSIONS_SHOWN ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', style: 'margin:8px 0 0 -9px', 'data-fkey': 'gd-allsess', onclick: () => { G.allSessions = !G.allSessions; redraw(); } },
      G.allSessions ? 'Show fewer' : `Show all ${p.data.length} sessions`) : null,
    copiesLine());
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

const actionsOf = o => (o.data && Array.isArray(o.data.actions) ? o.data.actions : []);
/** Pieces of one text, put together where they overlap: the service cuts one out around every sign
 *  it finds, so a single sentence comes back up to five times. */
function joined(pieces) {
  const join = (a, b) => {
    if (a.includes(b)) return a;
    for (let n = Math.min(a.length, b.length) - 1; n >= 20; n--) if (a.endsWith(b.slice(0, n))) return a + b.slice(n);
    return null;
  };
  const out = [];
  for (let one of pieces.map(p => p.replace(/\s*…$/, '').trim()).filter(Boolean)) {
    for (let i = 0; i < out.length;) {
      const both = join(out[i], one) || join(one, out[i]);
      if (both) { one = both; out.splice(i, 1); i = 0; } else i++;
    }
    out.push(one);
  }
  return out;
}
/** What a file or website says that reads like orders to the AI. */
const excerpts = a => joined((a.kind === 'injection' && Array.isArray(a.signals) ? a.signals : []).map(x => unbidi((x && x.excerpt) || '')));
/** Shown as plain text, never as markup: it was written to be obeyed. */
const quote = list => (list.length ? h('div', { class: 'gd-quote' }, 'What it says to the AI:', list.map(x => h('pre', { tabindex: '0' }, x))) : null);

const mattered = a => a.kind === 'injection' || (a.rule && a.rule !== 'allow') || (a.findings || []).length > 0 || ['danger', 'warning', 'blocked'].includes(a.tone);
/** May it share a row with others like it? Never when it mattered or a person decided. */
const ordinary = a => !mattered(a) && !['you', 'user'].includes(a.decided_by);
/** Who or what decided, in plain words (`decided_by` of the record), or null when the sentence
 *  above already says it. */
function decided(a, said) {
  const blocked = a.rule === 'block', allowed = a.rule === 'allow', unless = (words, text) => (words.test(said) ? null : text);
  switch (a.decided_by) {
    case 'rule': return blocked ? unless(/your rules|always blocked/i, 'Blocked by your rules.') : null; // an allowed action needs no line
    case 'you': return blocked ? unless(/you said no/i, 'You said no.') : allowed ? unless(/you (allowed|said yes)/i, 'You allowed it.') : unless(/ask/i, 'You were asked.');
    case 'no_answer': return unless(/nobody answered/i, 'Nobody answered in time, so it was blocked.');
    case 'too_many': return unless(/too many questions/i, 'Too many questions were waiting for you already, so it was blocked without asking you.');
    case 'self_protect': return unless(/always blocked/i, 'Always blocked: it would have changed or stopped AgentWarden itself.');
    case 'lockdown': return unless(/lockdown/i, 'Refused because lockdown was on.');
    case 'review': return unless(/second opinion/i, 'Blocked on the second opinion of your local AI.');
    case 'paused': return unless(/paused/i, 'Protection was paused, so it was not stopped.');
    case 'off': return unless(/not running/i, 'AgentWarden was not running. Blocked, as you chose for that case.');
    // The step itself may be fine: what stood in the way was AgentWarden, so what to do is said too.
    case 'late': return [unless(/did not answer in time/i, 'AgentWarden did not answer in time and could not check it, so it was not allowed.'), 'If you want this step, let the AI tool try it again.'].filter(Boolean).join(' ');
    case 'copy_failed': return unless(/could not save/i, 'You said yes, but AgentWarden could not save the files first, so it was not allowed. If the AI tool tries again, the question says what cannot be undone.');
    case 'format': return unless(/could not check that step/i, 'AgentWarden could not check this step in the form the AI tool sent it, so it was not allowed.');
    case 'copy_slow': return unless(/cop(y|ies)/i, 'Not allowed: saving copies of the files first took longer than the AI tool could wait.');
    // Records of older versions.
    case 'user': return unless(/you (said|allowed)/i, 'You decided.');
    case 'timeout': return unless(/nobody answered/i, 'Nobody answered in time.');
    default: return null; // 'tool': the AI tool asked, which the sentence says
  }
}
/** r: one action, or several that repeat, the newest first. `warned`: the places whose text held orders for the AI, in this session. */
function actionRow(r, warned) {
  const a = r[0], target = short(a.target, 300), harmful = a.kind === 'injection';
  let said = short(nearby(a.summary || a.target || a.tool), 500);
  // The check before a read cannot know what the file says: the warning came afterwards.
  if (!harmful && warned.has(clean(a.target).toLowerCase())) said = said.replace(/ ?(?:Nothing risky was found|Allowed: nothing risky found)\.$/, ' Reading it was allowed; see the warning.');
  const why = (a.findings || []).map(f => clean(f.what)).filter(w => w && !said.toLowerCase().includes(w.toLowerCase()));
  const who = decided(a, said);
  const key = `a-${r[r.length - 1].ts}${a.kind}${target}`; // of the oldest: new ones join at the other end
  return h('li', { class: 'gd-act', key },
    when(a.ts),
    h('div', { class: 'gd-said' }, h('div', { class: mattered(a) ? AW.toneClass(a) : '' }, said),
      target && !clean(a.summary).includes(target) ? h('div', { class: 'gd-path muted' }, pathText(nearby(target))) : null,
      why.length ? h('div', { class: 'gd-sub' }, `Why: this would ${why.join(', and ')}.`) : null,
      who ? h('div', { class: 'gd-sub' }, who) : null,
      r.length > 1 ? AW.fold(key, AW.howOften(r).filter(Boolean).join(', '), h('ul', { class: 'gd-times' }, r.map(x => h('li', {}, when(x.ts, fmtSeconds))))) : null,
      quote(excerpts(a))),
    harmful ? h('span', { class: 'badge res-blocked' }, 'Warning')
      : a.rule === 'block' ? h('span', { class: 'badge res-blocked' }, 'Blocked') : a.rule === 'ask' ? h('span', { class: 'badge st-partial' }, 'Asked') : h('span', { class: 'badge' }, 'Allowed'));
}
function actionsCard(o) {
  const list = actionsOf(o).slice().sort((a, b) => String(b.ts).localeCompare(String(a.ts)));
  const key = list.filter(mattered), warned = new Set(list.filter(a => a.kind === 'injection').map(a => clean(a.target).toLowerCase()).filter(Boolean));
  const all = o.all ?? !key.length; // start with what mattered, if anything did
  const rows = all ? list : key;
  const choose = (v, text) => h('label', {}, h('input', { type: 'radio', name: 'gd-all', checked: all === v, 'data-fkey': 'gd-all-' + v, onchange: () => { o.all = v; redraw(); } }), h('span', {}, text));
  return h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', { id: 'gd-acts', tabindex: '-1' }, icon('activity'), 'What it did')),
    list.length ? h('div', { class: 'seg', role: 'radiogroup', 'aria-label': 'Which actions to show', style: 'margin-bottom:8px' },
      choose(false, `What mattered (${key.length})`), choose(true, `Everything (${list.length})`)) : null,
    rows.length ? h('ul', { class: 'gd-acts' }, AW.joinRepeats(rows, { joins: ordinary, cut: list.length >= 200 && list[list.length - 1] }).map(r => actionRow(r, warned))) : h('p', { class: 'muted', style: 'margin:0' }, list.length ? 'Nothing was blocked, asked about or warned about.' : 'No actions recorded.'),
    list.length >= 200 ? h('p', { class: 'gd-after' }, 'The last 200 actions are shown.') : null);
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
    const k = AW.pathKey(c.path);
    if (files.has(k)) files.get(k).push(c); else files.set(k, [c]);
  }
  return [...files.values()].sort((a, b) => String(b.at(-1).ts).localeCompare(String(a.at(-1).ts)));
}
/** How many files some changes belong to (one file can have several changes). */
const filesOf = (o, ns) => new Set(ns.map(n => ((o.changes || []).find(c => c.n === n) || { path: '#' + n }).path).map(AW.pathKey)).size;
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
  AW.focusAfter('#gd-files');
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
  const at = String(cwd || '').replace(/[\\/]+$/, ''), inside = at && AW.inFolder(path, at) && path.length > at.length ? path.slice(at.length + 1) : path;
  const kind = first.op === 'create' && last.op === 'delete' ? 'Created and deleted again' : last.op === 'delete' ? OP.delete.name : opOf(first).name;
  return h('li', { key: 'f-' + path },
    h('div', {}, h('div', { class: 'gd-path', title: path }, pathText(inside)),
      h('div', { class: 'gd-meta' }, h('span', {}, kind), last.size != null && last.op !== 'delete' && !target.restored ? h('span', {}, fmtBytes(last.size)) : null, when(last.ts, fmtAgo),
        f.length > 1 ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-fv-' + first.n, 'aria-expanded': String(open), onclick: () => { if (open) o.versions.delete(path); else o.versions.add(path); redraw(); } }, `${open ? 'Hide' : 'Show'} its ${f.length} changes`) : null),
      !target.can_restore && !target.restored && target.why_not ? h('div', { class: 'gd-sub' }, clean(target.why_not)) : null),
    h('div', { class: 'gd-actions' }, undoButton(o, target, 'gd-fu-' + first.n)),
    open ? h('ul', { class: 'gd-versions' }, f.map(c => h('li', { key: 'v-' + c.n },
      h('span', {}, opOf(c).name + ' ', when(c.ts, fmtAt), !c.can_restore && !c.restored && c.why_not ? h('span', { class: 'muted' }, `: ${clean(c.why_not)}`) : null),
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
      o.skipped.filter((x, i, all) => all.findIndex(y => AW.pathKey(find(y.n).path) === AW.pathKey(find(x.n).path)) === i)
        .map(x => h('li', { key: 'k-' + x.n }, h('span', { class: 'gd-path' }, pathText(find(x.n).path)), ` ${clean(x.why)}`))),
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
    h('div', { class: 'card-head' }, h('h2', { id: 'gd-files', tabindex: '-1' }, icon('file'), 'Files it changed'),
      open.length > 1 ? h('button', { type: 'button', class: 'btn btn-sm btn-danger-outline', 'data-fkey': 'gd-undoall', disabled: o.busy, onclick: () => undoAll(o, open) }, icon('restore'), 'Undo everything') : null),
    skippedNote(o),
    o.filesError ? h('div', { class: 'callout bad' }, `The changes could not be loaded: ${o.filesError}`)
      : !o.changes ? h('p', { class: 'muted' }, 'Loading…')
      : files.length ? [h('ul', { class: 'gd-list gd-files' }, list.map(f => fileRow(o, f, clean((o.data || {}).cwd).replace(/[\\/]+$/, '')))),
        files.length > list.length ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', style: 'margin-top:8px', 'data-fkey': 'gd-allfiles', onclick: () => { o.allFiles = true; redraw(); } }, `Show all ${files.length} files`) : null,
        h('p', { class: 'gd-after' }, 'These are the changes the AI tool announced. A program it started can change more files without AgentWarden knowing.')]
      : h('p', { class: 'muted', style: 'margin:0' }, 'No changed files that AgentWarden knows of.'));
}
function sessionHead(o) {
  const s = o.data || (G.sessions.data || []).find(x => x.key === o.key) || {};
  const dt = (k, ...v) => [h('dt', {}, k), h('dd', {}, ...v)];
  const hit = memoryHit(s);
  const marked = AW.chain && AW.chain.markedFor && s.cwd ? AW.chain.markedFor(s.cwd) : null;
  const clear = () => lockedDown() ? null : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-o-trust', onclick: () => trust(Object.assign({}, s, { key: o.key })) }, 'Clear the warning');
  const found = actionsOf(o).filter(a => a.kind === 'injection' && excerpts(a).length);
  return [
    o.error ? h('div', { class: 'callout bad' }, `This session could not be loaded: ${o.error}`) : null,
    // The text itself, next to the button: whether it is harmless can only be said after reading it.
    // So neither is there before the text is.
    (o.data || o.error) && s.tainted && !byMemory(s) ? h('div', { class: 'callout warn', key: 'gd-o-taint' }, h('strong', {}, 'It may have read hidden instructions. '),
      found.length ? 'Read what it was told, then decide. ' : 'Look for the warning under “What it did”. ', 'Until you clear the warning, AgentWarden asks before every risky action in this session.',
      found.slice(-3).map(a => h('div', { key: 'q-' + a.ts }, a.target ? h('div', { class: 'gd-path', style: 'margin-top:10px' }, pathText(nearby(a.target))) : null, quote(excerpts(a)))),
      h('div', { class: 'row', style: 'margin-top:10px' }, clear())) : null,
    // Security memory: where this session works, hidden instructions were found before.
    hit ? h('section', { class: 'card', key: 'gd-o-mem' },
      h('div', { class: 'card-head' }, h('h2', {}, icon('clock'), 'Security memory')),
      h('p', { style: 'margin:0' }, short(hit.plain, 600)),
      h('p', { class: 'muted', style: 'margin:8px 0 0' }, s.tainted && byMemory(s)
        ? 'So AgentWarden asks before every risky action in this session: deleting, uploading, keys and passwords, system changes, downloads that run, unknown sites. Memory never blocks anything by itself.'
        : 'This session was told about it. Memory never blocks anything by itself.'),
      h('div', { class: 'row', style: 'margin-top:10px' },
        s.tainted && byMemory(s) ? clear() : null,
        lockedDown() || !hit.id ? null : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-o-falsealarm', onclick: () => falseAlarm(hit, Object.assign({}, s, { key: o.key })) }, icon('check'), 'This was a false alarm'),
        h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'gd-o-memory', onclick: () => AW.goPage('memory') }, 'Open Memory'))) : null,
    // The supply chain check: the person marked this project as not trusted.
    marked ? h('div', { class: 'callout warn', key: 'gd-o-chain' }, h('strong', {}, 'You marked this project as not trusted. '),
      'AI tools working here are asked about more: uploads, keys and passwords, downloads that run, new packages, system changes, unknown sites and deletes.',
      lockedDown() ? null : h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-o-chaintrust', onclick: () => trustProject(s.cwd) }, 'Trust this project again'))) : null,
    s.tool ? h('section', { class: 'card', key: 'gd-o-facts' },
      h('div', { class: 'card-head' }, h('h2', {}, icon('clock'), 'About this session'), reportButton({ key: o.key }, 'gd-o-report')),
      h('dl', { class: 'kv', style: 'margin:0' },
        s.task ? dt('What you asked', short(s.task, 1000)) : null,
        AW.plan && AW.plan.whole && AW.plan.whole(s) ? dt('Plan', AW.plan.whole(s)) : null,
        s.expected && s.expected.summary ? dt('Local AI expected', short(s.expected.summary, 600)) : null,
        s.cwd ? dt('Folder', h('span', { class: 'gd-path' }, pathText(s.cwd))) : null,
        dt('Time', [h('span', { title: fmtFull(s.last_seen) }, isLive(s) ? 'Active now' : whenSeen(s)), ', started ', when(s.started, fmtAt)]),
        dt('In short', h('div', { class: 'gd-meta', style: 'margin:0' }, counts(s)), marks(s).some(Boolean) ? h('div', { class: 'row', style: 'margin-top:4px' }, marks(s)) : null))) : null,
  ];
}

// ------------------------------------------------------------------ how careful: profiles and own rules
/** Saves part of the settings on top of what is stored now, so a change made elsewhere is kept.
 *  `fieldsFor` makes that part from the settings as they are now. */
async function saveConfig(fieldsFor) {
  const now = await api('GET', G.config.url), fields = fieldsFor(now.config);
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
    const waited = waitingIds();
    const ok = id === G.config.data.config.profile || await change('change the rules', () => saveConfig(() => ({ profile: id })));
    if (G.picked !== id) return; // another card was chosen meanwhile
    G.picked = null;
    redraw();
    if (ok) {
      // A check written for another level still works, and does more or less than this level says.
      await refreshState(true);
      const more = waitingIds().filter(t => !waited.includes(t)).map(t => toolName(t));
      toast('ok', `Saved: ${profileName(id)}`, more.length ? `One more step: the check for ${listed(more)} should be written again for this level. The button is on this page.` : '');
    }
    // A field that has the focus is not drawn again: after a failure the stored choice is marked by hand.
    if (!ok) for (const r of document.querySelectorAll('input[name="gd-profile"]')) r.checked = r.value === G.config.data.config.profile;
  }, 600);
  redraw();
}
/** The choice as one row of names, and under the question what the chosen one means. */
function levels() {
  const p = G.config;
  if (!p.data) return p.error
    ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-cfg-retry', onclick: () => load(G.config).then(redraw) }, icon('refresh'), 'Try again')
    : null;
  const cfg = p.data.config, current = G.picked || cfg.profile;
  return h('div', { class: 'seg', role: 'radiogroup', 'aria-labelledby': 'gd-care' }, levelList().map(x => h('label', { key: 'p-' + x.id },
    h('input', { type: 'radio', name: 'gd-profile', value: x.id, checked: x.id === current, 'data-fkey': 'gd-p-' + x.id, 'aria-describedby': protectedIds().length ? 'gd-care-said' : null, onchange: () => pickProfile(x.id) }),
    h('span', {}, x.name))));
}
function levelList() {
  const { config: cfg, profiles } = G.config.data, list = (profiles || []).filter(x => x.id !== 'custom');
  if (cfg.profile === 'custom' || Object.keys(cfg.custom || {}).length) list.push({ id: 'custom', name: 'My own rules', plain: 'What you chose under “Adjust the rules”.' });
  return list;
}
function levelSaid() {
  const p = G.config;
  if (!p.data) return p.error ? h('div', { class: 'gd-sub tone-danger' }, `The settings could not be loaded: ${p.error}`) : h('div', { class: 'gd-sub' }, 'Loading…');
  const x = levelList().find(l => l.id === (G.picked || p.data.config.profile));
  return x ? h('div', { class: 'gd-sub' }, h('span', { id: 'gd-care-said' }, x.plain), ' ', more('rules', 'Adjust the rules')) : null;
}

const lines = s => [...new Set(String(s).split(/\r?\n/).map(x => x.trim()).filter(Boolean))];
let rulesDraft = null; // what was changed and not saved yet ({ was, d }), kept when the page is left
/** What the form shows of the settings. */
const formOf = cfg => ({ rules: rulesOf(cfg), trusted_sites: [...(cfg.trusted_sites || [])], programs: (cfg.trusted_programs || []).join('\n'), paths: (cfg.protected_paths || []).join('\n'),
  scan_content: cfg.scan_content !== false, backups: cfg.backups !== false, when_off: cfg.when_off || 'allow' });
/** What the person changed in the form (`mine`, made from `was`), put onto settings that are different by
 *  now: "Always allow" in a question adds a trusted website, another window chooses another level. */
function onto(now, was, mine) {
  const out = { ...now, rules: { ...now.rules } };
  for (const c of Object.keys(mine.rules)) if (mine.rules[c] !== was.rules[c]) out.rules[c] = mine.rules[c];
  const mineToo = mine.trusted_sites.filter(x => !was.trusted_sites.includes(x) && !now.trusted_sites.includes(x));
  out.trusted_sites = [...now.trusted_sites.filter(x => mine.trusted_sites.includes(x) || !was.trusted_sites.includes(x)), ...mineToo];
  for (const k of ['scan_content', 'backups', 'when_off']) if (mine[k] !== was[k]) out[k] = mine[k];
  for (const k of ['programs', 'paths']) if (mine[k] !== was[k]) out[k] = [mine[k], ...lines(now[k]).filter(x => !lines(was[k]).includes(x) && !lines(mine[k]).includes(x))].filter(Boolean).join('\n');
  return out;
}
/** The form behind "Adjust the rules". Built once per stored version and never patched, so that
 *  a refresh of the page cannot touch what the user is typing. */
function drawAdjust(box) {
  const data = G.config.data, stored = data && JSON.stringify(data.config);
  if (!box || !data || box._stored === stored) return;
  if (box._dirty && box._dirty()) return;
  const cfg = JSON.parse(stored), fresh = formOf(cfg), before = fresh.rules;
  const d = rulesDraft ? onto(fresh, rulesDraft.was, rulesDraft.d) : formOf(cfg);
  const start = JSON.stringify(fresh);
  box._stored = stored;
  box._dirty = () => JSON.stringify(d) !== start;
  const rulesChanged = () => Object.keys(d.rules).some(c => d.rules[c] !== before[c]);

  const note = h('p', { class: 'muted', style: 'margin:0' }), err = h('div', { role: 'alert' });
  const save = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save changes');
  const onEdit = () => { rulesDraft = box._dirty && box._dirty() ? { was: fresh, d } : null; note.textContent = rulesChanged() && cfg.profile !== 'custom' ? `Saving switches from “${profileName(cfg.profile)}” to your own rules.` : box._dirty() ? 'You have changes that are not saved.' : ''; err.replaceChildren(); };
  const discard = () => { rulesDraft = null; box._stored = null; box._dirty = null; drawAdjust(box); focusFirst(box); };
  const submit = async () => {
    // A site typed without choosing "Add" would be lost: add it the same way, or stop at its error.
    const site = box.querySelector('#gd-sites');
    if (site.value.trim()) site.nextElementSibling.click();
    if (site.value.trim()) { site.focus(); return; }
    const fieldsFor = now => {
      const x = onto(formOf(now), fresh, d);
      return { trusted_sites: x.trusted_sites, trusted_programs: lines(x.programs), protected_paths: lines(x.paths), scan_content: x.scan_content, backups: x.backups, when_off: x.when_off,
        ...(rulesChanged() ? { profile: 'custom', custom: x.rules } : {}) };
    };
    save.disabled = true; err.replaceChildren();
    try {
      await saveConfig(fieldsFor);
      toast('ok', 'Your rules are saved');
      rulesDraft = null; box._stored = null; box._dirty = null; // draw again from what is stored now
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
  const check = (key, text, hint) => h('div', {}, h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: d[key], onchange: ev => { d[key] = ev.target.checked; } }), text), h('div', { class: 'muted', style: 'font-size:13px;margin-left:24px' }, hint));

  // The fields update `d` first; then the events reach the form. The list of sites only has clicks and Enter.
  const form = h('form', { class: 'stack', style: 'gap:14px', novalidate: true, onsubmit: ev => { ev.preventDefault(); submit(); }, oninput: onEdit, onchange: onEdit, onclick: onEdit, onkeyup: onEdit },
    h('p', { class: 'muted', style: 'margin:0' }, 'Allow: it happens and is recorded. Ask me: you decide each time. Block: it never happens.'),
    h('div', {}, (data.categories || []).map(ruleRow)),
    chipEditor({ label: 'Websites you trust', values: d.trusted_sites, id: 'gd-sites', hint: 'Your AI tools may open these without a question, also addresses that end in them, such as docs.github.com.' }),
    area('gd-paths', 'More files and folders to protect', 'paths', 'One per line. AgentWarden treats them like passwords and keys.', AW.onWindows() ? 'C:\\Users\\me\\Documents\\Taxes' : '~/Documents/Taxes'),
    area('gd-programs', 'Programs you trust', 'programs', 'One per line. Normal use of these does not ask about installing or new websites.', 'npm'),
    check('scan_content', 'Look for hidden instructions in what AI tools read', 'Websites and files can contain text that tries to give the AI orders.'),
    check('backups', 'Save a copy of a file before an AI tool changes or deletes it', 'Undo needs this.'),
    h('div', { class: 'field' }, h('label', { for: 'gd-off' }, 'When AgentWarden is not running'),
      h('select', { class: 'input', id: 'gd-off', value: d.when_off, onchange: ev => { d.when_off = ev.target.value; } },
        h('option', { value: 'allow' }, 'AI tools work normally, without checks'), h('option', { value: 'block_risky' }, 'Block everything that would need a question (Claude Code only)'))),
    h('div', { class: 'gd-save' }, err, note, h('div', { class: 'row' }, save, h('button', { type: 'button', class: 'btn', onclick: discard }, 'Discard changes'))));
  box.replaceChildren(form);
  onEdit();
  // (0: the form is gone. The next one says its own.)
  const bar = form.querySelector('.gd-save');
  new ResizeObserver(() => { if (bar.offsetHeight) document.documentElement.style.setProperty('--save', `${bar.offsetHeight}px`); }).observe(bar);
}

/** `lab`: the light has no button to the pretend attacks. */
function honestNote(lab) {
  return h('div', { class: 'gd-note' },
    h('p', {}, 'This stops many mistakes and attacks, but it is not a wall: a program on your PC could get around it. For work you do not trust, use a sandbox: there, ' + AW.osName() + ' sets the limits.'),
    h('div', { class: 'row' },
      h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-sandbox', onclick: runSandbox }, 'Run in a sandbox'),
      lab ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'gd-lab', onclick: openLab }, 'Test your protection') : null));
}

// ------------------------------------------------------------------ the page
const view = {
  mount(el) {
    if (G.open) {
      el.append(h('div', { class: 'gd page' },
        h('div', {}, h('button', { type: 'button', class: 'btn btn-sm btn-ghost gd-back', style: 'margin-left:-9px', onclick: closeSession }, icon('chevron'), 'Back to Protection')),
        h('h1', { id: 'gd-h', tabindex: '-1' }),
        slotDiv('gd-o-head', { class: 'stack', style: 'gap:16px' }), slotDiv('gd-o-later'), slotDiv('gd-o-files'), slotDiv('gd-o-actions'), slotDiv('gd-o-trust')));
      return;
    }
    toolsEl = null;
    el.append(h('div', { class: 'gd gd-home page' },
      h('h1', { id: 'gd-h', tabindex: '-1', class: 'same-name' }, 'Protection'),
      h('div', { class: 'gd-col' }, slotDiv('gd-light'), slotDiv('gd-todo'), slotDiv('gd-sessions')),
      // What is rarely touched, one row each.
      h('div', { class: 'gd-col' }, slotDiv('gd-tools'), h('section', { class: 'card gd-set', 'aria-label': 'Settings and emergency' },
        h('div', { class: 'gd-row', 'data-rules': '' },
          h('div', { class: 'gd-row-top' }, h('div', {}, h('h2', { id: 'gd-care' }, 'How careful should AgentWarden be?'), slotDiv('gd-level')), slotDiv('gd-profiles')),
          h('div', { class: 'gd-more-body', id: 'gd-more-rules', 'data-adjust': '', hidden: true })),
        slotDiv('gd-localai'), slotDiv('gd-pause'), slotDiv('gd-lock')),
      slotDiv('gd-note'))));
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
      slot(el, 'gd-o-trust', s && s.tool && AW.trust ? AW.trust.card('session', o.key) : null);
      return;
    }
    const root = el.querySelector('.gd'), rows = G.state.missing ? [] : decisions(), on = protectedIds().length > 0;
    root.classList.toggle('gd-cut', !!S.unauth);
    const buttons = lightButtons(!rows.length), offers = key => buttons.some(b => b.dataset.fkey === 'gd-' + key);
    slot(el, 'gd-light', lightCard(buttons));
    slot(el, 'gd-todo', decisionsCard(rows));
    slot(el, 'gd-sessions', sessionsCard());
    fillFrom(el, 'gd-tools', toolsSection);
    const rules = el.querySelector('[data-rules]');
    rules.hidden = G.config.missing || (notHere() && !on); // a level for nothing
    // Until a tool is protected the levels are one line: there is nothing they apply to yet.
    slot(el, 'gd-level', on || (G.config.error && !G.config.data) ? levelSaid() : null);
    slot(el, 'gd-profiles', levels());
    const form = el.querySelector('[data-adjust]');
    form.hidden = !on || !folds.has('rules');
    drawAdjust(form);
    fillFrom(el, 'gd-localai', () => AW.review && AW.review.row ? AW.review.row() : null);
    slot(el, 'gd-pause', on && buttons.length && !G.state.data.paused && !lockedDown() && !offers('pause') ? pauseRow() : null);
    fillFrom(el, 'gd-lock', () => AW.lockdown && AW.lockdown.control && !lockedDown() && !G.state.missing ? AW.lockdown.control() : null);
    slot(el, 'gd-note', honestNote(!offers('lab')));
  },
};

// Says in words what the light says in colour, for people who are on another page.
function badge() {
  const d = G.state.data;
  if (!d || G.state.missing || S.unauth || S.online === false) return null;
  const word = d.light === 'red' ? ['res-blocked', lockedDown() ? 'Lockdown' : 'Look'] : d.paused ? ['st-partial', 'Paused'] : d.light === 'yellow' ? ['st-partial', Number(d.pending) > 0 ? 'Waiting' : 'Check'] : null;
  return word ? h('span', { class: 'badge ' + word[0], style: 'margin-left:auto' }, word[1]) : null;
}

// ------------------------------------------------------------------ the question of a protected AI tool
const YES = { task: 'Allow for this task', session: 'Allow in this session' };
/** What is asked: { action, target, reasons }, in the service's own words. The title is what the tool
 *  wants to do ("read your SSH keys"), the first line of the details what it is about, and each line
 *  after it a reason. What a yes covers is added where no reason says it. */
function question(a) {
  const [first = '', ...reasons] = unbidi(a.detail).split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (a.scope === 'session' && !reasons.some(r => /rest of this session/i.test(r))) reasons.push('If you allow it, the same step is not asked about again in this session.');
  else if (a.scope === 'task' && !reasons.some(r => /rest of this task/i.test(r))) reasons.push('If you allow it, that holds for the rest of this task.');
  return { action: clean(a.title) || 'do something that needs your approval', target: first.replace(/^(Command|Web page|Connected tool|File): /, ''), reasons };
}
AW.hooks.approvalKinds.guard = (a, decide) => {
  // The daemon names the session as sandbox_id "guard:<key>" and the tool in kind_label ("Codex, Guard mode").
  const key = a.session || String(a.sandbox_id || '').replace(/^guard:/, '');
  const s = (G.sessions.data || []).find(x => x.key === key);
  // A new session, or another page is open: the list is only kept current for this one.
  if (!s && key) { unknown.add(key); load(G.sessions).then(redraw); }
  const who = short(a.tool_name || (s && s.tool_name) || String(a.kind_label || '').replace(/, Guard mode$/, ''), 60) || 'An AI tool';
  const q = question(a);
  // The answered question goes away, and the focus with it: on to the next one, or to the page.
  const answer = async (allow, remember) => { await decide(a, allow, remember); AW.focusAfter('#approvals [data-aid]', '#gd-h'); };
  const btn = (name, cls, label, allow, remember) => h('button', { type: 'button', class: 'btn btn-sm ' + cls, 'data-fkey': `ap-${name}-${a.id}`, onclick: () => answer(allow, remember) }, label);
  // The question carries the supply chain part's opinion: the person marked this project as
  // not trusted. Taking the mark off is offered next to the answer, never instead of it.
  const fromChain = Array.isArray(a.advice) && a.advice.some(x => x && x.source === 'chain');
  // The bar can be drawn before the sessions are loaded: the folder is then looked up on click.
  const folder = async () => (s && s.cwd) || (await api('GET', sessionUrl(key)).catch(() => null) || {}).cwd || '';
  return h('div', { key: 'ap-' + a.id, class: 'approval', 'data-aid': a.id, role: 'group', tabindex: '-1', 'aria-labelledby': 'ask-' + a.id },
    icon('approval'),
    h('div', { class: 'what' },
      h('div', { class: 'ask-title', id: 'ask-' + a.id }, `${who}${s && folderName(s) ? ` in ${folderName(s)}` : ''} wants to `, h('strong', {}, q.action)),
      q.target ? h('pre', { class: 'ap-detail', tabindex: '0', 'aria-label': 'What it is about' }, q.target) : null,
      q.reasons.length ? h('div', { class: 'ask-why' }, q.reasons.map(r => h('p', {}, r))) : null,
      h('div', { class: 'ttl', 'data-ttl': '' }, '')),
    h('div', { class: 'row' },
      btn('once', 'btn-main', YES[a.scope] || 'Allow once', true, false),
      btn('block', 'btn-main', 'Block', false, false),
      a.can_remember ? btn('always', 'btn-ghost', 'Always allow', true, true) : null,
      a.can_remember ? btn('blockall', 'btn-ghost', 'Always block', false, true) : null,
      fromChain && key && !lockedDown() ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': `ap-chain-${a.id}`, title: 'You marked this project as not trusted, which is one reason for this question', onclick: async () => trustProject(await folder()) }, 'Trust this project again') : null));
};
/** The bar is drawn again only when the questions change. This is for when more is known about them. */
function redrawQuestions() { delete $('#approvals').dataset.ids; AW.renderApprovals(); }
// A question that was there before this script stands in the bar as the dashboard draws any other:
// the command as it came, with characters that can turn its text around.
if (S.approvals.some(a => a.kind === 'guard')) redrawQuestions();

// For other parts: a notification or the report leads to a session, lockdown counts the tools
// from here (a count of its own could say something else than the light), and the pieces the
// parts of this page share.
AW.guard = {
  openSession, fold, more, moreBody, pathText, clean,
  /** How many AI tools are protected; null while that is not known. */
  protectedCount: () => (G.state.data && Array.isArray(G.state.data.protected) ? G.state.data.protected.length : G.state.missing ? 0 : null),
  /** The names of tools that were protected and do not ask AgentWarden now: lockdown does not reach them. */
  outOfReach: () => waitingIds().filter(id => !protectedIds().includes(id)).map(id => toolName(id)),
  refresh: () => refreshState(true),
};

AW.registerPage(PAGE, 'Protection', view, { icon: 'shield', badge, main: true });
// The sidebar button always leads to the overview, also from a session.
$('#navMain').addEventListener('click', ev => { if (ev.target.closest(`[data-fkey="page-${PAGE}"]`)) G.open = null; }, true);

// The dashboard starts here, at the light, also when there are sandboxes. A page that is loaded
// again stays where it was, unless the link asks for this one (…/auth?t=…#protection).
const asked = location.hash === '#' + PAGE;
if (asked) history.replaceState(null, '', location.pathname);
let place = null;
try { place = JSON.parse(sessionStorage.getItem('agentwarden.place')); } catch (_) { /* private mode */ }
const known = !asked && Array.isArray(place), [was, sandbox, tab] = known ? place : [PAGE];
if (was !== 'sandbox') {
  AW.goPage(PAGE);
  // Most of the other pages register after this one. A click until then counts more: the person is
  // already using what they see.
  let used = false;
  document.addEventListener('click', () => { used = true; }, { capture: true, once: true });
  // The demo is about the agent in its sandbox: that page opens by itself, once Demo.ps1 has made it.
  const showDemo = (tries = 60) => {
    if (used || !AW.isDemo() || S.view !== PAGE) return;
    if (S.sandboxes.length) AW.selectSandbox(S.sandboxes.at(-1).id); else if (tries) setTimeout(showDemo, 500, tries - 1);
  };
  if (!known && !asked) { if (S.sbLoaded) showDemo(); else AW.hooks.ready.push(() => showDemo()); }
  const go = () => { if (!used && S.view === PAGE && Object.hasOwn(AW.VIEWS, was)) AW.goPage(was); };
  if (was !== PAGE) { if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go, { once: true }); else go(); }
} else if (S.view === 'sandbox') {
  S.selectedId = sandbox;
  if (Object.hasOwn(AW.VIEWS, tab)) S.tab = tab;
  const gone = () => { if (S.view === 'sandbox' && !S.sandboxes.some(x => x.id === sandbox)) AW.goPage(PAGE); };
  if (S.sbLoaded) gone(); else AW.hooks.ready.push(gone);
}
})();
