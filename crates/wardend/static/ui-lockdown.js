// AgentWarden dashboard: emergency lockdown (event week). Extends the dashboard only through window.AW.
//
// window.AW.lockdown, for the red button in the header and for the Protection page:
//   start()     starts lockdown at once, without a question (it destroys nothing). Resolves to
//               true when it is on.
//   end()       asks first, then ends it. Resolves to true when it is off.
//   on()        true or false from the last state loaded, null before the first one.
//   since()     when it started, as the service says it, or null.
//   tools()     how many AI tools outside a sandbox are protected; null while that is not known.
//   meaning(), more()   what the light says while lockdown is on: one or two sentences, and below
//               them what must be seen (a sandbox that was not paused) and what can be folded.
//   control()   the row "In an emergency", for while lockdown is off.
//   notice()    a row for "Needs your decision" (see ui-guard.js): sandboxes a lockdown left paused.
//
// The notice above every page (lockdown is on, it was lost at the last start, or its file could
// not be deleted) is placed by this script itself, because nearly every button in the dashboard is
// refused while lockdown is on. Where the page has the light, which explains lockdown and ends
// it, "lockdown is on" is not said a second time.
//
// Everything is built from the last state this script loaded; it reloads the state every few
// seconds and on every lockdown event, and then asks the mounted page to update.
// Every element is built with AW.h (no innerHTML).
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, icon, toast, patch, confirmDialog } = AW;

document.head.append(h('style', {}, `
main:has([data-slot="gd-light"]) .lk-on { display: none; }
.lk-more { margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--border); font-size: 13px; line-height: 19px; }
.lk-more p { margin: 0 0 6px; } .lk-more ul { margin: 0 0 6px; padding-left: 18px; }
`));

const LS_LOST = 'agentwarden.lockdownLostSeen';
let st = null;        // the last answer of GET /api/lockdown
let shown = '';       // what is drawn, as text, to notice changes
let hidden = '';      // the "lockdown was lost" notice the person closed
try { hidden = localStorage.getItem(LS_LOST) || ''; } catch (_) { /* private mode: the notice comes back after a reload */ }

// Counted by the Protection page, which also draws the light. A count of its own once said "no AI
// tool is protected" under a light that said the opposite.
const tools = () => (AW.guard && AW.guard.protectedCount ? AW.guard.protectedCount() : null);

const many = (n, one, more) => `${n} ${n === 1 ? one : more}`;
const nameOf = id => { const sb = st && (st.sandboxes || []).find(s => s.id === id); return (sb && sb.name) || id; };
const problems = () => ((st && st.steps) || []).filter(s => !s.ok);
const lostKey = () => (st && st.lost ? `${st.lost.seq}@${st.lost.at}` : '');

async function load() {
  if (AW.S.unauth || AW.S.online === false) return;
  let next;
  try { next = await api('GET', '/api/lockdown'); } catch (_) { return; }
  // Redraw only when something changed: the mounted page is asked to update, and that is not free.
  const text = JSON.stringify([next, tools()]);
  if (text === shown) return;
  st = next; shown = text;
  mountBanner();
  setTimeout(AW.updateMounted, 0);
}

function took(r) {
  st = r; shown = '';
  mountBanner(); AW.renderChrome(); AW.updateMounted(); AW.refreshSandboxes();
}

async function start() {
  // One click, no question first: this is the emergency stop, and it destroys nothing.
  const r = await act('start lockdown', () => api('POST', '/api/lockdown/start', { by: 'dashboard' }));
  if (!r) return false;
  took(r);
  const paused = (r.steps || []).filter(s => s.outcome === 'frozen').length;
  const bad = problems();
  if (bad.length) toast('error', 'Lockdown is on, but not everything was stopped', bad.map(s => (s.sandbox ? nameOf(s.sandbox) + ': ' : '') + s.note).join(' '), 'Look at the list on the Protection page.');
  else toast('ok', 'Lockdown is on', [paused ? `${many(paused, 'sandbox was', 'sandboxes were')} paused and cut off.` : '', tools() ? 'Protected AI tools are refused new commands and file changes when they ask.' : ''].filter(Boolean).join(' '));
  // The pressed button is gone now: on to what says that lockdown is on, next to the way out.
  AW.focusAfter('#gd-said', '#lk-said');
  return !!r.on;
}

async function end() {
  const ok = await confirmDialog({ title: 'End lockdown?', confirm: 'End lockdown',
    body: [tools() === 0 ? 'Agents can be started again right away.' : 'Protected AI tools may run commands and change files again right away.',
      'Sandboxes stay paused. Look at what each one did, then resume it yourself, or stop it.'] });
  if (!ok) return false;
  const r = await act('end lockdown', () => api('POST', '/api/lockdown/end', { by: 'dashboard' }), 'Lockdown ended');
  if (!r) return false;
  // First what the light says without lockdown: in the other order the page shows for a moment
  // what it said before.
  if (AW.guard) await AW.guard.refresh();
  took(r);
  AW.focusAfter('#gd-h', '#content h1');
  return !r.on;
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
    body: ['These agents were paused by the lockdown and carry on exactly where they stopped:', h('ul', {}, ids.map(id => h('li', {}, nameOf(id))))] });
  if (!ok) return;
  const res = await Promise.allSettled(ids.map(id => api('POST', `/api/sandboxes/${encodeURIComponent(id)}/resume`, {})));
  const failed = ids.filter((_, i) => res[i].status === 'rejected');
  if (failed.length) toast('error', `Couldn't resume ${many(failed.length, 'sandbox', 'sandboxes')}`, failed.map(nameOf).join(', '), 'Open the sandbox and use Resume there, or stop it.');
  else toast('ok', 'Resumed', many(ids.length, 'sandbox carries on.', 'sandboxes carry on.'));
  AW.refreshSandboxes(); shown = '';
  await load();
  AW.focusAfter('#gd-h');
}

// What lockdown does about AI tools outside a sandbox. It must not promise a stop where no tool asks AgentWarden.
const guardLine = () => (AW.isDemo() ? 'The demo does not check the AI tools you use, so lockdown stops its sandboxes only.'
  : tools() === 0 ? 'No AI tool is protected yet, so lockdown stops sandboxes only.'
  : 'Protected AI tools can still read, but new commands and file changes are refused when they ask.');
// What lockdown does not stop: protection is not a wall.
const LIMITS = 'It cannot stop a command that is already running, a tool that ignores AgentWarden, or AI tools in the cloud. Close those yourself.';
/** The same for projects whose own settings switch a tool's checks off (ui-integrations.js). */
const apart = () => ((AW.integrations && AW.integrations.apart && AW.integrations.apart()) || []).map(line => h('p', {}, line));
// A question on an AI tool's own screen was asked before: a yes there still runs the step. Whether
// one is open is not known here (Claude Code also asks for itself), so this is said whenever
// lockdown reaches AI tools at all.
const answerNo = () => (AW.isDemo() || tools() === 0 ? null : 'If an AI tool still shows you a question, answer it there with “No”.');
const anyPaused = () => ((st && st.sandboxes) || []).some(s => s.status === 'paused');

/** For the light: what lockdown means right now. */
const meaning = () => `${guardLine()} ${anyPaused() ? 'Sandboxes are paused and cut off, and stay paused after lockdown ends.' : 'No agent can be started.'}`;
/** For the light: what must be seen, and folded below it what still works and what lockdown cannot do. */
function more() {
  if (!st || !st.on) return null;
  const refused = (st.refused && st.refused.actions) || 0;
  const paused = ((st && st.steps) || []).filter(s => s.name === 'sandbox' && s.ok && s.outcome === 'frozen').map(s => nameOf(s.sandbox));
  return h('div', { class: 'lk-more' },
    // Never folded: something that lockdown was to stop and did not.
    problems().length ? h('ul', {}, problems().map(s => h('li', { key: s.sandbox || s.name, class: 'tone-danger' }, `${s.sandbox ? `${nameOf(s.sandbox)}: ${s.outcome === 'no_answer' ? 'NOT paused yet' : 'NOT paused'}. ` : ''}${s.note}`))) : null,
    st.found ? h('p', {}, 'AgentWarden found a lockdown file when it started; its own records do not show that you started this lockdown.') : null,
    // Not folded either: it is the one thing left to do.
    answerNo() ? h('p', {}, `${answerNo()} Lockdown cannot close it, and a yes would still run the step.`) : null,
    refused ? h('p', {}, `${many(refused, 'action of an AI tool was', 'actions of AI tools were')} refused so far.`) : null,
    AW.guard.fold('lockdown-on', 'What still works, and what lockdown cannot stop',
      paused.length ? h('p', {}, `Paused: ${paused.join(', ')}.`) : null,
      h('p', {}, 'You can still look at everything, stop a sandbox, undo what an AI tool changed, and remove protection from a tool. Nothing can be started, resumed or changed until you end lockdown.'),
      h('p', {}, LIMITS), ...apart()));
}

// One notice: icon, text, buttons. On a narrow screen the buttons go below the text.
const bar = (ic, text, buttons, cls = '') => h('div', { class: 'banner offline' + cls, style: 'flex-wrap:wrap' }, icon(ic),
  h('div', { style: 'flex:1 1 260px;min-width:0' }, text), buttons ? h('div', { class: 'row' }, buttons) : null);
const said = (...kids) => h('strong', { id: 'lk-said', role: 'alert', tabindex: '-1' }, ...kids);

function banner() {
  if (!st) return null;
  if (st.on) {
    const refused = (st.refused && st.refused.actions) || 0;
    return bar('lock', [
      said('Lockdown is on', st.since ? [' since ', AW.when(st.since)] : null, '.'),
      ` ${meaning()}`, refused ? ` ${many(refused, 'action of an AI tool was', 'actions of AI tools were')} refused so far.` : null,
      answerNo() ? ` ${answerNo()}` : null,
      st.found ? ' AgentWarden found a lockdown file when it started; its own records do not show that you started this lockdown.' : null,
      problems().length ? h('div', { class: 'tone-danger' }, problems().map(s => (s.sandbox ? nameOf(s.sandbox) + ': ' : '') + s.note).join(' ')) : null],
      h('button', { type: 'button', class: 'btn btn-sm', onclick: end }, icon('unlock'), 'End lockdown'), ' lk-on');
  }
  if (st.file_left) {
    return bar('alert', [said('Lockdown is off, but its file could not be deleted.'),
      ' Another program is using lockdown.json in AgentWarden\'s data folder. While the file is there, protected AI tools are refused again whenever AgentWarden is not running.'],
      h('button', { type: 'button', class: 'btn btn-sm', onclick: removeFile }, 'Try again'));
  }
  if (st.lost && lostKey() !== hidden) {
    const why = { damaged: 'The lockdown file could not be read when AgentWarden started', changed: 'Lockdown was on when AgentWarden last stopped, but its file was changed to "off"' }[st.lost.cause]
      || 'Lockdown was on when AgentWarden last stopped, but its file is gone';
    const close = () => { hidden = lostKey(); try { localStorage.setItem(LS_LOST, hidden); } catch (_) { /* ignore */ } mountBanner(); AW.updateMounted(); };
    return bar('alert', [said('Lockdown is OFF.'), ` ${why}, so it is no longer on. If you did not end it yourself, start it again.`], [
      h('button', { type: 'button', class: 'btn btn-sm btn-danger', onclick: start }, icon('lock'), 'Start lockdown'),
      h('button', { type: 'button', class: 'btn btn-sm', onclick: close }, 'I ended it myself')]);
  }
  return null;
}

/** The emergency switch, one row of the Protection page. */
function control() {
  const none = tools() === 0;
  return h('div', { class: 'gd-row' },
    h('div', { class: 'gd-row-top' },
      h('div', {}, h('h2', {}, 'In an emergency'),
        h('div', { class: 'gd-sub' }, none ? `Pauses every sandbox and cuts its network. ${guardLine()}` : ['Pauses every sandbox, and your protected AI tools can only read. ', AW.guard.more('lockdown', 'What it cannot stop')])),
      h('button', { type: 'button', class: 'btn btn-danger-outline', 'data-fkey': 'lk-start', disabled: !st, onclick: start }, icon('lock'), 'Lockdown: stop new actions')),
    none ? null : AW.guard.moreBody('lockdown',
      h('p', {}, LIMITS), ...apart(),
      h('p', {}, 'A question that an AI tool is already showing you stays open. Answer it there with “No”: a yes would still run the step.'),
      h('p', {}, 'It cuts the network of sandboxes too, and answers every question that waits in AgentWarden with “no”. Protected AI tools can still read. Nothing is deleted, and you end it here.')));
}

/** The sandboxes a lockdown left paused: only the person can say whether they may go on. */
function notice() {
  const ids = (st && !st.on && st.still_paused) || [];
  if (!ids.length) return null;
  return { id: 'paused', title: `${many(ids.length, 'sandbox is', 'sandboxes are')} still paused from the lockdown`,
    text: `${ids.map(nameOf).join(', ')}. Look at what ${ids.length === 1 ? 'it' : 'each one'} did, then resume or stop ${ids.length === 1 ? 'it' : 'them'}.`,
    buttons: [{ id: 'resume', label: ids.length === 1 ? 'Resume it' : 'Resume them', icon: 'play', onclick: resumeAll }] };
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
  patch(slot, banner());
}

AW.lockdown = { start, end, on: () => (st ? !!st.on : null), since: () => (st && st.on && st.since) || null, tools, meaning, more, control, notice };
AW.hooks.events.push(e => { if (e && e.category === 'lockdown') load(); });
load();
setInterval(load, 4000);
})();
