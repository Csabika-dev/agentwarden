// AgentWarden dashboard: trust scores (event week, part S). Extends the dashboard only through
// window.AW. Builds every element with AW.h (no innerHTML): names and record sentences can hold
// text that came from an agent.
//
// For other pages: AW.trust = { badge(kind, id), card(kind, id), list() }, each returning an
// element (badge: or null while there is nothing to show). kind is 'tool', 'session', 'sandbox'
// or 'mcp'; an MCP server's id is '<sandbox id>.<server name>'.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, icon, card, openDialog, fmtDateTime, fmtAgo } = AW;

document.head.append(h('style', {}, `
.tr-badge { gap: 5px; font-variant-numeric: tabular-nums; }
.tr-badge svg, .tr-mark svg { width: 13px; height: 13px; }
.tr-good { color: var(--ok); } .tr-watch { color: var(--warn); } .tr-risky { color: var(--danger-strong); } .tr-new { color: var(--muted); }
.tr-badge.tr-risky { border-color: var(--danger); background: var(--danger-soft); }
.tr-head { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 6px; }
.tr-num { font-size: 30px; font-weight: 650; font-variant-numeric: tabular-nums; line-height: 1; }
.tr-num small { font-size: 13px; font-weight: 400; color: var(--muted); }
.tr-mark { display: inline-flex; align-items: center; gap: 5px; font-weight: 600; }
.tr-reasons { list-style: none; margin: 0; padding: 0; }
.tr-reasons li { display: grid; grid-template-columns: 44px minmax(0,1fr); gap: 2px 8px; padding: 6px 0; border-top: 1px solid var(--border); }
.tr-reasons li:first-child { border-top: 0; }
.tr-pts { font-weight: 650; font-variant-numeric: tabular-nums; text-align: right; }
.tr-reasons details { grid-column: 2; font-size: 13px; }
.tr-reasons summary { cursor: pointer; color: var(--muted); }
.tr-records { list-style: none; margin: 6px 0 0; padding: 0 0 0 10px; border-left: 2px solid var(--border); }
.tr-records li { display: block; border: 0; padding: 3px 0; }
.tr-row { display: grid; grid-template-columns: minmax(0,1fr) auto; gap: 4px 16px; align-items: center; }
.tr-name { display: flex; align-items: center; gap: 4px 8px; flex-wrap: wrap; font-weight: 600; overflow-wrap: anywhere; }
@media (max-width: 480px) { .tr-row { grid-template-columns: minmax(0,1fr); } .tr-row .btn { justify-self: start; margin-left: -9px; } }
`));

// A different icon for every level, so the level never depends on colour alone.
const LEVELS = {
  good: ['Good', 'check', 'tr-good'],
  watch: ['Watch', 'eye', 'tr-watch'],
  risky: ['Risky', 'alert', 'tr-risky'],
  new: ['New', 'clock', 'tr-new'],
};
const KINDS = [['tool', 'AI tools'], ['session', 'Sessions of your AI tools'], ['sandbox', 'Sandboxes'], ['mcp', 'Connected tools (MCP servers)']];
const EFFECT = 'A low score makes AgentWarden ask more often. A high score never makes it ask less.';
const level = t => LEVELS[t && t.level] || LEVELS.new;
const key = (kind, id) => kind + ':' + id;

// ------------------------------------------------------------------ data
// waiting: the daemon said it is still working the scores out (503); error then holds its sentence.
// sessions: what the service knows about each session of an AI tool, to call it by its tool, folder and start.
const S = { byKey: new Map(), list: [], sessions: new Map(), loaded: false, error: null, waiting: false, loading: false, raw: '' };

let retry = null; // one at a time: the regular look every 15 seconds must not start another
async function load() {
  if (S.loading || AW.S.unauth || AW.S.online === false || document.hidden) return;
  S.loading = true;
  let raw = S.raw;
  try {
    const [list, sessions] = await Promise.all([api('GET', '/api/trust'), api('GET', '/api/guard/sessions').catch(() => null)]);
    S.list = Array.isArray(list) ? list : [];
    if (Array.isArray(sessions)) S.sessions = new Map(sessions.map(s => [s.key, s]));
    S.byKey = new Map(S.list.map(t => [key(t.kind, t.id), t]));
    S.error = null; S.waiting = false;
    raw = JSON.stringify([S.list, S.sessions.size]);
  } catch (err) {
    S.error = err.message || String(err);
    S.waiting = err.status === 503;
    raw = 'error:' + S.error;
    if (S.waiting && !retry) retry = setTimeout(() => { retry = null; load(); }, 2000);
  }
  S.loading = false;
  const changed = raw !== S.raw || !S.loaded;
  S.raw = raw; S.loaded = true;
  // Never re-render in the same task as the request that asked for the data.
  // The AI tools section draws itself (with a badge per tool), so it is told too.
  if (changed) setTimeout(() => { AW.renderChrome(); AW.updateMounted(); if (AW.integrations && AW.integrations.repaint) AW.integrations.repaint(); }, 0);
}
setInterval(load, 15000);
load();
// A changed level, a new alert or an answered approval can move a score: look again soon after.
let soon = null;
AW.hooks.events.push(e => {
  if (!e || soon || !['trust', 'alert', 'approval', 'guard'].includes(e.category)) return;
  soon = setTimeout(() => { soon = null; load(); }, 800);
});

// ------------------------------------------------------------------ pieces
function mark(t) {
  const [word, ic, cls] = level(t);
  return h('span', { class: 'tr-mark ' + cls }, icon(ic), word);
}
function points(n) { return '\u2212' + Math.abs(Number(n) || 0); }
function times(n) { return n > 1 ? ` \u00b7 ${n} times` : ''; }
// A reason costs less as time passes: say what it cost at first.
function faded(r) { return r.was < r.points ? h('span', { class: 'faint' }, ` \u00b7 was ${points(r.was)}, counts for less as time passes`) : null; }
function problem(what) { return S.waiting ? S.error : `Couldn\u2019t load ${what}: ${S.error}`; }
function scoreText(t) { return t.score == null ? 'no score yet' : `${t.score} of 100`; }
/** No score yet, and nothing was noted: there is nothing to say about it. */
const blank = t => t.score == null && !(t.reasons || []).length;
/** "Claude Code in shop", as on the Protection page, instead of a session's code. */
function nameOf(t) {
  const s = t.kind === 'session' ? S.sessions.get(t.id) : null, tool = String(t.name || t.id);
  return s ? `${s.tool_name || tool.replace(/ session$/, '')}${s.cwd ? ' in ' + AW.base(String(s.cwd).replace(/[\\/]+$/, '')) : ''}` : tool;
}
const started = t => { const s = t.kind === 'session' ? S.sessions.get(t.id) : null; return s && s.started ? `Started ${fmtDateTime(s.started)}` : ''; };

/** Small mark for lists: the level's icon, the number and the level in words. Null when there is nothing to say. */
function badge(kind, id) {
  const t = S.byKey.get(key(kind, id));
  if (!t || blank(t)) return null;
  const [word, ic, cls] = level(t);
  return h('span', { class: `badge tr-badge ${cls}`, title: `Trust: ${scoreText(t)} (${word.toLowerCase()}). ${t.summary || ''}` },
    icon(ic), t.score == null ? word : `${t.score} ${word}`);
}

function reasonLines(reasons, withRecords) {
  return h('ul', { class: 'tr-reasons' }, reasons.map(r => h('li', {},
    h('span', { class: 'tr-pts' }, points(r.points)),
    h('span', {}, String(r.text || ''), times(r.count), faded(r)),
    withRecords && Array.isArray(r.evidence) && r.evidence.length ? h('details', {},
      h('summary', {}, r.evidence.length === 1 ? 'Show the entry' : `Show the ${r.evidence.length} newest entries`),
      h('ul', { class: 'tr-records' }, r.evidence.map(ev => h('li', {},
        ev.ts ? [h('span', { class: 'faint' }, fmtDateTime(ev.ts) + ' \u00b7 '), h('span', { class: AW.toneClass(ev) }, String(ev.summary || '')), h('span', { class: 'faint' }, ` (entry #${ev.seq})`)]
          : h('span', { class: 'muted' }, `Entry #${ev.seq} is older than what the dashboard keeps ready. It is still in the activity record: export it on the Activity page to read it.`))))) : null)));
}

function facts(t) {
  const n = Number(t.sample) || 0;
  return h('p', { class: 'hint', style: 'margin:8px 0 0' },
    `Based on ${n.toLocaleString()} checked action${n === 1 ? '' : 's'}.`,
    t.changed ? [' Level changed ', h('span', { title: fmtDateTime(t.changed) }, fmtAgo(t.changed)), '.'] : null);
}

/** "Why this score": every reason with the records behind it. */
function why(kind, id) {
  openDialog(close => {
    const body = h('div', { class: 'stack', style: 'gap:10px' }, h('p', { class: 'muted' }, 'Loading the reasons\u2026'));
    api('GET', `/api/trust/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`).then(t => {
      const reasons = Array.isArray(t.reasons) ? t.reasons : [];
      body.replaceChildren(
        h('div', { class: 'tr-head' }, h('span', { class: 'tr-num' }, t.score == null ? '\u2014' : String(t.score), t.score == null ? null : h('small', {}, ' of 100')), mark(t), h('span', { class: 'muted' }, nameOf(t))),
        h('p', {}, String(t.summary || '')),
        reasons.length
          ? h('div', {}, h('p', { class: 'muted' }, 'Every score starts at 100. Each line below takes points off, and takes off less as time passes without a new problem of its kind.'), reasonLines(reasons, true))
          : h('p', { class: 'muted' }, 'Nothing has lowered this score.'),
        facts(t),
        h('div', { class: 'callout' }, h('p', {}, EFFECT),
          h('p', { class: 'muted', style: 'margin:0' }, 'A score comes only from AgentWarden\u2019s own record of what happened, which cannot be changed without leaving a trace. Nothing an AI writes can raise it, and doing many harmless things does not either. Only time without new problems does: a problem counts half after 7 days.')));
    }, err => body.replaceChildren(h('div', { class: 'callout bad' }, `Couldn\u2019t load the reasons: ${err.message || err}`)));
    return h('div', { class: 'dlg-body' }, h('h2', { id: 'dlgTitle' }, 'Why this score'), body,
      h('div', { class: 'dlg-actions' }, h('button', { type: 'button', class: 'btn btn-primary', autofocus: true, onclick: () => close(null) }, 'Close')));
  }, true);
}
function whyButton(kind, id) {
  return h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': `tr-why-${kind}-${id}`, onclick: () => why(kind, id) }, 'Why this score');
}

/** A card with the score, the level, the main reasons and "Why this score". */
function trustCard(kind, id) {
  const t = S.byKey.get(key(kind, id));
  if (!t) {
    return card('Trust score', 'shield', null, h('p', { class: 'muted' },
      !S.loaded ? 'Working out the trust score\u2026' : S.error ? problem('the trust score') : 'No score yet. One appears as soon as AgentWarden has seen it do something.'));
  }
  const servers = kind === 'sandbox' ? S.list.filter(x => x.kind === 'mcp' && x.sandbox === id) : [];
  return card('Trust score', 'shield', whyButton(kind, id),
    h('div', { class: 'tr-head' }, h('span', { class: 'tr-num' }, t.score == null ? '\u2014' : String(t.score), t.score == null ? null : h('small', {}, ' of 100')), mark(t)),
    h('p', { class: 'muted' }, String(t.summary || '')),
    (t.reasons || []).length ? reasonLines(t.reasons, false) : null,
    t.more_reasons > 0 ? h('p', { class: 'hint', style: 'margin:4px 0 0' }, `And ${t.more_reasons} smaller reason${t.more_reasons === 1 ? '' : 's'}: see \u201cWhy this score\u201d.`) : null,
    servers.length ? h('div', { class: 'section' }, h('h4', {}, 'Its connected tools (MCP servers)'),
      servers.map(m => h('div', { class: 'row', style: 'margin-top:6px' }, h('code', {}, String(m.name)), badge('mcp', m.id), h('span', { class: 'spacer' }), whyButton('mcp', m.id)))) : null,
    facts(t),
    h('p', { class: 'hint', style: 'margin:6px 0 0' }, kind === 'sandbox' || kind === 'mcp'
      ? 'The score is worked out by AgentWarden; nobody sets it by hand. A sandbox keeps the limits you gave it whatever its score.'
      : EFFECT));
}

/** Every score, grouped by what it is about. */
function list() {
  if (!S.loaded) return h('p', { class: 'muted' }, 'Working out the trust scores\u2026');
  if (S.error) return h('div', { class: S.waiting ? 'callout' : 'callout bad' }, problem('the trust scores'));
  if (!S.list.length) {
    return AW.emptyState('No trust scores yet', 'A score appears once AgentWarden has seen a protected AI tool, a sandbox or a connected tool do something.');
  }
  const row = t => h('div', { class: 'tr-row', key: key(t.kind, t.id), title: t.kind === 'session' ? `Session ${t.id}` : null },
    h('div', {}, h('div', { class: 'tr-name' }, nameOf(t), badge(t.kind, t.id)),
      h('div', { class: 'hint' }, [String(t.summary || ''), t.kind === 'mcp' ? `In the sandbox ${t.sandbox_name || t.sandbox || ''}.` : started(t)].filter(Boolean).join(' '))),
    blank(t) ? null : whyButton(t.kind, t.id));
  return h('div', { class: 'stack', style: 'gap:16px' }, KINDS.map(([kind, title]) => {
    const rows = S.list.filter(t => t.kind === kind), quiet = rows.filter(blank), told = rows.filter(t => !blank(t));
    if (!rows.length) return null;
    // One that says nothing yet is worth a line, ten of them are not.
    const folded = told.length + quiet.length > 1 && quiet.length > 0;
    return card(title, null, null, h('div', { class: 'items' }, (folded ? told : rows).map(row)),
      folded ? h('div', { style: told.length ? 'margin-top:12px' : null }, (AW.fold || ((k, label, ...kids) => h('details', {}, h('summary', {}, label), ...kids)))('trust-new-' + kind,
        `${quiet.length} ${told.length ? 'more ' : ''}without a score yet`, h('div', { class: 'items' }, quiet.map(row)))) : null);
  }));
}

AW.trust = { badge, card: trustCard, list };

// ------------------------------------------------------------------ where it shows
// The sidebar's sandbox list has no hook for add-ons, so a sandbox's score is an Overview card.
AW.hooks.overviewCards.push(sb => trustCard('sandbox', sb.id));

AW.registerPage('trust', 'Trust scores', {
  mount(el) {
    el.append(h('h1', {}, 'Trust scores'),
      h('p', { class: 'page-lead' }, `How each AI tool, session, sandbox and connected tool has behaved so far, from 0 to 100. ${EFFECT}`),
      AW.slotDiv('trust-list'));
    load();
  },
  update(el) { AW.slot(el, 'trust-list', list()); },
}, {
  icon: 'shield',
  order: 30,
  badge() {
    const n = S.list.filter(t => t.level === 'risky').length;
    return n ? h('span', { class: 'badge tr-badge tr-risky', title: `${n} with a risky trust score` }, icon('alert'), String(n)) : null;
  },
});
})();
