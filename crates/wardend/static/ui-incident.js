// AgentWarden dashboard: incident report (event week). Extends the dashboard only through window.AW.
// AW.incident.open(kind, id) shows the short version of the report in a dialog, with links
// to the full page (GET /api/incident/{kind}/{id}?format=html), which works on its own,
// printed or saved. Everything in a report comes from what an agent did, so it is always
// inserted as text (AW.h), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, icon, card, openDialog, toast } = AW;

document.head.append(h('style', {}, `
.inc-verdict { border: 1px solid var(--border); border-left-width: 5px; border-radius: var(--radius-sm); padding: 10px 14px; }
.inc-verdict h3 { margin: 0 0 4px; font-size: 16px; }
.inc-verdict p { margin: 4px 0; }
.inc-danger { border-left-color: var(--danger); } .inc-warning { border-left-color: var(--warn); } .inc-ok { border-left-color: var(--ok); }
.inc-counts { display: flex; flex-wrap: wrap; gap: 8px; }
.inc-count { border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 6px 12px; min-width: 110px; }
.inc-count b { display: block; font-size: 20px; font-variant-numeric: tabular-nums; }
.inc-count span { font-size: 12.5px; color: var(--muted); }
.inc-todo { margin: 0; padding-left: 20px; }
.inc-todo li { margin: 0 0 8px; }
.inc-todo .muted { font-size: 13px; }
`));

function url(kind, id, extra) {
  const q = new URLSearchParams(Object.assign({ format: 'html' }, extra || {}));
  return `/api/incident/${encodeURIComponent(kind)}/${encodeURIComponent(id)}?${q}`;
}

function body(r, kind, id, close) {
  const tone = ['danger', 'warning', 'ok'].includes(r.tone) ? r.tone : 'warning';
  const changed = (r.changes.created || 0) + (r.changes.modified || 0) + (r.changes.deleted || 0);
  const count = (n, label) => h('div', { class: 'inc-count' }, h('b', {}, String(n)), h('span', {}, label));
  const blocked = r.blocked.reduce((n, i) => n + (i.count || 1), 0);
  return h('div', { class: 'dlg-body' },
    h('h2', { id: 'dlgTitle' }, r.title),
    h('p', { class: 'muted' }, r.scope),
    h('div', { class: `inc-verdict inc-${tone}` }, h('h3', {}, r.headline), r.summary.map(p => h('p', {}, p))),
    h('div', { class: 'inc-counts' },
      count(blocked, blocked === 1 ? 'thing blocked' : 'things blocked'),
      count(r.got_through.length, 'got through (allowed is not safe)'),
      count(changed, changed === 1 ? 'file changed' : 'files changed'),
      count(r.keys.length, r.keys.length === 1 ? 'key to replace' : 'keys to replace')),
    h('div', {}, h('h3', {}, 'What to do now'),
      h('ol', { class: 'inc-todo' }, r.todo.map(t => h('li', {}, h('strong', {}, t.title), h('div', { class: 'muted' }, t.why), h('div', { class: 'muted' }, t.how))))),
    r.record.chain_ok
      ? h('p', { class: 'muted' }, `Audit log check: intact (${Number(r.record.chain_records).toLocaleString()} records). The full report lists every step, what was blocked, what got through and which files changed.`)
      : h('div', { class: 'callout bad' }, `Audit log check: problem. ${r.record.chain_problem || ''}`),
    h('div', { class: 'dlg-actions' },
      h('button', { type: 'button', class: 'btn', onclick: () => close(null) }, 'Close'),
      h('a', { class: 'btn', href: url(kind, id, { download: '1' }), download: '' }, icon('download'), 'Save as a file'),
      h('a', { class: 'btn btn-primary', href: url(kind, id), target: '_blank', rel: 'noopener noreferrer', autofocus: true }, icon('file'), 'Open the full report')));
}

async function open(kind, id) {
  if (!['sandbox', 'guard'].includes(kind) || !id) return;
  let report;
  try { report = await api('GET', `/api/incident/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`); } catch (err) {
    toast('error', "Couldn't make the report", err.message);
    return;
  }
  await openDialog(close => body(report, kind, id, close), true);
}

AW.incident = { open, url };

AW.hooks.overviewCards.push(sb => card('Incident report', 'file',
  h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ov-incident', onclick: () => open('sandbox', sb.id) }, 'Open the report'),
  h('p', { class: 'muted' }, 'One page about this sandbox\'s latest run, for anyone: what happened, what was blocked, what got through, which files changed and what to do now. You can print it or save it.')));
})();
