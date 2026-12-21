// AgentWarden dashboard: the record checks itself (event week, part H). Extends the dashboard
// only through window.AW. One card in Settings: what the last check found, a check on request,
// and "Try it". The same card comes up on the Protection page while there is a finding the
// person has not dealt with (ui-guard.js asks for AW.auditcheck.card()).
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, card, icon, confirmDialog, fmtAgo, fmtDateTime } = AW;

let data = null;      // the last answer of GET /api/auditcheck
let failed = null;    // why the last load did not work
let trial = null;     // the last answer of GET /api/auditcheck/try
let loading = false, again = false, timer = null;
const open = {};      // which of the card's folds are open

function redraw() { if (AW.S.view === 'system' || AW.S.view === 'protection') AW.updateMounted(); }

async function load() {
  if (loading) { again = true; return; }
  loading = true;
  clearTimeout(timer);
  try { data = await api('GET', '/api/auditcheck'); failed = null; }
  catch (err) { failed = (err && err.message) || 'The AgentWarden service could not be reached.'; }
  loading = false;
  if (again) { again = false; return load(); }
  if (data && data.phase === 'checking') timer = setTimeout(load, 1000);
  redraw();
}

async function checkNow() {
  const r = await act('check the record', () => api('POST', '/api/auditcheck/check', {}));
  if (r) { data = r; redraw(); clearTimeout(timer); timer = setTimeout(load, 300); }
}

async function iKnow(v) {
  const yes = await confirmDialog({
    title: 'You know about this change?',
    confirm: 'I know about this',
    body: [String(v.sentence || ''), 'AgentWarden stops raising an alarm about it, but goes on saying here what is wrong. If the record changes again, it raises a new alarm.',
      `Your answer is written into the record, and its fingerprint into ${(data && data.source) || "the system's own log"}. Where that log cannot be read back, the answer holds until the next start.`],
  });
  if (!yes) return;
  const r = await act('save this', () => api('POST', '/api/auditcheck/known', { key: v.key }), 'Noted. Another change raises a new alarm');
  if (r) data = r;
  redraw();
}

async function tryIt() {
  const r = await act('try this', () => api('GET', '/api/auditcheck/try'));
  if (r) { trial = r; redraw(); }
}

const fold = (id, title, ...body) => h('details', { class: 'adv', key: 'ac-' + id, style: 'margin-top:12px', open: !!open[id], ontoggle: ev => { open[id] = ev.currentTarget.open; } },
  h('summary', {}, icon('chevron'), title), h('div', { class: 'adv-body' }, ...body));

const count = (n, one, many) => `${Number(n || 0).toLocaleString()} ${Number(n) === 1 ? one : many}`;

const LOOK = {
  intact: ['', 'verify-ok', 'Intact'],
  new: ['', '', 'New'],
  unconfirmed: ['warn', 'tone-warning', 'Not confirmed'],
  unclear: ['warn', 'tone-warning', 'Have a look'],
  mismatch: ['bad', 'verify-bad', 'Changed'],
};

function result(v, known) {
  const [box, cls, word] = LOOK[v.state] || LOOK.unconfirmed;
  return h('div', { class: ('callout ' + box).trim(), role: 'status', style: 'overflow-wrap:anywhere' },
    h('span', { class: cls, style: 'font-weight:600' }, word + ': '), String(v.sentence || ''),
    known ? h('div', { class: 'muted', style: 'margin-top:4px' }, `You said ${v.known ? `on ${fmtDateTime(v.known)} ` : ''}that you know about this. If that was not you, export the record and keep the file.`) : null);
}

const quote = s => '"' + String(s).replace(/"/g, '') + '"';
function trialResult() {
  if (!trial) return null;
  if (!trial.intact_before) return h('div', { class: 'callout warn' }, 'This part of the record does not fit together even without a change, so a trial on it shows nothing. Use "Check now".');
  return h('div', { class: 'callout' + (trial.caught ? '' : ' bad'), role: 'status', style: 'overflow-wrap:anywhere' },
    `AgentWarden copied the newest ${count(trial.records, 'record', 'records')} into memory and changed one digit in the time of record #${trial.seq}:`,
    h('div', { class: 'mono', style: 'margin:6px 0;font-size:12.5px' }, String(trial.before), h('br', {}), String(trial.after)),
    trial.caught
      ? [h('span', { class: 'verify-ok' }, 'Caught: '), `record #${trial.seq} no longer matches its own fingerprint. The record on your disk was not touched.`]
      : [h('span', { class: 'verify-bad' }, 'Not caught. '), 'That should not happen: please report it.']);
}

function byHand() {
  const windows = !(data && data.program) || /^[A-Za-z]:\\/.test(data.program);
  const program = data && data.program;
  return h('div', {},
    h('p', { style: 'font-size:13px;margin:0 0 6px' }, 'Or do it yourself, with a small separate program that needs neither AgentWarden nor its settings:'),
    h('ol', { style: 'margin:0;padding-left:20px;font-size:13px;display:grid;gap:6px' },
      h('li', {}, h('a', { href: '/api/audit/export', download: 'agentwarden-forensic.ndjson', 'data-fkey': 'ac-export' }, 'Export the record'), ' and make a copy of the file.'),
      h('li', {}, 'Open the copy in a text editor, change one character and save it.'),
      h('li', {}, program ? ['Check both files. It names the record you changed: ',
        h('code', { style: 'overflow-wrap:anywhere;display:block;margin-top:4px' }, `${windows ? '& ' : ''}${quote(program)} ${quote('the file')}`),
        windows ? h('span', { class: 'faint' }, ' That is for PowerShell. You can also drop the file onto the program in Explorer.') : null]
        : 'Check both files with warden-verify. It names the record you changed. (The program is not next to this installation of AgentWarden.)')),
    h('p', { class: 'faint', style: 'font-size:12px;margin:8px 0 0' }, 'An export holds everything AgentWarden recorded, such as commands and file names. Keep it to yourself.'));
}

// The card, or null when there is nothing to decide. opts.always: Settings shows it always.
function cardEl(opts) {
  const v = data && data.verdict;
  const always = !!(opts && opts.always);
  // What cannot be known once and for all (no key) goes away with "Mark as seen".
  const found = v && (v.state === 'mismatch' || v.state === 'unclear') && !data.known;
  const alarming = found && (v.key || !data.seen);
  if (!always && !alarming) return null;
  const checking = data && data.phase === 'checking';
  const source = (data && data.source) || "the system's own log";
  const body = [];
  if (always) body.push(h('p', { class: 'muted', style: 'font-size:13px' },
    `While it runs, AgentWarden writes a fingerprint of its activity record into ${source}, outside its own folder. At every start it reads them back and compares, so a record that somebody changed, shortened or replaced in the meantime is noticed.`));
  if (failed && !data) body.push(h('div', { class: 'callout bad' }, `Couldn't load this: ${failed}`));
  else if (!data) body.push(h('p', { class: 'muted' }, 'Loading…'));
  else {
    if (data.error) body.push(h('div', { class: 'callout bad' }, String(data.error)));
    if (checking) body.push(h('p', { class: 'muted', role: 'status' }, v ? 'Checking the record again…' : 'Checking the record…'));
    if (v) body.push(result(v, data.known));
    else if (!checking && !data.error) body.push(h('p', { class: 'muted' }, 'Not checked yet.'));
    if (v && data.finished && !checking) body.push(h('p', { class: 'faint', style: 'font-size:12px;margin:6px 0 0', title: fmtDateTime(data.finished) }, `Checked ${fmtAgo(data.finished)}: ${count(v.records, 'record', 'records')}, ${count(v.matched, 'matching fingerprint', 'matching fingerprints')}.`));
  }
  body.push(h('div', { class: 'row', style: 'margin-top:10px;gap:8px;flex-wrap:wrap' },
    found && v.key ? h('button', { type: 'button', class: 'btn btn-primary', 'data-fkey': 'ac-known', onclick: () => iKnow(v) }, 'I know about this') : null,
    found ? h('a', { class: 'btn', href: '/api/audit/export', download: 'agentwarden-forensic.ndjson', 'data-fkey': 'ac-keep' }, icon('download'), 'Export the record') : null,
    h('button', { type: 'button', class: 'btn', 'data-fkey': 'ac-check', disabled: !data || checking, onclick: checkNow }, icon('refresh'), 'Check now')));
  if (v && Array.isArray(v.notes) && v.notes.length) {
    const list = h('ul', { style: 'margin:0;padding-left:20px;font-size:13px;display:grid;gap:4px;overflow-wrap:anywhere' }, v.notes.map(n => h('li', {}, String(n))));
    body.push(fold('notes', 'What was compared', list));
  }
  if (always) {
    body.push(fold('try', 'Try it: change one character',
      h('p', { style: 'font-size:13px;margin:0' }, 'Every record carries a fingerprint of its own content and of the record before it. Change a single character and it no longer fits.'),
      h('div', {}, h('button', { type: 'button', class: 'btn', 'data-fkey': 'ac-try', disabled: !data, onclick: tryIt }, 'Show me')),
      trialResult(), byHand()));
    body.push(h('p', { class: 'faint', style: 'font-size:12px;margin-top:12px' },
      `What this shows: the record still matches the fingerprints AgentWarden wrote. What it does not show: that the record is complete, or anything from before the oldest fingerprint, because ${source} drops old entries when it is full. Any program on this PC can write entries there too, so a false alarm is possible, and so many entries that the older fingerprints are dropped.`));
  }
  return card('The record checks itself', 'shield', null, ...body);
}

AW.auditcheck = { card: cardEl, reload: load };

// Settings: one card at the end of the page.
const sys = AW.VIEWS.system;
if (sys) {
  const mount = sys.mount, update = sys.update;
  sys.mount = function (el, sb) {
    mount.call(this, el, sb);
    el.append(h('div', { class: 'section', 'data-slot': 'auditcheck' }));
    load();
  };
  sys.update = function (el, sb) {
    if (update) update.call(this, el, sb);
    AW.slot(el, 'auditcheck', cardEl({ always: true }));
  };
}
AW.hooks.events.push(e => { if (e && e.category === 'auditcheck') load(); });
AW.hooks.ready.push(load);
if (AW.S.view === 'system') AW.remount();
})();
