// AgentWarden dashboard: the record checks itself (event week, part H). Extends the dashboard
// only through window.AW. One card in Settings: what the last check found, a check on request,
// and "Try it". While there is a finding the person has not dealt with, the Protection page has
// a row about it (AW.auditcheck.notice()).
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, card, icon, confirmDialog, when, fmtAt, fmtWas } = AW;
const fold = AW.fold || ((key, label, ...kids) => h('details', {}, h('summary', {}, label), ...kids));

let data = null;      // the last answer of GET /api/auditcheck
let failed = null;    // why the last load did not work
let trial = null;     // the last answer of GET /api/auditcheck/try
let loading = false, again = false, timer = null;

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
    title: 'You know about this?',
    confirm: 'I know about this',
    body: [String(v.sentence || ''), 'AgentWarden stops raising an alarm about it, but goes on saying here what is wrong. If the record changes again, it raises a new alarm.',
      `Your answer is written into the record, and its fingerprint into ${(data && data.source) || "the system's own log"}. Where that log cannot be read back, the answer holds until the next start.`],
  });
  if (!yes) return;
  const r = await act('save this', () => api('POST', '/api/auditcheck/known', { key: v.key }), 'Noted. Another change raises a new alarm');
  // The service looks again, for what there is to say apart from that.
  if (r) { data = r; clearTimeout(timer); timer = setTimeout(load, 300); }
  redraw();
}

async function tryIt() {
  const r = await act('try this', () => api('GET', '/api/auditcheck/try'));
  if (r) { trial = r; redraw(); }
}

const count = (n, one, many) => `${Number(n || 0).toLocaleString()} ${Number(n) === 1 ? one : many}`;

const LOOK = {
  intact: ['', 'verify-ok', 'Unchanged'],
  new: ['', '', ''], // its sentence says already that the record is new
  unconfirmed: ['warn', 'tone-warning', 'Not confirmed'],
  unclear: ['warn', 'tone-warning', 'Have a look'],
  mismatch: ['bad', 'verify-bad', 'Changed'],
};

/** Something is wrong with the record that was not there at this check: the row at the top says so, and Activity says what. */
const since = v => v.state === 'intact' && ((AW.S.status && AW.S.status.audit) || {}).state === 'changed';

/** Entries are missing. A power cut does that too, so it is not called a change. */
const missing = v => !!v && v.state === 'mismatch' && /^cut/.test(String(v.kind));

/** Somebody took the record's file away while AgentWarden ran, and AgentWarden wrote it again: no entry is missing. */
const putBack = v => !!v && v.state === 'mismatch' && v.kind === 'put_back';

/** What happened to the record at some time and the person knows about. It is no alarm any more, and still true. */
const past = v => (v && Array.isArray(v.past) ? v.past : []);

function result(v, known) {
  const [box, cls, word] = since(v) ? ['bad', 'verify-bad', 'Not any more']
    : missing(v) ? ['bad', 'verify-bad', 'Not complete']
    : putBack(v) ? ['bad', 'verify-bad', 'Have a look']
    : v.state === 'intact' && past(v).length ? ['', '', ''] // its sentence says already that this is not all
    : LOOK[v.state] || LOOK.unconfirmed;
  const said = at => ['You said ', at ? [when(at, fmtAt), ' '] : null, 'that you know about this. If that was not you, export the record and keep the file.'];
  return h('div', { class: ('callout ' + box).trim(), role: 'status', style: 'overflow-wrap:anywhere' },
    word ? h('span', { class: cls, style: 'font-weight:600' }, word + ': ') : null,
    since(v) ? 'The record was unchanged at this check, but something is wrong with it now. Activity says what.' : String(v.sentence || ''),
    known ? h('div', { class: 'muted', style: 'margin-top:4px' }, said(v.known)) : null,
    since(v) ? null : past(v).map(p => h('div', { class: 'muted', style: 'margin-top:8px' }, String(p.sentence), ' ', said(p.known))));
}

const quote = s => '"' + String(s).replace(/"/g, '') + '"';
function trialResult() {
  if (!trial) return null;
  if (!trial.intact_before) return h('div', { class: 'callout warn' }, 'This part of the record does not fit together even without a change, so a trial on it shows nothing. Use "Check now".');
  return h('div', { class: 'callout' + (trial.caught ? '' : ' bad'), role: 'status', style: 'overflow-wrap:anywhere' },
    `AgentWarden copied the newest ${count(trial.records, 'entry', 'entries')} into memory and changed one digit in the time of entry #${trial.seq}:`,
    h('div', { class: 'mono', style: 'margin:6px 0' }, String(trial.before), h('br', {}), String(trial.after)),
    trial.caught
      ? [h('span', { class: 'verify-ok' }, 'Caught: '), `entry #${trial.seq} no longer matches its own fingerprint. The record on your disk was not touched.`]
      : [h('span', { class: 'verify-bad' }, 'Not caught. '), 'That should not happen: please report it.']);
}

function byHand() {
  const windows = !(data && data.program) || /^[A-Za-z]:\\/.test(data.program);
  const program = data && data.program;
  return h('div', {},
    h('p', { style: 'margin:0 0 6px' }, 'Or do it yourself, with a small separate program that needs neither AgentWarden nor its settings:'),
    h('ol', { style: 'margin:0;padding-left:20px;display:grid;gap:6px' },
      h('li', {}, h('a', { href: '/api/audit/export', download: 'agentwarden-record.ndjson', 'data-fkey': 'ac-export' }, 'Export the record'), ' and make a copy of the file.'),
      h('li', {}, 'Open the copy in a text editor, change one character and save it.'),
      h('li', {}, program ? ['Check both files. The program names the entry you changed: ',
        h('code', { style: 'overflow-wrap:anywhere;display:block;margin-top:4px' }, `${windows ? '& ' : ''}${quote(program)} ${quote('the file')}`),
        windows ? h('span', { class: 'muted' }, ' That is for PowerShell. You can also drop the file onto the program in Explorer.') : null]
        : 'Check both files with warden-verify. It names the entry you changed. (The program is not next to this installation of AgentWarden.)')),
    h('p', { class: 'muted', style: 'margin:8px 0 0' }, 'An export holds everything AgentWarden recorded, such as commands and file names. Keep it to yourself.'));
}

function cardEl() {
  const v = data && data.verdict;
  const found = v && (v.state === 'mismatch' || v.state === 'unclear') && !data.known;
  const checking = data && data.phase === 'checking';
  const source = (data && data.source) || "the system's own log";
  const body = [h('p', { class: 'muted' },
    `AgentWarden keeps fingerprints of its record in ${source}. At every start it compares them, to notice a record that somebody changed, shortened or replaced.`)];
  if (failed && !data) body.push(h('div', { class: 'callout bad' }, `Couldn't load this: ${failed}`));
  else if (!data) body.push(h('p', { class: 'muted' }, 'Loading…'));
  else {
    if (data.error) body.push(h('div', { class: 'callout bad' }, String(data.error)));
    if (checking) body.push(h('p', { class: 'muted', role: 'status' }, v ? 'Checking the record again…' : 'Checking the record…'));
    if (v) body.push(result(v, data.known));
    else if (!checking && !data.error) body.push(h('p', { class: 'muted' }, 'Not checked yet.'));
    if (v && data.finished && !checking) body.push(h('p', { class: 'muted', style: 'font-size:13px;margin:6px 0 0' }, 'Checked ', when(data.finished, fmtWas), `: ${count(v.records, 'entry', 'entries')}, ${count(v.matched, 'matching fingerprint', 'matching fingerprints')}.`));
  }
  body.push(h('div', { class: 'row', style: 'margin:12px 0 8px' },
    found && v.key ? h('button', { type: 'button', class: 'btn btn-primary', 'data-fkey': 'ac-known', onclick: () => iKnow(v) }, 'I know about this') : null,
    found ? h('a', { class: 'btn', href: '/api/audit/export', download: 'agentwarden-record.ndjson', 'data-fkey': 'ac-keep' }, icon('download'), 'Export the record') : null,
    h('button', { type: 'button', class: 'btn', 'data-fkey': 'ac-check', disabled: !data || checking, onclick: checkNow }, icon('refresh'), 'Check now')));
  if (v && Array.isArray(v.notes) && v.notes.length) {
    body.push(fold('ac-notes', 'What was compared', h('ul', { style: 'margin:0;padding-left:20px;display:grid;gap:4px;overflow-wrap:anywhere' }, v.notes.map(n => h('li', {}, String(n))))));
  }
  body.push(fold('ac-try', 'Try it: change one character', h('div', { class: 'stack' },
    h('p', { style: 'margin:0' }, 'Every entry carries a fingerprint of its own content and of the entry before it. Change a single character and it no longer fits.'),
    h('div', {}, h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ac-try', disabled: !data, onclick: tryIt }, 'Show me')),
    trialResult(), byHand())));
  body.push(fold('ac-limits', 'What this cannot show', h('p', {},
    `It does not prove that the record is complete. It says nothing about the time before the oldest fingerprint: ${source} drops old entries when it is full. Any program on this PC can write there too. That can cause a false alarm, or push old fingerprints out.`)));
  return card('The record checks itself', 'shield', null, ...body);
}

/** A row for "Needs your decision" on the Protection page. What cannot be known once and for all (no key) goes away with "Mark as seen". */
function notice() {
  const v = data && data.verdict;
  if (!v || !['mismatch', 'unclear'].includes(v.state) || data.known || (!v.key && data.seen)) return null;
  const title = missing(v) ? 'Entries of the activity record are missing' : putBack(v) ? 'The file of the activity record was taken away'
    : v.state === 'mismatch' ? 'The activity record was changed' : 'The activity record needs a look';
  return { id: 'record', title, text: String(v.sentence || ''),
    buttons: [{ id: 'keep', label: 'Export the record', icon: 'download', href: '/api/audit/export', download: 'agentwarden-record.ndjson' },
      { id: 'check', label: 'Check now', icon: 'refresh', disabled: data.phase === 'checking', onclick: checkNow },
      v.key ? { id: 'known', label: 'I know about this', onclick: () => iKnow(v) } : null].filter(Boolean) };
}

/** The sentence of the last comparison when its result was this one ('mismatch', 'unclear', 'unconfirmed'), else ''. */
const said = state => (data && data.verdict && data.verdict.state === state ? String(data.verdict.sentence || '') : '');
/** The same when it was about missing entries. */
const gone = () => (data && missing(data.verdict) ? said('mismatch') : '');
/** The same when it was about a file that was taken away. */
const away = () => (data && putBack(data.verdict) ? said('mismatch') : '');
/** The sentences about what the person knows about: a gap that a fingerprint still shows, and those that only the record tells. */
const known = () => [data && data.known ? gone() : '', ...past(data && data.verdict).map(p => String(p.sentence))].filter(Boolean);

AW.auditcheck = { notice, said, gone, away, known, reload: load };

// Settings: the last card of "This installation".
const sys = AW.VIEWS.system;
if (sys) {
  const mount = sys.mount, update = sys.update;
  sys.mount = function (el, sb) {
    mount.call(this, el, sb);
    if (!(AW.settingsSlot && AW.settingsSlot('installation', 'auditcheck', 30))) el.append(h('div', { class: 'section', 'data-slot': 'auditcheck' }));
    load();
  };
  sys.update = function (el, sb) {
    if (update) update.call(this, el, sb);
    AW.slot(el, 'auditcheck', cardEl());
  };
}
AW.hooks.events.push(e => { if (e && e.category === 'auditcheck') load(); });
if (AW.S.sbLoaded) load(); else AW.hooks.ready.push(load); // on a busy PC this file can come after the first answers
if (AW.S.view === 'system') AW.remount();
})();
