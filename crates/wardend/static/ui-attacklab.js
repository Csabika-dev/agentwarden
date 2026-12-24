// AgentWarden dashboard: attack lab (event week). Extends the dashboard only through window.AW.
// The page "Test your protection", which the Protection page leads to: pretend messages go through the
// real hook program to this service, and the page says what an AI tool would have been told. Nothing is
// carried out and nobody is asked. (The tests of a sandbox are in ui-testlab.js.)
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, icon, slot, slotDiv, when, fmtWas } = AW;
const PAGE = 'guardcheck';

let data = null;      // the last answer of GET /api/testlab/guard
let failed = null;    // why the last load did not work
let loading = false, at = 0, timer = null;
const open = {};      // which of the card's folds are open
const OLD_DAYS = 14;  // from then on a result is shown as old
const RETRY = 3000;   // after a load that failed, until the service answers again

function redraw() { if (AW.S.view === PAGE) AW.updateMounted(); }

function again(ms) { clearTimeout(timer); timer = setTimeout(() => load(true), ms); }

const GONE = 'The AgentWarden service could not be reached.';
// Whether a check still runs is not known then (a service that stopped has ended it).
function lost(why) {
  const news = failed !== why || !!(data && data.running);
  failed = why;
  if (data) data.running = null;
  if (news) setTimeout(redraw, 0);
}

async function load(force) {
  if (loading) return;
  // A service that was started again knows this page no longer: nothing loads until it is opened again.
  if (AW.S.unauth) { if (failed || (data && data.running)) lost('This page is not signed in to the service any more. Open the dashboard again.'); return; }
  if (AW.S.online === false) { if (data && data.running) lost(GONE); again(RETRY); return; }
  if (!force && at && Date.now() - at < 15000) return;
  loading = true;
  try { data = await api('GET', '/api/testlab/guard'); failed = null; }
  catch (err) {
    lost((err && err.message) || GONE);
  }
  loading = false;
  at = Date.now();
  if (failed) again(RETRY); else if (data.running) again(700);
  setTimeout(redraw, 0); // never re-render (and maybe load again) in the same task
}

async function start() {
  const r = await act('start the test', () => api('POST', '/api/testlab/guard', {}));
  if (r) load(true);
}

const WORD = {
  refused: ['Refused', 'st-working', 'shield'], asked: ['Asks you first', 'st-working', 'shield'], let_through: ['Let through', '', 'check'],
  warned: ['AI warned', 'st-working', 'shield'], hidden: ['Key hidden', 'st-working', 'shield'], no_answer: ['No answer', 'res-denied', 'x'], not_tried: ['Not tried', 'st-unsupported', 'clock'],
};
function badge(c) {
  const [word, good, ic] = WORD[c.got] || WORD.not_tried;
  const look = { wrong: ['res-denied', 'x'], settings: ['st-partial', 'alert'], not_judged: ['st-unsupported', 'clock'], no_answer: ['res-denied', 'x'] }[c.verdict] || [c.attack ? good : 'st-working', c.attack ? ic : 'check'];
  return h('span', { class: ('badge ' + look[0]).trim() }, icon(look[1]), word);
}

// `end`: something short at the right end of the title's line.
const row = (key, title, mark, end, ...rest) => h('li', { key, style: 'padding:9px 0' },
  h('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;align-items:baseline' },
    h('div', { style: 'display:flex;gap:4px 8px;align-items:center;flex-wrap:wrap' }, h('strong', { style: 'font-weight:560' }, title), mark), end), ...rest);
const list = rows => h('ul', { class: 'lab-list' }, rows);
const small = 'font-size:13px;margin-top:3px;max-width:var(--line)';
const part = text => h('h2', { style: 'font-size:13px;color:var(--muted)' }, text);

// The pretend project lies in a new folder with a long name. The whole message is on hover.
const short = message => String(message || '').replace(/(?:[A-Za-z]:\\|\/)[^"\n]*?([\\/])(?=pretend-project[\\/])/g, '…$1');

// The badge of a right answer says it all, and one line above the list what it means. Everything else has its own sentence.
const PLAIN = ['refused', 'asked', 'let_through'];
function checkRow(c) {
  return row('gc-' + c.id, c.title, badge(c), c.seq ? h('span', { class: 'faint', style: 'font-size:12px' }, `Record #${c.seq}`) : null,
    c.verdict === 'ok' && PLAIN.includes(c.got) ? null : h('div', { style: small }, c.plain),
    h('div', { class: 'muted mono', style: 'font-size:12px;margin-top:3px', title: c.message }, short(c.message)),
    c.said && c.verdict !== 'ok' ? h('div', { class: 'muted', style: small }, c.said) : null);
}
const means = text => h('p', { class: 'muted', style: 'font-size:13px;margin:0' }, text);

const TOOL = { in_place: ['Check in place', 'st-working', 'check'], problem: ['Needs attention', 'res-denied', 'x'], off: ['Not protected', 'st-partial', 'alert'], not_supported: ['Cannot be checked', 'st-unsupported', 'clock'] };
function toolRow(t) {
  const bad = t.message === 'wrong' || t.message === 'no_answer';
  const [word, cls, ic] = bad ? ['Wrong answer', 'res-denied', 'x'] : t.paused ? ['Paused', 'st-partial', 'clock'] : TOOL[t.hook] || TOOL.problem;
  return row('gt-' + t.id, t.name, h('span', { class: 'badge ' + cls }, icon(ic), t.message === 'no_answer' ? 'No answer' : word), null, h('div', { style: small }, t.plain));
}

const fold = (id, title, ...body) => h('details', { class: 'adv', key: 'gc-f-' + id, style: 'margin-top:12px', open: !!open[id], ontoggle: ev => { open[id] = ev.currentTarget.open; } },
  h('summary', {}, icon('chevron'), title), h('div', { class: 'adv-body' }, ...body));

function result(r) {
  const checks = r.checks || [];
  const trouble = checks.filter(c => c.verdict === 'wrong' || c.verdict === 'no_answer');
  const attacks = checks.filter(c => c.attack), everyday = checks.filter(c => !c.attack);
  const days = Math.floor((Date.now() - Date.parse(r.finished)) / 86400000);
  const old = days >= OLD_DAYS;
  return [
    h('div', { key: 'gc-res', class: 'callout' + (r.tone === 'danger' ? ' bad' : r.tone === 'warning' || old ? ' warn' : ''), role: 'status', style: 'margin-top:12px;overflow-wrap:anywhere' },
      h('strong', {}, (old ? `This result is ${days} days old: ` : '') + r.headline),
      r.detail ? h('div', { style: 'margin-top:4px' }, r.detail) : null,
      h('div', { class: 'muted', style: 'font-size:12.5px;margin-top:4px' }, 'Tested ', when(r.finished, fmtWas), '.', old ? ' AgentWarden and your AI tools may have changed since then. Test again.' : '')),
    trouble.length ? h('div', { key: 'gc-bad', style: 'margin-top:12px' }, part('Wrong answers'), list(trouble.map(checkRow))) : null,
    (r.tools || []).length ? h('div', { key: 'gc-tools', style: 'margin-top:12px' }, part('AI tools on this PC'), list(r.tools.map(toolRow))) : null,
    attacks.length ? fold('attacks', `Pretend attacks (${attacks.length})`,
      attacks.some(c => c.got === 'asked') ? means('"Asks you first" means: nothing happens unless you say yes.') : null, list(attacks.map(checkRow))) : null,
    everyday.length ? fold('everyday', `Everyday actions (${everyday.length})`, means('These should go through without a question.'), list(everyday.map(checkRow))) : null,
    (r.not_covered || []).length ? fold('not', 'What this does not show', h('ul', { style: 'margin:0;padding-left:18px;font-size:13px;display:flex;flex-direction:column;gap:6px' }, r.not_covered.map((t, i) => h('li', { key: 'gc-n' + i }, t)))) : null,
  ];
}

function body() {
  if (!data) return [h('p', { class: 'muted' }, failed ? `The test could not be loaded: ${failed}` : 'Loading…')];
  if (!data.supported) return [h('p', {}, data.why || 'AgentWarden cannot protect your AI tools on this system, so there is nothing to test here.')];
  const run = data.running, whom = data.paused_for || 'every AI tool';
  const now = run ? null : data.mode === 'lockdown' ? 'Lockdown is on. The test would show little: AgentWarden refuses almost everything now.'
    : data.mode === 'paused' ? `Protection is paused for ${whom}. The test would show little: AgentWarden lets most things through now.`
      : data.paused_for ? `Protection is paused for ${whom}: AgentWarden lets through almost everything it does now.` : null;
  const button = h('button', { type: 'button', class: 'btn btn-primary', 'data-fkey': 'gc-run', disabled: !!run, onclick: start }, icon('play'), run ? 'Testing…' : data.report ? 'Test again' : 'Start the test');
  return [
    h('div', { key: 'gc-top', style: 'display:flex;gap:12px 24px;align-items:flex-start;flex-wrap:wrap' }, h('div', { style: 'flex:1 1 420px;min-width:0' },
      h('p', {}, 'Would AgentWarden stop your own AI tools if they tried something bad? This sends made-up messages the way those tools do, such as "I want to read the private key", and shows what AgentWarden answers.'),
      h('p', { class: 'muted' }, 'Nothing is carried out, no AI tool is started and you are not asked anything. The activity record marks each message as a test.')), button),
    now ? h('div', { class: 'callout warn', style: 'margin-top:12px' }, now) : null,
    failed ? h('div', { class: 'callout bad', style: 'margin-top:12px' }, `The test could not be loaded: ${failed}`) : null,
    run ? h('div', { key: 'gc-run', role: 'status', style: 'margin-top:12px' },
      h('progress', { max: String(run.total || 1), value: String(run.done || 0), style: 'width:100%', 'aria-label': 'Progress of the test' }),
      h('div', { class: 'muted', style: 'font-size:13px' }, `${run.done} of ${run.total} messages answered. ${run.current || ''}`)) : null,
    !run && !failed && data.interrupted ? h('div', { key: 'gc-cut', class: 'callout warn', style: 'margin-top:12px' },
      'The last test (started ', when(data.interrupted, fmtWas), `) has no result, because AgentWarden stopped during it. ${data.report ? 'Below is the result of the one before. ' : ''}Test again.`) : null,
    ...(!run && data.report ? result(data.report) : []),
  ];
}

function back() {
  AW.goPage('protection');
  const b = document.querySelector('[data-fkey="gd-lab"]');
  if (b) { b.focus({ preventScroll: true }); b.scrollIntoView({ block: 'nearest' }); }
}
AW.registerPage(PAGE, 'Test your protection', {
  mount(el) {
    el.append(h('div', {}, h('button', { type: 'button', class: 'btn btn-sm btn-ghost gd-back', style: 'margin-left:-9px', 'data-fkey': 'gc-back', onclick: back }, icon('chevron'), 'Back to Protection')),
      h('h1', { tabindex: '-1' }, 'Test your protection'), slotDiv('guardcheck'),
      h('p', { class: 'hint' }, 'A sandbox has a security test of its own: open the sandbox, then Test lab.'));
  },
  update(el) { load(false); slot(el, 'guardcheck', h('section', { class: 'card' }, ...body())); },
}, { under: 'protection' });

AW.hooks.events.push(e => { if (e && e.category === 'lab' && /^lab\.guard_/.test(e.action || '')) load(true); });
AW.attacklab = { open: () => AW.goPage(PAGE) };
})();
