// AgentWarden dashboard: automatic updates. Extends the dashboard only through window.AW.
// AW.update.card(), shown in Settings: the version, what is going on in one sentence, the choice
// of how updates are handled, "Check now", and what was refused and why. AW.update.notice(): the
// rows about it on the Protection page.
// Every element is built with AW.h (no innerHTML): reasons for a refusal contain text
// from the refused release.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, icon, card, slot, slotDiv, when, fmtAgo, fmtAt } = AW;

// The last answer of GET /api/update. `busy`: the button the user just pressed.
const st = { data: null, at: 0, loading: false, error: null, busy: null };
// While something is happening the card follows it closely; otherwise it asks rarely.
const MOVING = ['available', 'downloading', 'ready', 'installing'];

async function load(force) {
  if (st.loading || AW.S.unauth || AW.S.online === false) return;
  const every = st.data && MOVING.includes(st.data.state) ? 2000 : 15000;
  if (!force && st.at && Date.now() - st.at < every) return;
  st.loading = true;
  try {
    st.data = await api('GET', '/api/update');
    st.error = null;
  } catch (err) {
    st.error = err.message || String(err);
  } finally {
    st.loading = false;
    st.at = Date.now();
    setTimeout(AW.updateMounted, 0); // never re-render (and maybe load again) in the same task
  }
}

// Runs one of the card's actions and shows the state the service answers with.
async function run(name, what, fn, okMsg) {
  if (st.busy) return;
  st.busy = name;
  AW.updateMounted();
  const r = await act(what, fn, okMsg);
  st.busy = null;
  if (r && typeof r === 'object') { st.data = r; st.at = Date.now(); }
  AW.updateMounted();
  // An install ends with a restart of the service: keep looking until it is back.
  setTimeout(() => load(true), 1500);
}

const setMode = mode => run('mode', 'change the update setting', () => api('PUT', '/api/update/config', { mode }),
  { auto: 'Updates install by themselves', notify: 'AgentWarden asks before installing an update', off: 'Automatic updates are off' }[mode]);
const checkNow = () => run('check', 'look for updates', () => api('POST', '/api/update/check'));
const install = () => run('install', 'install the update', () => api('POST', '/api/update/install'));

// state => [label, badge class, icon]. The words carry the meaning; colour only supports them.
const STATE = {
  up_to_date: ['Up to date', 'st-working', 'check'],
  available: ['New version available', 'st-partial', 'download'],
  downloading: ['Downloading', 'st-partial', 'download'],
  ready: ['Ready to install', 'st-partial', 'clock'],
  installing: ['Installing', 'st-partial', 'refresh'],
  failed: ['Update did not work', 'res-denied', 'alert'],
  off: ['Off', 'st-unsupported', 'power'],
  unsupported: ['Not available here', 'st-unsupported', 'x'],
};
const MODES = [
  ['auto', 'Install by itself', 'AgentWarden downloads a new version, checks that it really comes from its publisher, and installs it when nothing is running.'],
  ['notify', 'Ask me first', 'AgentWarden tells you here when there is a new version. It is downloaded and installed when you click.'],
  ['off', 'Off', 'AgentWarden does not look for new versions. You will not get security fixes until you turn this back on.'],
];

function modeChoice(d) {
  const help = MODES.find(m => m[0] === d.mode);
  return h('fieldset', { class: 'section', style: 'border:0;padding:0;margin-left:0;margin-right:0' },
    h('legend', { style: 'font-size:13px;font-weight:560;padding:0;margin-bottom:5px' }, 'New versions'),
    h('div', { class: 'seg', role: 'radiogroup' }, MODES.map(([v, label]) => h('label', {},
      h('input', { type: 'radio', name: 'update-mode', value: v, checked: d.mode === v, disabled: st.busy === 'mode', 'data-fkey': 'update-mode-' + v, onchange: () => setMode(v) }),
      h('span', {}, label)))),
    h('p', { class: 'muted', style: 'font-size:13px;margin:6px 0 0' }, help ? help[2] : ''));
}

function refusedNote(r) {
  if (!r) return null;
  return h('div', { class: 'callout bad section', role: 'note' },
    h('b', {}, 'An update was refused'), r.at ? h('span', { class: 'muted' }, ' ', when(r.at, fmtAt)) : null,
    h('div', {}, 'AgentWarden did not install ', r.version ? 'version ' + r.version : 'a release it was offered', ' because ', String(r.reason || 'it failed the safety checks'), '.'),
    h('div', { class: 'muted', style: 'margin-top:4px' }, 'Nothing was changed. AgentWarden only installs updates that are signed by its publisher and arrive complete and unchanged. The details are in the activity record.'));
}

function body(d) {
  // "Up to date" is only said once AgentWarden has reached the update server.
  const s = d.state === 'up_to_date' && !d.checked ? ['Not checked yet', 'st-unsupported', 'clock'] : STATE[d.state] || STATE.unsupported;
  const works = d.state !== 'unsupported';
  // Only ever a link to the project's own release page (or the test server in test mode).
  const notes = d.notes_url && (/^https:\/\/github\.com\//.test(d.notes_url) || d.test_source) ? String(d.notes_url) : null;
  // The service says whether installing can do something (not for a version that needs a new setup run).
  const canInstall = works && d.can_install === true;
  return [
    h('p', { style: 'margin:0 0 8px' }, h('span', { class: 'badge ' + s[1] }, icon(s[2]), s[0])),
    h('p', { style: 'margin:0 0 8px' }, String(d.message || '').replace(/^Updates: (.)/, (_, c) => c.toUpperCase())), // the card's title says it already
    d.error ? h('div', { class: 'callout warn', role: 'note' }, String(d.error)) : null,
    h('dl', { class: 'kv' },
      h('dt', {}, 'This version'), h('dd', {}, String(d.current || '—')),
      d.latest ? [h('dt', {}, 'Newest version'), h('dd', {}, String(d.latest), notes ? [' · ', h('a', { href: notes, target: '_blank', rel: 'noopener noreferrer' }, 'What is new')] : null)] : null,
      works && d.mode !== 'off' ? [h('dt', {}, 'Last looked'), h('dd', {}, d.checked ? when(d.checked, fmtAgo) : 'Not yet')] : null),
    d.test_source ? h('div', { class: 'callout warn section', role: 'note' }, 'Test mode: this copy takes updates from a test server on this PC, not from AgentWarden\'s publisher.') : null,
    works ? h('div', { class: 'row section' },
      canInstall ? h('button', { type: 'button', class: 'btn btn-primary', 'data-fkey': 'update-install', disabled: !!st.busy, onclick: install },
        icon('download'), d.state === 'failed' ? 'Try again' : d.state === 'ready' ? 'Install now' : 'Download and install') : null,
      d.mode !== 'off' ? h('button', { type: 'button', class: 'btn', 'data-fkey': 'update-check', disabled: !!st.busy || d.state === 'installing' || d.state === 'downloading', onclick: checkNow },
        icon('refresh'), st.busy === 'check' ? 'Looking…' : 'Check now') : null) : null,
    canInstall && d.state !== 'failed' ? h('p', { class: 'muted', style: 'font-size:13px;margin:6px 0 0' }, 'Installing restarts AgentWarden for a few seconds. It only happens when nothing is going on: no sandbox or security test is running, no question is waiting for you, and the AI tools that AgentWarden guards have been quiet for a few minutes. This page stays signed in.') : null,
    works ? modeChoice(d) : null,
    refusedNote(d.refused),
  ];
}

// The update card. Safe to call on every render: it starts loading by itself.
function updateCard() {
  load(false);
  return card('Updates', 'download', null,
    st.data ? body(st.data)
      : st.error ? h('p', { class: 'muted' }, 'Could not load the update status: ' + st.error)
        : h('p', { class: 'muted' }, 'Loading…'));
}

// For the Protection page: rows only while there is something to decide or to know (a new version,
// an update under way, one that failed, or a refusal in the last week). Null otherwise: the service
// keeps a refusal until the next install, and Settings still shows it. An update that installs by
// itself needs no decision while it is on its way, unless it waits for something.
const RECENT_MS = 7 * 24 * 3600 * 1000;
const NEWS = {
  available: d => (d.latest ? `Version ${d.latest} is available` : 'A new version is available'), downloading: () => 'An update is being downloaded',
  ready: () => 'An update is ready to install', installing: () => 'An update is being installed', failed: () => 'The update did not work',
};
function notice() {
  load(false);
  const d = st.data;
  if (!d) return null;
  const onItsWay = d.mode === 'auto' && (['available', 'downloading'].includes(d.state) || (d.state === 'ready' && !d.waiting_for));
  const news = NEWS[d.state] && !onItsWay ? NEWS[d.state](d) : null;
  const refusedLately = d.refused && !(Date.now() - new Date(d.refused.at) > RECENT_MS);
  if (!news && !refusedLately) return null;
  const message = String(d.message || ''), rest = message.startsWith(news + '.') ? message.slice(news.length + 1).trim() : message; // the title said that much
  const more = { id: 'update-open', label: 'Open Settings', onclick: () => AW.goSettings('update') };
  const can = d.can_install === true;
  return [
    news ? { id: 'news', title: news, text: [rest, d.error, can ? 'Installing restarts AgentWarden for a few seconds.' : ''].filter(Boolean).join(' '),
      buttons: [can ? { id: 'update-install', label: d.state === 'failed' ? 'Try again' : d.state === 'ready' ? 'Install now' : 'Download and install', icon: 'download', disabled: !!st.busy, onclick: install } : null, more].filter(Boolean) } : null,
    refusedLately ? { id: 'refused', title: 'An update was refused', text: `AgentWarden did not install ${d.refused.version ? 'version ' + d.refused.version : 'a release it was offered'} because ${String(d.refused.reason || 'it failed the safety checks')}. Nothing was changed.`, buttons: [NEWS[d.state] ? null : more].filter(Boolean) } : null,
  ].filter(Boolean);
}

AW.update = { card: updateCard, notice };

// Live events: follow an update as it happens instead of waiting for the next poll.
AW.hooks.events.push(e => { if (e && e.category === 'update') load(true); });

// Settings: the first card of "This installation".
const system = AW.VIEWS.system;
if (system) {
  const { mount, update } = system;
  system.mount = (el, ...rest) => {
    mount.call(system, el, ...rest);
    if (!(AW.settingsSlot && AW.settingsSlot('installation', 'update', 10))) el.append(slotDiv('update', { class: 'section' }));
  };
  system.update = (el, ...rest) => { update.call(system, el, ...rest); slot(el, 'update', updateCard()); };
}
})();
