// AgentWarden dashboard: netwatch (event week). Extends the dashboard only through window.AW.
// The Connections page: what each agent contacted. For a sandbox this is enforced by
// AgentWarden's proxy; for an AI tool outside a sandbox it is only seen, never filtered.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, icon, card } = AW;
const PAGE = 'connections', ROWS = 8;
const fold = AW.fold || ((key, label, ...kids) => h('details', {}, h('summary', {}, label), ...kids));
document.head.append(h('style', {}, `
.nw-at { display: flex; flex-wrap: wrap; gap: 0 16px; }
.nw-at > :first-child { flex: 0 1 320px; overflow-wrap: anywhere; } .nw-at > .muted { flex: 1 1 120px; min-width: 0; overflow-wrap: anywhere; }
.nw-note { margin-top: 4px; color: var(--muted); } .nw-note .badge { height: auto; min-height: 20px; }
.nw-part { margin-top: 16px; }
`));

// The last answer of GET /api/network/agents, or null before the first one.
let data = null;
let failed = false;
const all = new Set(); // the tools whose whole list the person asked for

// A short label for the badge and one sentence that explains it.
const FLAGS = {
  metadata: ['Cloud metadata address', 'It hands out the keys of a cloud account.'],
  link_local: ['Link-local address', 'It only exists on your own network cable or Wi-Fi.'],
  local_device: ['Home or company network', 'A device on your home or company network.'],
  own_port: ["AgentWarden's own port", 'AgentWarden itself: its checks go there.'],
  odd_address: ['Unusual spelling', 'Written in a way that programs read differently.'],
};
// The flags that matter most come first wherever there is room for only a few.
const weight = f => (f === 'metadata' ? 2 : f === 'own_port' ? 1 : 0);
const num = n => Number(n || 0).toLocaleString();
const plural = (n, one, many) => `${num(n)} ${Number(n) === 1 ? one : many}`;
const when = ts => h('span', { class: 'nowrap muted' }, AW.when(ts, AW.fmtAgo));
const noAnswer = x => x.count > 0 && x.unanswered >= x.count;

// A note sits under the address, in the first column, so it stays in view on a narrow
// screen instead of being a column far to the right. Words and a shape, never colour alone.
const note = (...kids) => h('div', { class: 'nw-note' }, kids);
function flagNote(f) {
  if (!f) return null;
  const [label, why] = FLAGS[f] || ['Stands out', ''];
  // Every check of a protected tool goes to AgentWarden: that is said, not marked.
  if (f === 'own_port') return note(why);
  return note(h('span', { class: 'badge sev sev-' + (weight(f) ? 'medium' : 'low') }, icon('alert'), label), ' ' + why);
}
/** An address with its port, as programs write it. */
const at = x => (x.port == null ? x.ip || '—' : `${String(x.ip || '').includes(':') ? `[${x.ip}]` : x.ip || '—'}:${x.port}`);
const firstCell = (text, beside, ...notes) => h('td', {}, h('div', { class: 'nw-at' }, typeof text === 'string' ? h('span', { class: 'mono' }, text) : text, beside ? h('span', { class: 'muted' }, beside) : null), notes);
/** Which site an address belongs to, as far as AgentWarden knows. It informs only: other sites can share the address. */
const site = x => x.looked_up || x.service;
const siteName = x => h('span', {}, h('span', { class: x.looked_up ? 'mono' : null }, site(x)), x.other_names ? h('span', { class: 'muted' }, ` and ${plural(x.other_names, 'other name', 'other names')}`) : null);

async function refresh() {
  try { data = await AW.api('GET', '/api/network/agents'); failed = false; } catch (_) { failed = true; }
  // The Protection page lists what stands out: it is drawn again too.
  if (AW.S.view === PAGE || AW.S.view === 'protection') AW.updateMounted();
}
// Every 5 s while the page is open; once a minute otherwise, for the row on the Protection page.
(function tick() { refresh().finally(() => setTimeout(tick, AW.S.view === PAGE ? 5000 : 60000)); })();

function table(heads, rows) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, heads.map(([label, cls]) => h('th', { class: cls || null }, label)))),
    h('tbody', {}, rows)));
}
const droppedLine = a => a.dropped ? h('p', { class: 'hint', style: 'margin-top:8px' }, `${plural(a.dropped, 'older entry was', 'older entries were')} dropped to keep this list at its newest 200. Entries with a warning are the last to go.`) : null;

function sandboxCard(a) {
  const rows = a.hosts.map(x => h('tr', {},
    firstCell((x.host || 'Other sites, not listed by name') + (x.port != null && x.port !== 443 ? ':' + x.port : ''), null,
      x.refused ? note(h('span', { class: 'badge sev sev-low' }, icon('lock'), 'Blocked'), ' ' + AW.trunc(x.reason || 'by the sandbox\'s network rules', 160)) : null),
    h('td', { class: 'num' }, num(x.count)),
    h('td', { class: 'num' + (x.refused ? ' verify-bad' : '') }, num(x.refused)),
    h('td', {}, when(x.last))));
  return card(a.name, 'sandbox', h('span', { class: 'badge status-running' }, icon('lock'), 'Enforced: sandbox'),
    h('p', { class: 'muted' }, `${plural(a.totals.connections, 'connection', 'connections')} allowed and ${num(a.totals.refused)} blocked by AgentWarden. A sandbox has no other way to reach the network.`
      + (a.gone ? ' This sandbox has been removed.' : '')),
    table([['Site'], ['Allowed', 'num'], ['Blocked', 'num'], ['Last']], rows),
    droppedLine(a));
}

function toolCard(a) {
  const said = a.hosts.filter(x => x.seen === 'announced'), watched = a.hosts.filter(x => x.seen === 'watched');
  // What stands out comes first and is never among the rows that are left out.
  const marked = x => x.flag && x.flag !== 'own_port', seen = [...watched.filter(marked), ...watched.filter(x => !marked(x))];
  const shown = all.has(a.id || a.name) ? seen : seen.slice(0, Math.max(ROWS, seen.filter(marked).length));
  const seenRows = shown.map(x => h('tr', {},
    firstCell(site(x) ? siteName(x) : at(x), (site(x) ? at(x) + ' · ' : '') + (x.program || 'an unknown program'), flagNote(x.flag),
      x.suspicious ? note('A site often used to pass data to strangers. Another site can share this address.') : null,
      x.unanswered ? note(noAnswer(x) ? 'A try only: nothing had answered when AgentWarden looked.' : `${plural(x.unanswered, 'time', 'times')} nothing had answered when AgentWarden looked.`) : null),
    h('td', { class: 'num' }, num(x.count)),
    h('td', {}, when(x.last))));
  const saidRows = said.map(x => h('tr', {},
    firstCell((x.host || x.ip || 'An address written in an unusual way') + (x.host && x.ip && x.host !== x.ip ? ` (${x.ip})` : ''), null,
      // x.asked counts the times AgentWarden flagged it, before the rules chose: a pause,
      // lockdown or an earlier yes decides without a question, so it is not "you were asked".
      x.asked ? note(h('span', { class: 'badge sev sev-medium' }, icon('approval'), `Flagged before it acted (${num(x.asked)}×)`)) : null,
      flagNote(x.flag)),
    h('td', { class: 'num' }, num(x.count)),
    h('td', {}, when(x.last))));
  return card(a.name, 'globe', h('span', { class: 'badge' }, icon('eye'), 'Seen only: runs outside a sandbox'),
    said.length ? h('div', {}, h('h3', { class: 'sub-title' }, 'Sites it named before acting'),
      h('p', { class: 'muted' }, 'Named by the tool itself in a web call or a command. This is where AgentWarden can ask you first.'),
      table([['Site'], ['Times', 'num'], ['Last']], saidRows)) : null,
    h('div', { class: said.length ? 'nw-part' : null }, h('h3', { class: 'sub-title' }, 'Connections seen'),
      h('p', { class: 'muted' }, 'Seen on this PC after they were made. AgentWarden did not filter or stop them, and misses most that last only a moment.'
        + (seen.some(x => !x.flag && !site(x)) ? ' A row with only an address means: AgentWarden does not know this address. That alone is no warning.' : '')),
      seen.length ? table([['Site or address'], ['Times', 'num'], ['Last']], seenRows)
        : h('p', {}, 'None seen so far. That does not mean there were none.'),
      seen.length > shown.length ? h('button', { type: 'button', class: 'btn btn-sm', style: 'margin-top:8px', 'data-fkey': 'nw-all-' + a.name, onclick: () => { all.add(a.id || a.name); AW.updateMounted(); } }, `Show all ${num(seen.length)}`) : null),
    droppedLine(a));
}

function limitsCard() {
  const li = t => h('li', {}, t);
  return fold('netwatch-limits', 'What this page can and cannot tell you',
    h('ul', { class: 'plain muted' },
      li('Sandbox: every connection goes through AgentWarden, which allows or blocks it. Nothing gets past that. The list holds the newest 200 sites of each sandbox, from the time AgentWarden has been recording.'),
      li('AI tools outside a sandbox: AgentWarden looks at this PC\'s list of open connections every few seconds. It sees them; it does not filter them. A connection that opens and closes in between is missed, and most quick requests are that short. So an empty list here does not mean that nothing happened.'),
      li('What protects you from the cloud metadata address is the question AgentWarden asks before a protected tool acts. This page is a second look afterwards.'),
      ...(AW.onWindows() ? [
        li('A connection is only an address and a port. The site shown first is the one this PC looked up for that address. Take it as a hint: another site can share the address.'),
        li('AgentWarden never reads which sites you visited. To find a name for an address, it asks this PC only about sites it knows, sites you trust and sites the tool named.'),
      ] : [
        li('A connection is only an address and a port. Which site it belongs to is known only when the tool named the site before acting, and for Claude\'s own service.'),
      ]),
      li('A tool is recognised by the file name of its program (for example ' + (AW.onWindows() ? 'claude.exe' : 'claude') + ') and the programs it starts. Tools that run inside another program, such as a script in Node.js or an extension in an editor, are not recognised here.'),
      li('For an app such as Cursor or the Claude desktop app, everything the app and the programs started inside it do is listed under the tool. That includes commands you type in its terminal yourself.'),
      li('How much data was sent cannot be measured without administrator rights, so it is not shown. Other kinds of traffic (UDP, QUIC, DNS lookups) are not visible either.'),
      li('Nothing on this page stops a program. The red button at the top pauses the sandboxes and refuses new steps of your protected AI tools. To end a connection here, close the tool.')));
}

function statusBox() {
  const others = Number(data.not_attributed) || 0, every = Number(data.every_s) || 3;
  const problems = Array.isArray(data.problems) ? data.problems : [];
  const body = data.watching
    ? [h('b', {}, 'Watching the connections of AI tools on this PC. '),
      every > 3 ? `This PC is busy, so AgentWarden looks only every ${every} seconds for now. ` : `It looks every ${every} seconds. `,
      'Last look: ', AW.when(data.last_look, AW.fmtAgo), '.',
      others ? ` ${plural(others, 'other open connection comes', 'other open connections come')} from programs that are not under a known AI tool and ${others === 1 ? 'is' : 'are'} not listed.` : '']
    : [h('b', {}, 'Not watching connections outside sandboxes right now. '), data.why_not ? `Reason: ${AW.trunc(data.why_not, 200)}. ` : '', 'Sandboxes are not affected: their connections are still checked and listed.'];
  if (data.watching && !problems.length) return h('p', { class: 'page-lead' }, body);
  return h('div', { class: 'callout warn' }, body,
    problems.length ? h('ul', { class: 'plain', style: 'margin-top:8px' }, problems.map(p => h('li', {}, icon('alert'), ' ', AW.trunc(p, 300)))) : null);
}

const view = {
  mount(el) {
    el.append(h('h1', {}, 'Connections'), AW.slotDiv('status'), AW.slotDiv('agents', { class: 'stack', style: 'gap:16px' }), limitsCard());
  },
  update(el) {
    if (!data) { AW.slot(el, 'status', h('p', { class: 'muted' }, failed ? 'The list of connections could not be loaded.' : 'Loading connections…')); return; }
    AW.slot(el, 'status', statusBox());
    const agents = Array.isArray(data.agents) ? data.agents : [];
    AW.slot(el, 'agents', agents.length
      ? [agents.map(a => a.kind === 'sandbox' ? sandboxCard(a) : toolCard(a)),
        data.dropped_agents ? h('p', { class: 'hint' }, `${plural(data.dropped_agents, 'older list was', 'older lists were')} dropped to keep this page at its newest 50 agents.`) : null]
      : AW.emptyState('Nothing to show yet', 'Connections appear here once a sandbox or one of your AI tools reaches out to the network.'));
  },
};
AW.registerPage(PAGE, 'Connections', view, { icon: 'globe', order: 10 });

/** What stood out in the last day, the most serious first, then the newest. Empty in the usual case.
 *  A device on the home network is everyday, and every check of a protected tool goes to
 *  AgentWarden's own port: neither stands out. Two kinds of rows: a connection the watcher saw
 *  afterwards, and an address a protected tool named in a web call or command before it acted
 *  (where AgentWarden can ask first). */
function standOut() {
  const day = Date.now() - 24 * 3600 * 1000;
  const stands = x => x.flag && !['local_device', 'own_port'].includes(x.flag) && new Date(x.last).getTime() > day;
  return (data && Array.isArray(data.agents) ? data.agents : []).flatMap(a => a.kind === 'tool'
    ? a.hosts.filter(x => (x.seen === 'watched' || x.seen === 'announced') && stands(x)).map(x => ({ a, x })) : [])
    .sort((p, q) => weight(q.x.flag) - weight(p.x.flag) || new Date(q.x.last) - new Date(p.x.last));
}

AW.netwatch = {
  // A row for "Needs your decision" on the Protection page: what stood out most, never a silent cut.
  notice() {
    const rows = standOut();
    if (!rows.length) return null;
    const { a, x } = rows[0], [label, why] = FLAGS[x.flag] || ['This stands out', ''];
    return { id: 'flags', title: 'Connections that stand out', text: [x.seen === 'watched'
      ? `${a.name} ${noAnswer(x) ? 'tried to connect to' : 'connected to'} ${x.ip}${x.program ? ' through ' + x.program : ''}. ${label}. ${why} Seen afterwards, not stopped.`
      : `${a.name} named ${x.host || x.ip || 'an address written in an unusual way'} before acting. ${label}. ${why}${x.asked ? ` AgentWarden flagged it ${plural(x.asked, 'time', 'times')} before it acted.` : ''}`,
      rows.length > 1 ? `And ${num(rows.length - 1)} more.` : ''].filter(Boolean).join(' '),
    buttons: [{ id: 'open', label: 'Open Connections', onclick: () => AW.goPage(PAGE) }] };
  },
};
})();
