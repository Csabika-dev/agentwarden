// AgentWarden dashboard: netwatch (event week). Extends the dashboard only through window.AW.
// The Connections page: what each agent contacted. For a sandbox this is enforced by
// AgentWarden's proxy; for an AI tool outside a sandbox it is only seen, never filtered.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, icon, card } = AW;
const PAGE = 'connections';

// The last answer of GET /api/network/agents, or null before the first one.
let data = null;
let failed = false;

// A short label for the badge and one sentence that explains it.
const FLAGS = {
  metadata: ['Cloud metadata address', 'It hands out the keys of a cloud account.'],
  link_local: ['Link-local address', 'It only exists on your own network cable or Wi-Fi.'],
  local_device: ['Home or company network', 'A device on your home or company network.'],
  own_port: ["AgentWarden's own port", 'A port of AgentWarden itself on this computer.'],
  odd_address: ['Unusual spelling', 'Written in a way that programs read differently.'],
};
// The flags that matter most come first wherever there is room for only a few.
const weight = f => (f === 'metadata' ? 2 : f === 'own_port' ? 1 : 0);
const num = n => Number(n || 0).toLocaleString();
const plural = (n, one, many) => `${num(n)} ${Number(n) === 1 ? one : many}`;
const when = ts => h('span', { class: 'nowrap faint', title: AW.fmtDateTime(ts) }, AW.fmtAgo(ts));
const noAnswer = x => x.count > 0 && x.unanswered >= x.count;

// A note sits under the address, in the first column, so it stays in view on a narrow
// screen instead of being a column far to the right. Words and a shape, never colour alone.
const note = (...kids) => h('div', { style: 'margin-top:4px;font-size:12px;line-height:1.5' }, kids);
function flagNote(f) {
  if (!f) return null;
  const [label, why] = FLAGS[f] || ['Stands out', ''];
  return note(h('span', { class: 'badge sev sev-' + (weight(f) ? 'medium' : 'low') }, icon('alert'), label), h('span', { class: 'faint' }, ' ' + why));
}
const firstCell = (text, ...notes) => h('td', { style: 'min-width:170px' }, h('div', { class: 'mono', style: 'word-break:break-all' }, text), notes);

async function refresh() {
  try { data = await AW.api('GET', '/api/network/agents'); failed = false; } catch (_) { failed = true; }
  // The Protection page shows card(): it is drawn again too.
  if (AW.S.view === PAGE || AW.S.view === 'protection') AW.updateMounted();
}
// Every 5 s while the page is open; once a minute otherwise, so card() has something to go on.
(function tick() { refresh().finally(() => setTimeout(tick, AW.S.view === PAGE ? 5000 : 60000)); })();

function table(heads, rows) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, heads.map(([label, cls]) => h('th', { class: cls || null }, label)))),
    h('tbody', {}, rows)));
}
const droppedLine = a => a.dropped ? h('p', { class: 'faint' }, `${plural(a.dropped, 'older entry was', 'older entries were')} dropped to keep this list at its newest 200. Entries with a warning are the last to go.`) : null;

function sandboxCard(a) {
  const rows = a.hosts.map(x => h('tr', {},
    firstCell(x.host || 'A site name with unusual characters',
      x.refused ? note(h('span', { class: 'badge sev sev-low' }, icon('lock'), 'Refused'), h('span', { class: 'faint' }, ' ' + AW.trunc(x.reason || 'by the sandbox\'s network rules', 160))) : null),
    h('td', { class: 'num' }, x.port != null ? String(x.port) : '—'),
    h('td', { class: 'num' }, num(x.count)),
    h('td', { class: 'num' + (x.refused ? ' verify-bad' : '') }, num(x.refused)),
    h('td', {}, when(x.last))));
  return card(a.name, 'sandbox', h('span', { class: 'badge status-running' }, icon('lock'), 'Enforced: sandbox'),
    h('p', { class: 'muted' }, `${plural(a.totals.connections, 'connection', 'connections')} carried and ${num(a.totals.refused)} refused by AgentWarden. A sandbox has no other way to reach the network.`
      + (a.gone ? ' This sandbox has been removed.' : '')),
    table([['Site'], ['Port', 'num'], ['Carried', 'num'], ['Refused', 'num'], ['Last']], rows),
    droppedLine(a));
}

function toolCard(a) {
  const seen = a.hosts.filter(x => x.seen === 'watched'), said = a.hosts.filter(x => x.seen === 'announced');
  const seenRows = seen.map(x => h('tr', {},
    firstCell(x.ip || '—', flagNote(x.flag),
      x.unanswered ? note(h('span', { class: 'faint' }, noAnswer(x) ? 'A try only: nothing had answered when AgentWarden looked.' : `${plural(x.unanswered, 'time', 'times')} nothing had answered when AgentWarden looked.`)) : null),
    h('td', { class: 'num' }, x.port != null ? String(x.port) : '—'),
    h('td', { class: 'trunc mono', style: 'max-width:180px', title: x.program || '' }, x.program || '—'),
    h('td', { class: 'num' }, num(x.count)),
    h('td', {}, when(x.last))));
  const saidRows = said.map(x => h('tr', {},
    firstCell((x.host || x.ip || 'An address written in an unusual way') + (x.host && x.ip && x.host !== x.ip ? ` (${x.ip})` : ''),
      // x.asked counts the times AgentWarden flagged it, before the rules chose: a pause,
      // lockdown or an earlier yes decides without a question, so it is not "you were asked".
      x.asked ? note(h('span', { class: 'badge sev sev-medium' }, icon('approval'), `Flagged before it acted (${num(x.asked)}×)`)) : null,
      flagNote(x.flag)),
    h('td', { class: 'num' }, num(x.count)),
    h('td', {}, when(x.last))));
  return card(a.name, 'globe', h('span', { class: 'badge' }, icon('eye'), 'Seen only: runs outside a sandbox'),
    h('p', { class: 'muted' }, 'These connections were seen on this computer after they were made. AgentWarden did not filter or stop them.'),
    h('div', { class: 'section' }, h('h3', {}, 'Connections seen'),
      seen.length ? table([['Address'], ['Port', 'num'], ['Program'], ['Times', 'num'], ['Last']], seenRows)
        : h('p', { class: 'muted' }, 'None seen so far. That does not mean there were none: a connection that lasts less than a few seconds is usually missed.')),
    said.length ? h('div', { class: 'section' }, h('h3', {}, 'Sites it named before acting'),
      h('p', { class: 'muted' }, 'Named by the tool itself in a web call or a command. This is where AgentWarden can ask you first.'),
      table([['Site'], ['Times', 'num'], ['Last']], saidRows)) : null,
    droppedLine(a));
}

function limitsCard() {
  const li = t => h('li', {}, t);
  return card('What this page can and cannot tell you', 'eye', null,
    h('ul', { class: 'muted', style: 'margin:0;padding-left:18px;line-height:1.6' },
      li('Sandbox: every connection goes through AgentWarden, which allows or refuses it. Nothing gets past that. The list holds the newest 200 sites of each sandbox, from the time AgentWarden has been recording.'),
      li('AI tools outside a sandbox: AgentWarden looks at this computer\'s list of open connections every few seconds. It sees them; it does not filter them. A connection that opens and closes in between is missed, and most quick requests are that short. So an empty list here does not mean that nothing happened.'),
      li('What protects you from the cloud metadata address is the question AgentWarden asks before a protected tool acts. This page is a second look afterwards.'),
      li('A connection is only an address and a port. Which site it belongs to is known only when the tool named the site before acting.'),
      li('A tool is recognised by the file name of its program (for example claude.exe) and the programs it starts. Tools that run inside another program, such as a script in node.exe or an extension in an editor, are not recognised here.'),
      li('For an app such as Cursor or the Claude desktop app, everything the app and the programs started inside it do is listed under the tool. That includes commands you type in its terminal yourself.'),
      li('How much data was sent cannot be measured without administrator rights, so it is not shown. Other kinds of traffic (UDP, QUIC, DNS lookups) are not visible either.'),
      li('To stop everything at once, use the emergency stop on the Protection page. Nothing on this page stops a program.')));
}

function statusBox() {
  const others = Number(data.not_attributed) || 0, every = Number(data.every_s) || 3;
  const problems = Array.isArray(data.problems) ? data.problems : [];
  const body = data.watching
    ? [h('b', {}, 'Watching the connections of AI tools on this computer. '),
      every > 3 ? `This computer is busy, so AgentWarden looks only every ${every} seconds for now. ` : `It looks every ${every} seconds. `,
      `Last look: ${AW.fmtAgo(data.last_look)}.`,
      others ? ` ${plural(others, 'other open connection comes', 'other open connections come')} from programs that are not under a known AI tool and ${others === 1 ? 'is' : 'are'} not listed.` : '']
    : [h('b', {}, 'Not watching connections outside sandboxes right now. '), data.why_not ? `Reason: ${AW.trunc(data.why_not, 200)}. ` : '', 'Sandboxes are not affected: their connections are still checked and listed.'];
  return h('div', { class: 'callout' + (data.watching && !problems.length ? '' : ' warn') }, body,
    problems.length ? h('ul', { style: 'margin:8px 0 0;padding-left:18px;line-height:1.6' }, problems.map(p => h('li', {}, icon('alert'), ' ', AW.trunc(p, 300)))) : null);
}

const view = {
  mount(el) {
    el.append(h('h1', { style: 'font-size:20px;margin-bottom:14px' }, 'Connections'), AW.slotDiv('status'), AW.slotDiv('agents', { style: 'display:grid;gap:14px;margin:14px 0' }), limitsCard());
  },
  update(el) {
    if (!data) { AW.slot(el, 'status', h('p', { class: 'muted' }, failed ? 'The list of connections could not be loaded.' : 'Loading connections…')); return; }
    AW.slot(el, 'status', statusBox());
    const agents = Array.isArray(data.agents) ? data.agents : [];
    AW.slot(el, 'agents', agents.length
      ? [agents.map(a => a.kind === 'sandbox' ? sandboxCard(a) : toolCard(a)),
        data.dropped_agents ? h('p', { class: 'faint' }, `${plural(data.dropped_agents, 'older list was', 'older lists were')} dropped to keep this page at its newest 50 agents.`) : null]
      : h('div', { class: 'empty card' }, h('h3', {}, 'Nothing to show yet'), h('p', {}, 'Connections appear here once a sandboxed agent or one of your AI tools reaches out to the network.')));
  },
};
AW.registerPage(PAGE, 'Connections', view, { icon: 'globe', order: 10 });

AW.netwatch = {
  page: () => AW.goPage(PAGE),
  // A short notice for another page, or null when nothing stands out (the usual case).
  // A device on the home network is everyday and never makes this card appear. Two kinds of
  // rows: a connection the watcher saw afterwards, and an address a protected tool named in a
  // web call or command before it acted (where AgentWarden can ask first).
  card() {
    const day = Date.now() - 24 * 3600 * 1000;
    const stands = x => x.flag && x.flag !== 'local_device' && new Date(x.last).getTime() > day;
    const rows = (data && Array.isArray(data.agents) ? data.agents : []).flatMap(a => a.kind === 'tool'
      ? a.hosts.filter(x => (x.seen === 'watched' || x.seen === 'announced') && stands(x)).map(x => ({ a, x })) : []);
    if (!rows.length) return null;
    // The most serious first, then the newest, and never a silent cut.
    rows.sort((p, q) => weight(q.x.flag) - weight(p.x.flag) || new Date(q.x.last) - new Date(p.x.last));
    const shown = rows.slice(0, 4), more = rows.length - shown.length;
    const line = ({ a, x }) => x.seen === 'watched'
      ? h('li', {}, `${a.name} ${noAnswer(x) ? 'tried to connect to' : 'connected to'} ${x.ip}${x.program ? ' through ' + x.program : ''}. `, h('span', { class: 'muted' }, (FLAGS[x.flag] || ['This stands out'])[0] + '. Seen afterwards, not stopped.'))
      : h('li', {}, `${a.name} named ${x.host || x.ip || 'an address written in an unusual way'} before acting. `, h('span', { class: 'muted' }, (FLAGS[x.flag] || ['This stands out'])[0] + '.' + (x.asked ? ` AgentWarden flagged it ${plural(x.asked, 'time', 'times')} before it acted.` : '')));
    return card('Connections that stand out', 'globe', h('button', { type: 'button', class: 'btn', onclick: () => AW.goPage(PAGE) }, 'Open Connections'),
      h('ul', { style: 'margin:0;padding-left:18px;line-height:1.6;overflow-wrap:anywhere' }, shown.map(line)),
      more > 0 ? h('p', { class: 'muted' }, `And ${num(more)} more on the Connections page.`) : null);
  },
};
})();
