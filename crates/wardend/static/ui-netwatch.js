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

const FLAGS = {
  metadata: 'Cloud metadata address: it hands out the keys of a cloud account',
  link_local: 'Only exists on your own network cable or Wi-Fi',
  local_device: 'A device on your home or company network',
  own_port: "AgentWarden's own port on this computer",
  odd_address: 'Written in a way that programs read differently',
};
const num = n => Number(n || 0).toLocaleString();
const when = ts => h('span', { class: 'nowrap faint', title: AW.fmtDateTime(ts) }, AW.fmtAgo(ts));
// Words and a shape, never colour alone.
const flagBadge = f => f ? h('span', { class: 'badge sev sev-' + (f === 'metadata' || f === 'own_port' ? 'medium' : 'low') }, icon('alert'), FLAGS[f] || 'Stands out') : null;

async function refresh() {
  try { data = await AW.api('GET', '/api/network/agents'); failed = false; } catch (_) { failed = true; }
  if (AW.S.view === PAGE) AW.updateMounted();
}
// Every 5 s while the page is open; once a minute otherwise, so card() has something to go on.
(function tick() { refresh().finally(() => setTimeout(tick, AW.S.view === PAGE ? 5000 : 60000)); })();

function table(heads, rows) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, heads.map(([label, cls]) => h('th', { class: cls || null }, label)))),
    h('tbody', {}, rows)));
}

function sandboxCard(a) {
  const rows = a.hosts.map(x => h('tr', {},
    h('td', { class: 'trunc mono', title: x.host || '' }, x.host || '—'),
    h('td', { class: 'num' }, x.port != null ? String(x.port) : '—'),
    h('td', { class: 'num' }, num(x.count)),
    h('td', { class: 'num' + (x.refused ? ' verify-bad' : '') }, num(x.refused)),
    h('td', { class: 'trunc', title: x.reason || '' }, x.refused ? (x.reason || 'Refused') : ''),
    h('td', {}, when(x.last))));
  return card(a.name, 'sandbox', h('span', { class: 'badge status-running' }, icon('lock'), 'Enforced: sandbox'),
    h('p', { class: 'muted' }, `${num(a.totals.connections)} connection${a.totals.connections === 1 ? '' : 's'} carried and ${num(a.totals.refused)} refused by AgentWarden. A sandbox has no other way to reach the network.`
      + (a.gone ? ' This sandbox has been removed.' : '')),
    table([['Site'], ['Port', 'num'], ['Connections', 'num'], ['Refused', 'num'], ['Why refused'], ['Last']], rows));
}

function toolCard(a) {
  const seen = a.hosts.filter(x => x.seen === 'watched'), said = a.hosts.filter(x => x.seen === 'announced');
  const seenRows = seen.map(x => h('tr', {},
    h('td', { class: 'mono nowrap' }, x.ip || '—'),
    h('td', { class: 'num' }, x.port != null ? String(x.port) : '—'),
    h('td', { class: 'trunc mono', title: x.program || '' }, x.program || '—'),
    h('td', { class: 'num' }, num(x.count)),
    h('td', {}, flagBadge(x.flag)),
    h('td', {}, when(x.last))));
  const saidRows = said.map(x => h('tr', {},
    h('td', { class: 'trunc mono', title: x.host || x.ip || '' }, x.host || x.ip || 'An address written in an unusual way', x.host && x.ip && x.host !== x.ip ? h('span', { class: 'faint' }, ` (${x.ip})`) : null),
    h('td', { class: 'num' }, num(x.count)),
    h('td', {}, x.asked ? h('span', { class: 'badge sev sev-medium' }, icon('approval'), `AgentWarden wanted your yes first (${num(x.asked)}×)`) : ''),
    h('td', {}, flagBadge(x.flag)),
    h('td', {}, when(x.last))));
  return card(a.name, 'globe', h('span', { class: 'badge' }, icon('eye'), 'Seen only: runs outside a sandbox'),
    h('p', { class: 'muted' }, 'These connections were seen on this computer after they were made. AgentWarden did not filter or stop them, and a very short one can be missed.'),
    h('div', { class: 'section' }, h('h3', {}, 'Connections seen'),
      seen.length ? table([['Address'], ['Port', 'num'], ['Program'], ['Times', 'num'], ['Note'], ['Last']], seenRows)
        : h('p', { class: 'muted' }, 'None seen so far.')),
    said.length ? h('div', { class: 'section' }, h('h3', {}, 'Sites it said it would contact'),
      h('p', { class: 'muted' }, 'Named by the tool itself before a web call or a command. This is where AgentWarden can ask you first.'),
      table([['Site'], ['Times', 'num'], ['Checked first'], ['Note'], ['Last']], saidRows)) : null,
    a.dropped ? h('p', { class: 'faint' }, `${num(a.dropped)} older entr${a.dropped === 1 ? 'y was' : 'ies were'} dropped to keep this list small.`) : null);
}

function limitsCard() {
  const li = t => h('li', {}, t);
  return card('What this page can and cannot tell you', 'eye', null,
    h('ul', { class: 'muted', style: 'margin:0;padding-left:18px;line-height:1.6' },
      li('Sandbox: every connection goes through AgentWarden, which allows or refuses it. That list is complete.'),
      li('AI tools outside a sandbox: AgentWarden looks at this computer\'s list of open connections every few seconds. It sees them; it does not filter them. A connection that opens and closes in between is missed.'),
      li('A connection is only an address and a port. Which site it belongs to is known only when the tool named the site before acting.'),
      li('A tool is recognised by the file name of its program (for example claude.exe) and the programs it starts. Tools that run inside another program, such as a script in node.exe or an extension in an editor, are not recognised here.'),
      li('How much data was sent cannot be measured without administrator rights, so it is not shown. Other kinds of traffic (UDP, QUIC, DNS lookups) are not visible either.'),
      li('To stop everything at once, use the emergency stop on the Protection page. Nothing on this page stops a program.')));
}

const view = {
  mount(el) {
    el.append(AW.slotDiv('status'), AW.slotDiv('agents', { style: 'display:grid;gap:14px;margin:14px 0' }), limitsCard());
  },
  update(el) {
    if (!data) { AW.slot(el, 'status', h('p', { class: 'muted' }, failed ? 'The list of connections could not be loaded.' : 'Loading connections…')); return; }
    const others = Number(data.not_attributed) || 0;
    AW.slot(el, 'status', h('div', { class: 'callout' + (data.watching ? '' : ' warn') },
      data.watching
        ? [h('b', {}, 'Watching the connections of AI tools on this computer. '), `Last look: ${AW.fmtAgo(data.last_look)}.`,
          others ? ` ${num(others)} other open connection${others === 1 ? ' comes' : 's come'} from programs that are not under a known AI tool and ${others === 1 ? 'is' : 'are'} not listed.` : '']
        : [h('b', {}, 'Not watching connections outside sandboxes right now. '), data.why_not ? `Reason: ${AW.trunc(data.why_not, 200)}. ` : '', 'Sandboxes are not affected: their connections are still checked and listed.']));
    const agents = Array.isArray(data.agents) ? data.agents : [];
    AW.slot(el, 'agents', agents.length ? agents.map(a => a.kind === 'sandbox' ? sandboxCard(a) : toolCard(a))
      : h('div', { class: 'empty card' }, h('h3', {}, 'Nothing to show yet'), h('p', {}, 'Connections appear here once a sandboxed agent or one of your AI tools reaches out to the network.')));
  },
};
AW.registerPage(PAGE, 'Connections', view, { icon: 'globe' });

AW.netwatch = {
  page: () => AW.goPage(PAGE),
  // A short notice for another page, or null when nothing stands out (the usual case).
  // A device on the home network is everyday and never makes this card appear.
  card() {
    const day = Date.now() - 24 * 3600 * 1000;
    const rows = (data && Array.isArray(data.agents) ? data.agents : []).flatMap(a => a.kind === 'tool'
      ? a.hosts.filter(x => x.seen === 'watched' && x.flag && x.flag !== 'local_device' && new Date(x.last).getTime() > day).map(x => ({ a, x })) : []);
    if (!rows.length) return null;
    return card('Connections that stand out', 'globe', h('button', { type: 'button', class: 'btn', onclick: () => AW.goPage(PAGE) }, 'Open Connections'),
      h('ul', { style: 'margin:0;padding-left:18px;line-height:1.6' }, rows.slice(0, 4).map(({ a, x }) =>
        h('li', {}, `${a.name} connected to ${x.ip}${x.program ? ' through ' + x.program : ''}. `, h('span', { class: 'muted' }, (FLAGS[x.flag] || 'This stands out') + '.')))),
      h('p', { class: 'muted' }, 'Seen after it happened, not stopped.'));
  },
};
})();
