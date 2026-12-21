// AgentWarden dashboard: the "Keys" page (credential protection). Extends the dashboard only
// through window.AW. File names come from folders someone else may have filled, so every
// element is built with AW.h and text is only ever added as text. The daemon never sends a
// key or a part of one: only its kind, where it is, and a fingerprint.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, api, act, icon, slot, slotDiv, fmtAgo, fmtDateTime } = AW;
// A card whose parts keep the same distance from each other.
const card = (title, iconName, actions, ...body) => AW.card(title, iconName, actions, h('div', { class: 'stack' }, ...body));
const PAGE = 'vault';

// data: the answer of GET /api/vault; folder: what is typed in the box; open: fold-outs.
const st = { data: null, error: null, loading: false, at: 0, folder: null, refused: null, open: {}, showReplaced: false };
const plural = (n, one, many) => `${Number(n || 0).toLocaleString()} ${Number(n) === 1 ? one : many}`;
const redraw = () => { if (AW.S.view === PAGE) AW.updateMounted(); };

async function load(force) {
  if (st.loading || AW.S.unauth || AW.S.online === false) return;
  if (!force && st.at && Date.now() - st.at < (st.data && st.data.running ? 900 : 30000)) return;
  st.loading = true;
  try { st.data = await api('GET', '/api/vault'); st.error = null; }
  catch (err) { st.error = (err && err.message) || 'The AgentWarden service could not be reached.'; }
  st.loading = false;
  st.at = Date.now();
  AW.renderChrome();
  setTimeout(redraw, 0); // never re-render (and maybe load again) in the same task
  if (st.data && st.data.running) setTimeout(() => load(), 1000);
}

function took(answer) {
  if (!answer || !answer.keys) return;
  st.data = answer;
  AW.renderChrome();
  redraw();
}

// ---------------------------------------------------------------- the search

async function search(folder) {
  const f = String(folder || '').trim();
  st.refused = f ? null : 'Type the folder of a project first, or choose one of the projects below.';
  if (!f) return redraw();
  try {
    await api('POST', '/api/vault/scan', { folder: f });
    if (st.data) st.data.running = { folder: f };
  } catch (err) {
    st.refused = (err && err.message) || 'The search could not start.';
  }
  redraw();
  setTimeout(() => load(true), 300);
}

const STOPPED = {
  files: c => `It stopped after ${Number(c.files).toLocaleString()} files.`,
  bytes: () => 'It stopped after 1 GB of files.',
  time: c => `It stopped after ${c.seconds} seconds.`,
  entries: () => 'One folder holds more files than it looks at (20,000).',
  depth: () => 'Some folders lie deeper than it looks (40 levels).',
};

function searchCard() {
  const d = st.data;
  const running = d && d.running;
  const known = ((d && d.projects) || []).slice(0, 8);
  if (st.folder == null) st.folder = (d && d.scan && d.scan.folder) || known[0] || '';
  const c = (d && d.caps) || {};
  return card('Look for keys in a project', 'search', null,
    h('p', {}, 'Keys and passwords often lie in plain text in a project: in a .env file, a settings file or a script. Any AI tool that works there can read them. AgentWarden looks only when you ask, reads files only, and sends nothing anywhere.'),
    h('form', { class: 'row', onsubmit: ev => { ev.preventDefault(); search(st.folder); } },
      h('div', { class: 'field', style: 'flex:1 1 240px' },
        h('label', { for: 'vaultFolder' }, 'Folder of the project'),
        h('input', { class: 'input mono', id: 'vaultFolder', 'data-fkey': 'vault-folder', value: st.folder, spellcheck: 'false', autocomplete: 'off', oninput: ev => { st.folder = ev.currentTarget.value; } })),
      h('button', { type: 'submit', class: 'btn btn-primary', 'data-fkey': 'vault-search', style: 'align-self:flex-end', disabled: !!running }, icon('search'), 'Look for keys')),
    st.refused ? h('div', { class: 'callout bad', role: 'alert' }, st.refused) : null,
    known.length ? h('div', { class: 'row', style: 'flex-wrap:wrap' }, h('span', { class: 'faint' }, 'Projects your AI tools used:'),
      known.map(p => h('button', { type: 'button', class: 'btn btn-sm', key: p, title: p, disabled: !!running, onclick: () => { st.folder = p; search(p); } }, icon('folder'), AW.trunc(AW.base(p), 40)))) : null,
    running ? h('p', { class: 'muted', role: 'status' }, `Looking in ${running.folder}…`) : null,
    h('p', { class: 'faint' }, `One search looks at up to ${Number(c.files || 0).toLocaleString()} files of up to ${c.file_mb || 0} MB each and stops after ${c.seconds || 0} seconds. Links and files kept only in a cloud service are not opened.`));
}

// The places of the search, one block per key.
function byKey(findings) {
  const out = new Map();
  for (const f of findings) { if (!out.has(f.key)) out.set(f.key, []); out.get(f.key).push(f); }
  return [...out.values()];
}

function leftOut(r) {
  const s = r.skipped || {};
  const parts = [];
  const names = Object.entries(s.folders || {}).map(([n, c]) => (c > 1 ? `${n} (${c}×)` : n));
  if (names.length) parts.push(`folders with packages, build results or history: ${names.join(', ')}`);
  if (s.links) parts.push(plural(s.links, 'link', 'links'));
  if (s.cloud) parts.push(plural(s.cloud, 'file or folder kept only in a cloud service', 'files or folders kept only in a cloud service'));
  if (s.too_big) parts.push(plural(s.too_big, 'file that is too big', 'files that are too big'));
  if (s.binary) parts.push(plural(s.binary, 'file that is not text', 'files that are not text'));
  if (s.unreadable) parts.push(plural(s.unreadable, 'file or folder that could not be opened', 'files or folders that could not be opened'));
  if (s.own) parts.push(plural(s.own, "file or folder of AgentWarden's own (decoy keys, data)", "files or folders of AgentWarden's own (decoy keys, data)"));
  return parts;
}

const place = f => h('li', { key: f.file + f.line }, h('span', { class: 'mono', style: 'overflow-wrap:anywhere' }, f.file), h('span', { class: 'faint' }, ` line ${f.line}` + (f.count > 1 ? `, ${f.count} times in this file` : '')));

function foundBlock(places) {
  const f = places[0];
  return h('div', { class: 'callout' + (f.sure ? ' warn' : ''), key: f.key },
    h('div', { class: 'stack' },
      h('div', { class: 'row', style: 'flex-wrap:wrap' }, h('strong', {}, cap(f.label)), h('span', { class: 'faint mono', title: 'A fingerprint: the same key has the same one everywhere here. It says nothing about the key.' }, f.key),
        f.seen ? h('span', { class: 'badge sev sev-medium' }, icon('eye'), 'Came up in an AI session') : null),
      h('ul', { style: 'margin:0;padding-left:20px;font-size:13px' }, places.slice(0, 10).map(place)),
      places.length > 10 ? h('div', { class: 'faint' }, `and ${places.length - 10} more places`) : null,
      fold('how-' + f.key, 'How to replace it', h('p', {}, f.how))));
}

function resultCard() {
  const r = st.data && st.data.scan;
  if (!r) return null;
  const all = byKey(r.findings || []);
  const sure = all.filter(k => k[0].sure), maybe = all.filter(k => !k[0].sure);
  const out = leftOut(r);
  const c = (st.data && st.data.caps) || {};
  return card('What the last search found', 'list', null,
    h('p', { class: 'muted', title: fmtDateTime(r.started) }, `${r.folder}, ${fmtAgo(r.started)}: `, plural(r.files, 'file', 'files'), ' looked at.'),
    r.stopped ? h('div', { class: 'callout warn' }, `Not everything was looked at. ${(STOPPED[r.stopped] || (() => 'It stopped at a limit.'))(c)} Choose a smaller folder to see the rest.`) : null,
    !all.length ? h('p', {}, icon('check'), ' No key in a format AgentWarden knows, in what it looked at.') : null,
    sure.length ? h('div', { class: 'stack' },
      h('p', {}, `${plural(sure.length, 'key lies', 'keys lie')} in plain text. Move ${sure.length === 1 ? 'it' : 'them'} out of the project (for example into a password manager or your system's environment variables), and replace ${sure.length === 1 ? 'it' : 'each one'} if the project was ever shared or an AI tool read it.`),
      sure.map(foundBlock)) : null,
    maybe.length ? fold('maybe', `${plural(maybe.length, 'more value looks', 'more values look')} like a key or password`, h('div', { class: 'stack' },
      h('p', { class: 'muted' }, 'These stand next to a name like PASSWORD or TOKEN and look random. Some may be harmless.'), maybe.map(foundBlock))) : null,
    r.more ? h('p', { class: 'muted' }, `${plural(r.more, 'more place is', 'more places are')} not listed: the list holds 500.`) : null,
    out.length ? h('p', { class: 'faint' }, 'Not looked at: ' + out.join('; ') + '.') : null);
}

// ---------------------------------------------------------------- what AI tools have seen

const cap = s => { const t = String(s || ''); return t.startsWith('npm') ? t : t.charAt(0).toUpperCase() + t.slice(1); };
const PLACES = { file: 'a file', command: 'the output of a command', search: 'a search', web: 'a web page', mcp: 'the answer of a connected tool', tool: 'what a tool returned' };

function sessionLine(p) {
  const who = p.origin === 'sandbox' ? `The agent in the sandbox "${p.sandbox}"` : p.tool || 'An AI tool';
  const from = p.file ? [p.place === 'search' ? 'a search in ' : '', h('span', { class: 'mono', style: 'overflow-wrap:anywhere' }, p.file)] : PLACES[p.place] || PLACES.tool;
  return h('li', { key: p.origin + p.session },
    p.hidden ? 'Hidden from ' : '', p.hidden ? (p.tool || 'the AI tool') + ' in ' : who + ' got it from ', from,
    h('span', { class: 'faint', title: fmtDateTime(p.last) }, ` ${fmtAgo(p.last)}` + (p.count > 1 ? `, ${p.count} times` : '')));
}

async function mark(k, replaced) {
  if (replaced) {
    const yes = await AW.confirmDialog({ title: 'You replaced this key?', confirm: 'Yes, I replaced it', danger: false,
      body: ['Only say yes when the old key no longer works. AgentWarden cannot check that.', 'It then leaves this key out of the list. A new key is noted on its own if an AI tool gets it.'] });
    if (!yes) return;
  }
  took(await act('save that', () => api('PUT', '/api/vault/keys/' + encodeURIComponent(k.key), { replaced })));
}

function keyBlock(k) {
  const more = k.sessions - k.places.length;
  return h('div', { class: 'callout' + (k.replaced ? '' : k.read && k.sure ? ' bad' : ''), key: k.key },
    h('div', { class: 'stack' },
      h('div', { class: 'row', style: 'flex-wrap:wrap' }, h('strong', {}, cap(k.label)), h('span', { class: 'faint mono', title: 'A fingerprint: the same key has the same one everywhere here. It says nothing about the key.' }, k.key),
        k.replaced ? h('span', { class: 'badge' }, icon('check'), 'You replaced it')
          : k.read ? h('span', { class: 'badge sev ' + (k.sure ? 'sev-high' : 'sev-low') }, icon('eye'), k.sure ? 'Read' : 'Read, maybe a key')
            : h('span', { class: 'badge' }, icon('lock'), 'Hidden from the AI')),
      h('ul', { style: 'margin:0;padding-left:20px;font-size:13px' }, k.places.map(sessionLine)),
      more > 0 ? h('div', { class: 'faint' }, `and ${plural(more, 'more session', 'more sessions')}`) : null,
      h('div', {}, h('strong', {}, 'How to replace it: '), k.how),
      h('div', { class: 'row' }, k.replaced
        ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'vault-back-' + k.key, onclick: () => mark(k, false) }, 'Put it back on the list')
        : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'vault-done-' + k.key, onclick: () => mark(k, true) }, icon('check'), 'I replaced it'))));
}

const keys = () => (st.data && st.data.keys) || [];
const open = () => keys().filter(k => !k.replaced);
const toReplace = () => open().filter(k => k.read && k.sure);

function seenCard() {
  const d = st.data;
  if (!d) return null;
  const list = open(), done = keys().filter(k => k.replaced);
  const read = list.filter(k => k.read && k.sure), hidden = list.filter(k => !k.read && k.sure), maybe = list.filter(k => !k.sure);
  const group = (title, text, l) => (l.length ? h('div', { class: 'stack' }, h('strong', {}, title), h('p', { class: 'muted', style: 'margin:0' }, text), l.map(keyBlock)) : null);
  return card('Keys your AI tools have seen', 'eye', null,
    h('p', {}, 'When a tool gives an AI tool or a sandboxed agent something with a key in it, AgentWarden notes which key and where, never the key itself. If you do not trust what happened in that session, replace the key.'),
    !list.length ? h('p', {}, icon('check'), done.length ? ' Nothing open: you replaced every key on the list.' : ' No key has come up so far.') : null,
    group(plural(read.length, 'key to replace', 'keys to replace'), 'Read by the AI or by a sandboxed agent.', read),
    group(`${plural(hidden.length, 'key', 'keys')} hidden from the AI`, 'The AI did not read this, but the AI tool itself received it and may keep it in its own files on this PC. Replacing is the safe choice.', hidden),
    maybe.length ? fold('seen-maybe', `${plural(maybe.length, 'value', 'values')} that may be a key or password`, h('div', { class: 'stack' }, maybe.map(keyBlock))) : null,
    done.length ? fold('done', `Replaced (${done.length})`, h('div', { class: 'stack' }, done.map(keyBlock))) : null,
    d.dropped ? h('p', { class: 'faint' }, `${plural(d.dropped, 'older entry was', 'older entries were')} dropped: the list holds the newest 2,000.`) : null);
}

// ---------------------------------------------------------------- hiding, and the limits

async function setHide(on) {
  if (!on) {
    const yes = await AW.confirmDialog({ title: 'Let Claude Code read keys?', confirm: 'Stop hiding keys', danger: true,
      body: ['Claude Code then gets files and command output as they are, keys included, and sends them to its AI service. Keys it reads are still noted here.'] });
    if (!yes) return;
  }
  took(await act('change that', () => api('PUT', '/api/vault/settings', { hide: on })));
}

function hideCard() {
  const d = st.data;
  if (!d) return null;
  const on = !!(d.settings && d.settings.hide);
  return card('Hide keys from Claude Code', 'lock', null,
    h('div', { class: 'row', style: 'flex-wrap:wrap' }, h('span', { class: 'badge' }, on ? 'On' : 'Off'),
      h('span', {}, on ? 'A key in what Claude Code reads is replaced by a note before the AI sees it.' : 'Claude Code reads keys as they are. They are still noted above.')),
    h('p', { class: 'muted' }, 'Your files are not changed, and programs that Claude Code starts still use the real key. If Claude Code tries to write the note into a file where the key belongs, AgentWarden stops that. For your other AI tools this is not possible: AgentWarden notes the key and tells the AI not to pass it on.'),
    h('div', { class: 'row' }, on
      ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'vault-hide-off', onclick: () => setHide(false) }, 'Stop hiding keys')
      : h('button', { type: 'button', class: 'btn btn-sm btn-primary', 'data-fkey': 'vault-hide-on', onclick: () => setHide(true) }, 'Hide keys')));
}

function fold(id, title, ...body) {
  return h('details', { class: 'adv', key: 'fold-' + id, open: !!st.open[id], ontoggle: ev => { st.open[id] = ev.currentTarget.open; } },
    h('summary', {}, icon('chevron'), title), h('div', { class: 'adv-body' }, ...body));
}

function limitsCard() {
  const l = (st.data && st.data.limits) || [];
  return l.length ? fold('limits', 'What this cannot do', h('ul', { style: 'margin:0;padding-left:20px' }, l.map(x => h('li', { key: x }, x)))) : null;
}

function stateCard() {
  if (st.data && !st.error) return null;
  if (st.error) return h('div', { class: 'callout bad' }, `This page could not be loaded: ${st.error}`);
  return h('p', { class: 'muted' }, 'Loading…');
}

AW.registerPage(PAGE, 'Keys', {
  mount(el) {
    el.append(h('div', { class: 'stack' }, h('h1', { style: 'font-size:20px' }, 'Keys and passwords'),
      slotDiv('vault-state'), slotDiv('vault-seen'), slotDiv('vault-search'), slotDiv('vault-result'), slotDiv('vault-hide'), slotDiv('vault-limits')));
    load(true);
  },
  update(el) {
    load();
    slot(el, 'vault-state', stateCard());
    slot(el, 'vault-seen', seenCard());
    slot(el, 'vault-search', st.data ? searchCard() : null);
    slot(el, 'vault-result', resultCard());
    slot(el, 'vault-hide', hideCard());
    slot(el, 'vault-limits', limitsCard());
  },
}, {
  icon: 'lock', order: 30,
  badge: () => { const n = toReplace().length; return n ? h('span', { class: 'count hot', title: plural(n, 'key to replace', 'keys to replace') }, String(n)) : null; },
});

AW.vault = { open: () => AW.goPage(PAGE), reload: () => load(true) };
let soon = null;
AW.hooks.events.push(e => { if (e && e.category === 'vault' && !soon) soon = setTimeout(() => { soon = null; load(true); }, 400); });
load(true);
})();
