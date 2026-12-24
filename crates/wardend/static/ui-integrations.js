// AgentWarden dashboard: protection for the AI tools installed on this PC (event week, part I).
// Extends the dashboard only through window.AW. Everything that comes from a settings file
// (paths, file contents, messages) is inserted as text through AW.h, never as HTML.
//
// window.AW.integrations: section() makes the card "AI tools on this PC", which repaints itself;
// protect(tools) opens the dialog that adds the check to one tool or several (entries of the
// list); canProtect(tool) says whether that is possible; unchecked(tool) makes the rows of "Needs
// your decision" for the projects in which the tool works without AgentWarden.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, toast, icon, openDialog, S } = AW;
  const enc = encodeURIComponent;
  const pathText = (AW.guard && AW.guard.pathText) || String, clean = (AW.guard && AW.guard.clean) || String;

  document.head.append(h('style', {}, `
.awi-list { list-style: none; margin: 0; padding: 0; }
.awi-tool { border-top: 1px solid var(--border); padding: 6px 0; font-size: 14px; }
.awi-tool:first-child { border-top: 0; padding-top: 0; }
.awi-tool:last-child { padding-bottom: 0; }
/* The buttons stand on the right in every row, however long the name is. Where there is no room for
   that they come last, under what is said about the tool. */
.awi-head { display: grid; grid-template: "name buttons" auto "said said" auto / minmax(0,1fr) auto; gap: 0 16px; align-items: center; }
.awi-head strong { font-weight: 600; overflow-wrap: anywhere; }
.awi-title { grid-area: name; display: flex; flex-wrap: wrap; gap: 2px 8px; align-items: center; }
.awi-said { grid-area: said; }
.awi-head .row { grid-area: buttons; gap: 8px; flex-wrap: wrap; }
@container gd (width <= 480px) {
  .awi-top { flex-wrap: wrap; }
  .awi-top .gd-more { order: 1; flex-basis: 100%; }
  .awi-tool { padding: 10px 0; }
  .awi-head { grid-template: "name" auto "said" auto "buttons" auto / minmax(0,1fr); }
  .awi-head .row { margin-top: 8px; }
  .awi-head .btn-ghost { border-color: var(--border-strong); }
}
.awi-head .btn-ghost { color: var(--muted); }
.awi-head [aria-expanded] svg.i { width: 14px; height: 14px; transition: transform .15s; }
.awi-head [aria-expanded="true"] svg.i { transform: rotate(90deg); }
.awi-tool p, .awi-more p { margin: 2px 0 0; font-size: 13px; line-height: 19px; color: var(--muted); max-width: var(--line); overflow-wrap: anywhere; }
.awi-tool p.awi-next { color: var(--text); }
.awi-more { margin: 8px 0 4px; padding: 10px 14px; background: var(--panel-2); border-radius: var(--radius-sm); }
.awi-more.awi-missing { margin: 0 0 12px; }
.awi-top .gd-more { margin-right: 8px; font-size: 13px; }
.awi-top .gd-more:last-child { margin-right: 0; }
.awi-more h3, .awi-dlg h3 { margin: 12px 0 0; font-size: 13px; line-height: 19px; font-weight: 600; }
.awi-more > :first-child { margin-top: 0; }
.awi-more ul, .awi-dlg ul { margin: 4px 0 0; padding-left: 18px; font-size: 13px; line-height: 19px; display: flex; flex-direction: column; gap: 3px; overflow-wrap: anywhere; }
.awi-more .row { margin-top: 12px; }
.awi-more li .btn { margin: 4px 0; }
.awi-dlg .awi-plain { font-size: 14px; line-height: 21px; gap: 6px; margin: 0; }
.awi-steps p { margin: 2px 0 0; font-size: 14px; line-height: 21px; overflow-wrap: anywhere; }
.awi-steps > :first-child { margin-top: 0; }
.awi-dlg summary { cursor: pointer; font-size: 13px; color: var(--muted); width: fit-content; min-height: 24px; overflow-wrap: anywhere; }
.awi-dlg summary:hover { color: var(--text); }
.awi-file { border: 1px solid var(--border); border-radius: var(--radius-sm); overflow: hidden; margin-top: 4px; }
.awi-file > div:first-child { padding: 6px 10px; background: var(--panel-2); font-size: 13px; }
.awi-path { font-family: var(--mono); overflow-wrap: anywhere; }
.awi-diff { margin: 0; padding: 8px 0; font: 12px/1.5 var(--mono); max-height: 300px; overflow: auto; background: var(--bg); }
.awi-diff div { padding: 0 10px 0 28px; white-space: pre-wrap; overflow-wrap: anywhere; position: relative; }
.awi-diff div::before { position: absolute; left: 10px; content: attr(data-mark); color: var(--faint); }
.awi-diff .add { background: var(--ok-soft); } .awi-diff .del { background: var(--danger-soft); text-decoration: line-through; }
.awi-diff .gap { color: var(--muted); }
`));

  // Whether a tool was tried with the real program is the service's to say, tool by tool ("Built from
  // the tool's documentation; …", "Tried with the real Codex …"). It is among the checks, but it is
  // nothing AgentWarden found on this PC: the details say it before that list.
  const TRIED = /\bdocumentation\b|\btried with the real\b/i;

  const STATUS = {
    protected: ['Protected', 'st-working'],
    needs_attention: ['Needs your attention', 'st-partial'],
    off: ['Not protected', ''],
    not_installed: ['Not installed', 'st-unsupported'],
    not_supported: ['Not supported yet', 'st-unsupported'],
  };

  const stillChecked = t => t.level === 'full' || t.level === 'partial';
  // Projects whose own settings switch the tool's checks off (`unchecked`), as the service found them.
  // (Such a project can come from anywhere, and so can its name: as in the service's sentences, it
  // stands in quotation marks unless it is one plain word.)
  const marked = s => (/^[\p{L}\p{N}…!#-&(-_a-~]*$/u.test(s) ? s : `“${s.replace(/["'`´″〃＂\p{Pi}\p{Pf}]/gu, '’')}”`);
  const placeOf = p => (name => marked(name.length > 40 ? `${name.slice(0, 39)}…` : name))(clean(p.name)) || 'your home folder';
  const uncheckedIn = (t, meant) => (t.unchecked || []).filter(p => meant === undefined || p.on_purpose === meant);
  // The service is not always sure (`unsure` says why): the settings there may do it.
  const works = list => (list.some(p => !p.unsure) ? 'works' : 'may work');
  const some = names => names.length > 3 ? `${names.slice(0, 2).join(', ')} and ${names.length - 2} other projects` : joined(names);
  function exceptIn(t) {
    const off = uncheckedIn(t, false).filter(p => !p.unsure), maybe = uncheckedIn(t, false).filter(p => p.unsure), meant = uncheckedIn(t, true);
    return [off.length ? `Not checked in ${some(off.map(placeOf))}: the settings there switch all checks off.` : '',
      maybe.length ? `Perhaps not checked in ${some(maybe.map(placeOf))}.` : '',
      meant.length ? `Not checked in ${some(meant.map(placeOf))}, as you chose.` : ''].filter(Boolean).join(' ');
  }
  const ROWS = 3; // more projects than this share one row
  const again = (t, p) => `To have ${said(t)} checked${p.unsure ? ' for sure' : ''}, remove "disableAllHooks" (line ${p.line}) from this file, or set it to false:`;
  const whyOff = (t, p) => ({
    too_large: 'This settings file is too large to read. It may switch all checks off. Settings need far less room than that:',
    elsewhere: 'A link there leads out of the project, and AgentWarden does not follow it. The settings behind it may switch all checks off:',
    local: `The settings there switch all checks off. The file settings.local.json beside them may switch them on again, but AgentWarden cannot tell. ${again(t, p)}`,
  })[p.unsure] || `The settings there switch all checks off. ${again(t, p)}`;
  const inFile = p => ({ too_large: ' (too large to read)', elsewhere: ' (a link out of the project)', local: ` (line ${p.line}, unless settings.local.json switches them on again)` })[p.unsure] || ` (line ${p.line})`;
  function uncheckedRows(t) {
    const off = uncheckedIn(t, false), few = off.length > ROWS + 1 ? off.slice(0, ROWS) : off, rest = off.slice(few.length);
    const id = p => `${t.id}-${p.folder}`;
    return [...few.map(p => ({ id: 'off-' + id(p), rank: 13, title: `${said(t)} ${works([p])} without AgentWarden in ${placeOf(p)}`, text: whyOff(t, p), detail: p.file,
      buttons: [{ id: 'oc-' + id(p), label: 'Copy the path', icon: 'file', onclick: () => AW.copyPath(p.file) }, { id: 'om-' + id(p), label: 'This is on purpose', onclick: () => mean(t, [p], true) }] })),
    ...(rest.length ? [{ id: `off-${t.id}-rest`, rank: 13, title: `${said(t)} ${works(rest)} without AgentWarden in ${rest.length} more projects`,
      text: `They are ${joined(rest.map(placeOf))}. “Details and limits” of ${said(t)} below lists their files.`,
      buttons: [{ id: `om-${t.id}-rest`, label: 'All of these are on purpose', onclick: () => mean(t, rest, true) }] }] : [])];
  }
  /** Where a tool that is checked otherwise does not ask AgentWarden, on purpose or not: no lockdown reaches it there. */
  const apart = () => (state.list || []).filter(t => uncheckedIn(t).length).map(t => {
    const there = uncheckedIn(t);
    return `${said(t)} ${works(there)} without AgentWarden in ${some(there.map(placeOf))}, so lockdown ${there.some(p => !p.unsure) ? 'does' : 'may'} not stop it there.`;
  });
  /** The person says that a tool is meant to work without AgentWarden in these projects, or takes it back. */
  async function mean(t, projects, onPurpose) {
    const where = some(projects.map(placeOf));
    try { await api('POST', `/api/integrations/${enc(t.id)}/on-purpose`, { folders: projects.map(p => p.folder), on_purpose: onPurpose }); }
    catch (err) {
      load(true);
      toast('error', 'Couldn\'t save that', err.message, 'The list shows how things stand now.');
      return;
    }
    await load(true);
    if (AW.guard) await AW.guard.refresh();
    if (AW.focusAfter) AW.focusAfter('#gd-h');
    if (onPurpose) toast('ok', `No more warning about ${where}`, `${said(t)} goes on without AgentWarden there. To be warned again: “Details and limits” of ${said(t)}.`);
    else toast('ok', `AgentWarden warns about ${where} again`);
  }

  // What stands under the name: only what the badge does not say. A gap is always said here.
  function underName(t) {
    if (t.status === 'not_supported') return t.why || 'AgentWarden cannot check what this tool does.'; // `why`: Guard mode does not work on this system
    if (t.status === 'needs_attention') {
      if (t.gap) return t.gap;
      // The service says what is in effect: a check that still runs keeps its level.
      return [t.why || (stillChecked(t) ? 'AgentWarden still checks this tool, but its settings are out of date.' : 'Protection was set up, but it is not working right now.'), exceptIn(t)].filter(Boolean).join(' ');
    }
    if (t.status === 'protected') return [exceptIn(t), t.level === 'full' ? '' : 'This tool leaves some gaps. They are listed under “Details and limits”.'].filter(Boolean).join(' ');
    if (t.too_old) return t.too_old; // Protect would refuse this version: said before the click
    return t.level === 'advice' ? 'Only the safety skill is installed: advice the AI reads, not a check.' : t.why || '';
  }

  // ------------------------------------------------------------ data
  const state = { list: null, err: '', at: 0, loading: null };
  const RETRY_AFTER_ERROR = 15000;
  function load(force) {
    if (state.loading) return state.loading;
    if (S.unauth) return Promise.resolve();
    const age = Date.now() - state.at;
    if (state.err && age < RETRY_AFTER_ERROR && !force) return Promise.resolve();
    if (!force && state.list && age < 5000) return Promise.resolve();
    state.loading = (async () => {
      try {
        const list = await api('GET', '/api/integrations');
        state.list = Array.isArray(list) ? list : [];
        state.err = '';
      } catch (err) { state.err = err.message || 'The list of AI tools could not be loaded.'; }
      state.at = Date.now(); state.loading = null;
      paint();
    })();
    return state.loading;
  }
  // A tool whose check went missing can look as if it was not installed (its settings
  // file is gone); it can still be protected again. Not while its own settings keep the check
  // from running (`gap`): writing the same entries again would change nothing.
  const canProtect = t => t.can_protect !== false && ((t.installed && t.status === 'off') || (t.status === 'needs_attention' && !t.gap));
  const hasHooks = t => t.status === 'protected' || t.status === 'needs_attention';
  /** What a newer check would bring, in the service's words. An offer: the one that is there still does its work. */
  const newer = t => (t.status === 'protected' && t.update) || '';

  // ------------------------------------------------------------ the section
  const sections = new Set(); // every element section() handed out that is still on the page
  const open = new Set();     // ids of the tools whose details are open, kept across repaints
  const MISSING = '?missing'; // in `open`: the names of the tools that were not found

  function paint() {
    for (const el of sections) {
      if (!el.isConnected && el._shown) { sections.delete(el); continue; }
      el._shown = el.isConnected;
      AW.patch(el, body()); // keeps the focus and an open "Details and limits" in place
    }
  }

  function body() {
    const list = state.list;
    const title = h('h2', {}, icon('shield'), 'AI tools on this PC');
    if (!list) {
      return [h('div', { class: 'card-head' }, title), state.err
        ? h('div', { class: 'callout bad', role: 'alert' }, h('p', {}, 'The list of AI tools could not be loaded: ', state.err), h('button', { type: 'button', class: 'btn btn-sm', onclick: () => load(true) }, 'Try again'))
        : h('p', { class: 'muted' }, 'Looking for AI tools on this PC…')];
    }
    // A tool whose check went missing gets its row even if it no longer looks installed.
    const shown = t => t.installed || t.status === 'needs_attention';
    const found = list.filter(shown), missing = list.filter(t => !shown(t));
    const left = list.filter(canProtect), any = list.some(hasHooks);
    // On a system where no tool can be checked, the light at the top of the page says so and why.
    const nowhere = list.length > 0 && list.every(t => t.can_protect === false), more = open.has(MISSING);
    return [
      h('div', { class: 'card-head awi-top' }, title,
        missing.length ? h('button', { type: 'button', class: 'gd-more', 'data-fkey': 'awi-missing', 'aria-expanded': String(more), 'aria-controls': 'awi-missing', onclick: () => toggle(MISSING) }, icon('chevron'), `Not found on this PC (${missing.length})`) : null,
        // While nothing is protected, the big button at the top of the page protects them all.
        any && left.length > 1 ? h('button', { type: 'button', class: 'btn btn-sm', onclick: () => changeDialog(left, false) }, 'Protect all') : null),
      missing.length ? h('div', { class: 'awi-more awi-missing', id: 'awi-missing', hidden: !more }, more ? [
        h('p', {}, missing.map(t => t.name).join(', '), '.'),
        h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn btn-sm', title: 'Look at the tools\' settings again', onclick: () => load(true) }, icon('refresh'), 'Check again'))] : null) : null,
      !any && left.length ? h('p', { class: 'muted', style: 'margin:0 0 8px;font-size:13px' }, 'AgentWarden checks what a protected tool wants to do, before it happens. Protecting adds a few lines to the tool\'s settings. You see them first and can remove them again.') : null,
      state.err ? h('div', { class: 'callout warn' }, 'This list may be out of date: ', state.err) : null,
      found.length ? h('ul', { class: 'awi-list' }, found.map(t => row(t, nowhere))) : h('p', { class: 'muted', style: 'margin:0' }, 'AgentWarden did not find any AI tool it knows on this PC.')];
  }

  /** The name inside a sentence: without the part in brackets that tells two programs apart in the list. */
  const said = t => t.name.replace(/ \([^()]*\)$/, '');
  const joined = names => names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
  const toggle = id => { if (open.has(id)) open.delete(id); else open.add(id); paint(); };
  function row(t, nowhere) {
    const [word, cls] = STATUS[t.status] || [t.status, ''];
    const tried = (t.checks || []).find(c => TRIED.test(c)), checks = (t.checks || []).filter(c => c !== tried);
    const broken = t.status === 'needs_attention', isOpen = open.has(t.id), said = nowhere ? '' : underName(t);
    // (Keys: no button turns into another one when the row is drawn again.)
    const remove = () => h('button', { type: 'button', class: 'btn btn-sm', key: 'remove', onclick: () => changeDialog([t], true) }, hasHooks(t) ? 'Remove protection' : 'Remove safety skill');
    return h('li', { class: 'awi-tool', key: 't-' + t.id, 'data-tool': t.id, tabindex: '-1' },
      h('div', { class: 'awi-head' },
        h('div', { class: 'awi-title' }, h('strong', {}, t.name), h('span', { class: 'badge ' + cls }, word)),
        said || newer(t) ? h('div', { class: 'awi-said', key: 'said' }, said ? h('p', {}, said) : null,
          broken && t.next_step ? h('p', { class: 'awi-next' }, h('strong', {}, 'Next step: '), t.next_step) : null,
          newer(t) ? h('p', { class: 'awi-next' }, newer(t)) : null) : null,
        h('div', { class: 'row', key: 'buttons' },
          canProtect(t) ? h('button', { type: 'button', class: 'btn btn-sm', key: 'protect', 'aria-label': `${broken ? 'Protect again' : 'Protect'}: ${t.name}`, onclick: () => changeDialog([t], false) }, broken ? 'Protect again' : 'Protect') : null,
          newer(t) ? h('button', { type: 'button', class: 'btn btn-sm', key: 'update', 'aria-label': `Update the check: ${t.name}`, onclick: () => changeDialog([t], false) }, 'Update the check') : null,
          // The next step of a tool that needs attention can be to remove the protection.
          broken ? remove() : null,
          h('button', { type: 'button', class: 'btn btn-sm btn-ghost', key: 'more', 'aria-expanded': String(isOpen), 'aria-controls': 'awi-more-' + t.id, 'aria-label': `Details and limits: ${t.name}`, onclick: () => toggle(t.id) }, icon('chevron'), 'Details and limits'))),
      h('div', { class: 'awi-more', id: 'awi-more-' + t.id, hidden: !isOpen }, isOpen ? [
        nowhere ? h('p', {}, underName(t)) : null,
        t.status === 'protected' ? h('p', {}, t.level === 'full' ? 'AgentWarden checks each action before it happens and reads the result afterwards.' : 'AgentWarden checks actions before they happen, except where the tool leaves a gap.') : null,
        tried && t.status !== 'not_supported' ? h('p', {}, tried) : null,
        t.skill ? h('p', {}, 'The safety skill is installed: advice for the AI on working safely. It is not a check.') : null,
        hasHooks(t) && AW.trust ? h('p', {}, AW.trust.badge('tool', t.id)) : null,
        (t.unchecked || []).length ? [h('h3', {}, 'Projects without AgentWarden'), h('p', {}, `The settings there switch all checks off${t.unchecked.some(p => p.unsure) ? ', or may do so' : ''}.`), h('ul', {}, t.unchecked.map(p => h('li', { key: p.folder },
          h('span', { class: 'awi-path' }, pathText(p.file)), inFile(p), p.on_purpose ? '. You said this is on purpose. ' : '. ',
          h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': `awi-off-${t.id}-${p.folder}`, 'aria-label': `${p.on_purpose ? 'Warn me again' : 'This is on purpose'}: ${placeOf(p)}`, onclick: () => mean(t, [p], !p.on_purpose) }, p.on_purpose ? 'Warn me again' : 'This is on purpose'))))] : null,
        checks.length ? [h('h3', {}, 'What AgentWarden found'), h('ul', {}, checks.map(c => h('li', {}, c)))] : null,
        (t.limits || []).length ? [h('h3', {}, 'What AgentWarden cannot do here'), h('ul', {}, t.limits.map(l => h('li', {}, l)))] : null,
        (t.files || []).length ? [h('h3', {}, 'Files AgentWarden writes for this tool'), h('ul', {}, t.files.map(f => h('li', { class: 'awi-path' }, pathText(f))))] : null,
        !broken && (hasHooks(t) || t.skill) ? h('div', { class: 'row' }, remove()) : null] : null));
  }

  // ------------------------------------------------------------ what will be written
  // Lines of `after` against `before`: [mark, text] with mark '+', '-' or ' '.
  function diff(before, after) {
    const a = before.split('\n'), b = after.split('\n');
    if (a.length * b.length > 4e6) return null; // too large to compare line by line
    const n = a.length, m = b.length, w = m + 1;
    const lcs = new Uint32Array((n + 1) * w);
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) lcs[i * w + j] = a[i] === b[j] ? lcs[(i + 1) * w + j + 1] + 1 : Math.max(lcs[(i + 1) * w + j], lcs[i * w + j + 1]);
    const out = [];
    let i = 0, j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && a[i] === b[j]) { out.push([' ', a[i]]); i++; j++; }
      else if (j < m && (i === n || lcs[i * w + j + 1] >= lcs[(i + 1) * w + j])) out.push(['+', b[j++]]);
      else out.push(['-', a[i++]]);
    }
    return out;
  }
  // Only the changed lines with a little around them; the rest of a long file is left out.
  function diffView(lines) {
    const keep = new Uint8Array(lines.length);
    lines.forEach(([mark], i) => { if (mark !== ' ') for (let k = Math.max(0, i - 3); k <= Math.min(lines.length - 1, i + 3); k++) keep[k] = 1; });
    const rows = [];
    let skipped = 0;
    const gap = () => { if (skipped) rows.push(h('div', { class: 'gap' }, `… ${skipped} line${skipped === 1 ? '' : 's'} not changed …`)); skipped = 0; };
    lines.forEach(([mark, text], i) => {
      if (!keep[i]) { skipped++; return; }
      gap();
      rows.push(h('div', { class: mark === '+' ? 'add' : mark === '-' ? 'del' : null, 'data-mark': mark === ' ' ? '' : mark }, text || ' '));
    });
    gap();
    return h('div', { class: 'awi-diff', tabindex: 0, role: 'group', 'aria-label': 'Changes to the file' }, rows);
  }
  const whole = (text, mark) => h('div', { class: 'awi-diff', tabindex: 0, role: 'group', 'aria-label': 'Contents of the file' },
    text.split('\n').map(line => h('div', { class: mark === '+' ? 'add' : 'del', 'data-mark': mark }, line || ' ')));

  const unix = x => (typeof x === 'string' ? x.replace(/\r\n/g, '\n') : null);
  const fileName = path => String(path).split(/[\\/]/).pop();
  /** Does the change take away a line that was there? A line that only moved, or got a comma, is still there. */
  function takesAway(f) {
    const before = unix(f.before), after = unix(f.after);
    if (before === null || after === null) return before !== null;
    const bare = x => x.trim().replace(/,$/, ''), left = new Map();
    for (const l of after.split('\n').map(bare)) left.set(l, (left.get(l) || 0) + 1);
    return before.split('\n').map(bare).some(l => { const n = left.get(l) || 0; left.set(l, n - 1); return l && n < 1; });
  }
  function fileView(f) {
    const before = unix(f.before), after = unix(f.after);
    let view;
    if (after === null) view = before === null ? null : whole(before, '-');
    else if (before === null) view = whole(after, '+');
    else { const lines = diff(before, after); view = lines ? diffView(lines) : whole(after, '+'); }
    return h('div', { class: 'awi-file' }, h('div', { class: 'awi-path' }, pathText(f.path)), view);
  }

  // Protecting (or removing protection from) one tool or several: first in plain words what
  // happens, with every line that will be written one click away; nothing is changed until the
  // person confirms.
  function changeDialog(tools, remove) {
    // `again`: the check works and has to be written again, for another level for example. Like an update, that
    // only takes the place of AgentWarden's own lines.
    const update = !remove && tools.every(newer), again = !remove && !update && tools.every(t => t.status === 'needs_attention' && stillChecked(t)), from = document.activeElement && document.activeElement.closest('[data-tool]');
    return openDialog(close => {
      // Neither of them changes what the person chose about the safety skill.
      let skill = !(update || again) || tools.some(t => t.skill), busy = false, seq = 0;
      let previews = null; // per tool: { files } or { error }
      const seen = new Map(); // the files the person opened or closed, kept when the list is drawn again
      const list = h('div', { class: 'stack' });
      const go = h('button', { type: 'submit', class: remove ? 'btn btn-danger' : 'btn btn-primary', disabled: true });
      const names = joined(tools.map(said));
      const ready = () => previews ? tools.filter((t, i) => previews[i].files) : [];

      // Every line that will be written, one file at a time. Open from the start only when lines
      // go away that were there before AgentWarden (a newer check takes the place of its own).
      const everyLine = (f, i) => h('details', { open: seen.has(f.path) ? seen.get(f.path) : !remove && !update && !again && takesAway(f), ontoggle: ev => seen.set(f.path, ev.target.open) },
        h('summary', { title: f.path }, `${i ? '' : 'Show every line: '}${fileName(f.path)}${unix(f.after) === null ? ' (the file is deleted)' : unix(f.before) === null ? ' (new file)' : ''}`), fileView(f));

      function render() {
        const ok = ready();
        go.disabled = busy || !previews || !ok.length;
        go.replaceChildren(remove ? 'Remove protection' : update ? 'Update the check' : again ? 'Protect again' : ok.length > 1 ? `Protect ${ok.length} tools` : `Protect ${said(ok[0] || tools[0])}`);
        if (!previews) { list.replaceChildren(h('p', { class: 'muted' }, 'Working out what will be written…')); return; }
        list.replaceChildren(...tools.map((t, i) => {
          const p = previews[i];
          return h('div', { class: 'stack', style: 'gap:4px' },
            tools.length > 1 ? h('h3', {}, t.name) : null,
            p.error ? h('div', { class: 'callout bad' }, remove ? 'This cannot be removed right now. ' : update ? 'The check cannot be updated right now. ' : 'This tool cannot be protected right now. ', p.error)
              : p.files.length ? p.files.map(everyLine)
              : h('p', { class: 'muted', style: 'margin:0' }, remove ? 'There is nothing of AgentWarden\'s left to remove.' : 'Nothing needs to be written: the files are already as they should be.'),
            !remove && !p.error && (t.limits || []).length
              ? h('details', {}, h('summary', {}, `What AgentWarden cannot do in ${said(t)}`), h('ul', {}, t.limits.map(l => h('li', {}, l)))) : null);
        }));
      }
      async function preview() {
        const mine = ++seq;
        previews = null; render();
        const got = [];
        for (const t of tools) {
          try { got.push(await api('POST', `/api/integrations/${enc(t.id)}/preview`, { skill, remove })); }
          catch (err) { got.push({ error: err.message || 'The service did not answer.' }); }
          if (!got[got.length - 1].error && !Array.isArray(got[got.length - 1].files)) got[got.length - 1] = { error: 'The service gave an answer AgentWarden did not expect.' };
        }
        if (mine !== seq) return; // the checkbox changed meanwhile
        previews = got; render();
      }
      async function submit() {
        const ok = ready();
        if (busy || !ok.length) return;
        busy = true; render();
        const failed = new Map(); // id of a tool: why it was not protected
        let last = null;
        try {
          if (ok.length === 1) last = await api('POST', `/api/integrations/${enc(ok[0].id)}/${remove ? 'unprotect' : 'protect'}`, { skill });
          else for (const r of await api('POST', '/api/integrations/protect', { ids: ok.map(t => t.id), skill })) if (!r.ok) failed.set(r.id, `${(tools.find(t => t.id === r.id) || { name: r.id }).name}: ${r.error || 'not protected'}`);
        } catch (err) {
          busy = false; render();
          load(true); // one of several files may have been written before the error
          toast('error', remove ? 'Couldn\'t remove the protection' : (update ? 'Couldn\'t update the check for ' : 'Couldn\'t protect ') + names, err.message, 'Each file is either changed completely or left as it was. The list shows how things stand now.');
          return;
        }
        close(true);
        await load(true);
        // The light says it in the same moment. The button that was pressed may be gone: then the
        // focus goes to the row it was in, which says how the tool stands now.
        if (AW.guard) await AW.guard.refresh();
        if (from && from.isConnected) from.focus({ preventScroll: true });
        else if (AW.focusAfter) AW.focusAfter(`[data-tool="${CSS.escape(tools[0].id)}"]`, '#gd-h');
        if (remove) toast('ok', `Protection removed from ${names}`, 'AgentWarden no longer checks what it does.' + (skill && last && last.skill ? ' The safety skill stays for now, because another protected tool reads the same folder.' : ''));
        else nextSteps(ok.map(t => t.id).filter(id => !failed.has(id)), update || again);
        if (failed.size) toast('error', 'Some tools were not protected', [...failed.values()].join(' '), `${failed.size < ok.length ? 'The other tools were protected. ' : ''}Open "Details and limits" of a tool to see what is wrong.`);
      }

      render(); preview();
      const many = tools.length > 1, each = tools.every(t => t.best_level === 'full') ? 'each step' : 'most steps';
      return h('form', { class: 'dlg-body awi-dlg', onsubmit: ev => { ev.preventDefault(); submit(); } },
        h('h2', { id: 'dlgTitle' }, remove ? `Remove protection from ${names}` : update ? `Update the check for ${names}` : again ? `Protect ${names} again` : many ? `Protect ${tools.length} AI tools` : `Protect ${names}`),
        h('ul', { class: 'awi-plain' }, (remove ? [
          `This takes out exactly what AgentWarden added to the settings of ${names}.`,
          'Everything else in the files stays as it is.',
          `AgentWarden then no longer checks what ${many ? 'they do' : `${names} does`}.`,
        ] : [
          update ? `AgentWarden replaces its own lines in the settings of ${names} with newer ones.`
            : again ? `AgentWarden writes its own lines in the settings of ${names} again${tools.every(t => /\blevel\b/.test(t.why || '')) ? ', so that they fit the level you chose' : ''}.`
            : many ? `AgentWarden adds its check to the settings of ${names}. They then ask AgentWarden before ${each}.` : `AgentWarden adds its check to ${names}'s settings. ${names} then asks AgentWarden before ${each}.`,
          `Your other settings stay as they are, and a copy of ${many ? 'each file' : 'the file'} is kept.`,
          '“Remove protection” takes exactly these lines out again.',
        ]).map(x => h('li', {}, x))),
        update || again ? null : h('label', { class: 'check' },
          h('input', { type: 'checkbox', checked: true, onchange: ev => { skill = ev.target.checked; preview(); } }),
          h('span', {}, remove ? 'Also remove the safety skill' : 'Also add the safety skill (advice for the AI on working safely on your PC)')),
        list,
        h('div', { class: 'dlg-actions dlg-sticky' },
          h('button', { type: 'button', class: 'btn', autofocus: true, onclick: () => close(false) }, 'Cancel'), go));
    }, true);
  }

  // What is left to do in each tool right after Protect (or a newer check). It stays until it is closed: without some
  // of these steps (a restart, approving the check in Codex, trusting the folder in Gemini CLI)
  // a tool runs none of the checks.
  function nextSteps(ids, update) {
    const list = ids.map(id => (state.list || []).find(t => t.id === id)).filter(Boolean), waits = t => t.status === 'needs_attention';
    const waiting = list.filter(waits), others = list.filter(t => !waits(t));
    if (!list.length) return;
    openDialog(close => h('div', { class: 'dlg-body awi-dlg' },
      h('h2', { id: 'dlgTitle' }, waiting.length ? `One more step in ${joined(waiting.map(said))}` : update ? `The check for ${joined(list.map(said))} is up to date` : list.length > 1 ? `${list.length} AI tools are protected` : `${said(list[0])} is protected`),
      h('div', { id: 'dlgBody', class: 'awi-steps' }, [...waiting, ...others].map(t => [
        list.length > 1 ? h('h3', {}, said(t)) : null,
        h('p', {}, waits(t) ? t.next_step || 'Open "Details and limits" to see what is missing.' : t.restart_hint)])),
      h('div', { class: 'dlg-actions' }, h('button', { type: 'button', class: 'btn btn-primary', autofocus: true, onclick: () => close(true) }, 'Done'))));
  }

  // ------------------------------------------------------------ keeping it current
  // A tool was protected or unprotected somewhere, or protection broke: read the list again.
  let timer = null;
  AW.hooks.events.push(e => {
    if (!e || e.category !== 'integration' || timer) return;
    timer = setTimeout(() => { timer = null; load(true); }, 800);
  });
  // The service notices that protection stopped working when the list is read, so while the
  // section is on screen it is read again now and then.
  setInterval(() => {
    if (document.hidden || S.online === false) return;
    if ([...sections].some(el => el.isConnected)) load(Date.now() - state.at > 25000);
  }, 30000);

  function section() {
    const el = h('section', { class: 'card', 'aria-label': 'AI tools on this PC' });
    sections.add(el);
    AW.patch(el, body());
    load(false);
    return el;
  }

  AW.integrations = { section, refresh: () => load(true), repaint: paint, list: () => state.list, canProtect, protect: tools => changeDialog(tools, false), unchecked: uncheckedRows, apart };
  // The Protection page may have been drawn already, with a plain list in this place.
  if (S.view === 'protection') AW.updateMounted();

  // Until the Protection page exists, the section gets a page of its own so it can be reached.
  setTimeout(() => {
    if (AW.VIEWS.protection || AW.VIEWS.integrations) return;
    AW.registerPage('integrations', 'AI tools', { mount(el) { el.append(section()); } }, { icon: 'shield' });
  }, 0);
})();
