// AgentWarden dashboard: protection for the AI tools installed on this PC (event week, part I).
// Extends the dashboard only through window.AW. Everything that comes from a settings file
// (paths, file contents, messages) is inserted as text through AW.h, never as HTML.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, toast, icon, openDialog, S } = AW;
  const enc = encodeURIComponent;

  document.head.append(h('style', {}, `
.awi-tool { border-top: 1px solid var(--border); padding: 12px 0; display: flex; flex-direction: column; gap: 8px; }
.awi-tool:first-child { border-top: 0; padding-top: 2px; }
.awi-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.awi-head strong { font-weight: 600; }
.awi-tool p { margin: 0; font-size: 13.5px; }
.awi-tool ul, .awi-dlg ul { margin: 4px 0 0; padding-left: 18px; font-size: 13px; display: flex; flex-direction: column; gap: 3px; }
.awi-tool details > summary { cursor: pointer; font-size: 13px; color: var(--muted); width: fit-content; }
.awi-tool details h4, .awi-dlg h4 { margin: 10px 0 0; font-size: 12.5px; font-weight: 600; }
.awi-file { border: 1px solid var(--border); border-radius: var(--radius-sm); overflow: hidden; }
.awi-file > div:first-child { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; padding: 6px 10px; background: var(--panel-2); font-size: 12.5px; }
.awi-path { font-family: var(--mono); overflow-wrap: anywhere; }
.awi-diff { margin: 0; padding: 8px 0; font: 12px/1.5 var(--mono); max-height: 300px; overflow: auto; background: var(--bg); }
.awi-diff div { padding: 0 10px 0 28px; white-space: pre-wrap; overflow-wrap: anywhere; position: relative; }
.awi-diff div::before { position: absolute; left: 10px; content: attr(data-mark); color: var(--faint); }
.awi-diff .add { background: var(--ok-soft); } .awi-diff .del { background: var(--danger-soft); text-decoration: line-through; }
.awi-diff .gap { color: var(--faint); }
`));

  // The label every tool carries whose format was only read in its documentation. It is
  // shown on the row itself, so it is left out of the list of checks below it.
  const FROM_DOCS = "Built from the tool's documentation; not yet tested with the real program.";

  const STATUS = {
    protected: ['Protected', 'shield', 'st-working'],
    needs_attention: ['Needs your attention', 'alert', 'st-partial'],
    off: ['Not protected', 'unlock', ''],
    not_installed: ['Not installed', 'search', 'st-unsupported'],
    not_supported: ['Not supported yet', 'clock', 'st-unsupported'],
  };

  // What the status means for the person, in one sentence.
  function meaning(t) {
    if (t.status === 'not_installed') return 'AgentWarden did not find this tool on this PC.';
    if (t.why) return t.why; // Guard mode does not work on this system
    if (t.status === 'not_supported') return 'AgentWarden cannot check what this tool does.';
    if (t.status === 'needs_attention') {
      // The service says what is in effect: a check that still runs keeps its level.
      return t.level === 'full' || t.level === 'partial'
        ? 'AgentWarden still checks this tool, but its settings are out of date.'
        : 'Protection was set up, but it is not working right now.';
    }
    if (t.status === 'protected') {
      return t.level === 'full'
        ? 'AgentWarden checks each step before it happens and looks at the result afterwards.'
        : 'AgentWarden checks each step before it happens. This tool leaves some gaps; they are listed under "Details and limits".';
    }
    return t.level === 'advice'
      ? 'Not checked. Only the safety skill is installed: advice the AI reads, not a check.'
      : 'AgentWarden does not check what this tool does.';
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
  // file is gone); it can still be protected again.
  const canProtect = t => t.can_protect !== false && ((t.installed && t.status === 'off') || t.status === 'needs_attention');
  const hasHooks = t => t.status === 'protected' || t.status === 'needs_attention';

  // ------------------------------------------------------------ the section
  const sections = new Set(); // every element section() handed out that is still on the page
  const open = new Set();     // ids of the tools whose details are open, kept across repaints

  function paint() {
    for (const el of sections) {
      if (!el.isConnected && el._shown) { sections.delete(el); continue; }
      el._shown = el.isConnected;
      AW.patch(el, body()); // keeps the focus and an open "Details and limits" in place
    }
  }

  function body() {
    const list = state.list;
    const head = h('div', { class: 'card-head' },
      h('h3', {}, icon('shield'), 'AI tools on this PC'),
      list && list.filter(canProtect).length > 1
        ? h('button', { type: 'button', class: 'btn btn-primary btn-sm', onclick: () => changeDialog(list.filter(canProtect), false) }, icon('shield'), 'Protect all') : null,
      h('button', { type: 'button', class: 'btn btn-ghost btn-sm', title: 'Look at the tools\' settings again', onclick: () => load(true) }, icon('refresh'), 'Check again'));
    if (!list) {
      return [head, state.err
        ? h('div', { class: 'callout bad', role: 'alert' }, h('p', {}, 'The list of AI tools could not be loaded. ', state.err), h('button', { type: 'button', class: 'btn btn-sm', onclick: () => load(true) }, 'Try again'))
        : h('p', { class: 'muted' }, 'Looking for AI tools on this PC…')];
    }
    // A tool whose check went missing gets its row even if it no longer looks installed.
    const shown = t => t.installed || t.status === 'needs_attention';
    const found = list.filter(shown), missing = list.filter(t => !shown(t));
    return [head,
      h('p', { class: 'muted', style: 'margin:0 0 4px;font-size:13.5px' },
        list.some(t => t.can_protect === false) ? 'AgentWarden looks for the AI tools you use, but cannot check them on this system in this build. To work with an agent more safely here, run it in a sandbox.'
        : 'AgentWarden can check what these tools do on your PC before it happens. Protecting a tool adds a few lines to that tool\'s own settings; you see every line first, and "Remove protection" takes exactly those lines out again.'),
      state.err ? h('div', { class: 'callout warn' }, 'This list may be out of date: ', state.err) : null,
      found.length ? h('div', {}, found.map(row)) : h('p', { class: 'muted' }, 'AgentWarden did not find any AI tool it knows on this PC.'),
      missing.length ? h('p', { class: 'faint', style: 'margin:8px 0 0;font-size:13px' }, 'Not found on this PC: ', missing.map(t => t.name).join(', '), '.') : null];
  }

  function row(t) {
    const [word, ic, cls] = STATUS[t.status] || [t.status, 'list', ''];
    const checks = (t.checks || []).filter(c => c !== FROM_DOCS);
    const fromDocs = t.built_from_docs || (t.checks || []).includes(FROM_DOCS);
    return h('div', { class: 'awi-tool', 'data-tool': t.id },
      h('div', { class: 'awi-head' },
        h('strong', {}, t.name),
        h('span', { class: 'badge ' + cls }, icon(ic), word),
        hasHooks(t) && AW.trust ? AW.trust.badge('tool', t.id) : null,
        t.skill ? h('span', { class: 'badge', title: 'Advice for the AI on working safely. It is not a check.' }, icon('file'), 'Safety skill installed') : null,
        h('span', { class: 'spacer' }),
        canProtect(t) ? h('button', { type: 'button', class: 'btn btn-primary btn-sm', onclick: () => changeDialog([t], false) }, icon('shield'), t.status === 'off' ? 'Protect' : 'Protect again') : null,
        hasHooks(t) || t.skill ? h('button', { type: 'button', class: 'btn btn-sm', onclick: () => changeDialog([t], true) }, hasHooks(t) ? 'Remove protection' : 'Remove safety skill') : null),
      h('p', {}, meaning(t)),
      t.next_step && t.status !== 'protected' ? h('div', { class: 'callout' + (t.status === 'needs_attention' ? ' warn' : '') }, h('strong', {}, 'Next step: '), t.next_step) : null,
      fromDocs && t.status !== 'not_supported' ? h('p', { class: 'faint' }, FROM_DOCS) : null,
      h('details', { open: open.has(t.id), ontoggle: ev => { if (ev.target.open) open.add(t.id); else open.delete(t.id); } },
        h('summary', {}, 'Details and limits'),
        checks.length ? [h('h4', {}, 'What AgentWarden found'), h('ul', {}, checks.map(c => h('li', {}, c)))] : null,
        (t.limits || []).length ? [h('h4', {}, 'What AgentWarden cannot do here'), h('ul', {}, t.limits.map(l => h('li', {}, l)))] : null,
        (t.files || []).length ? [h('h4', {}, 'Files AgentWarden writes for this tool'), h('ul', {}, t.files.map(f => h('li', { class: 'awi-path' }, f)))] : null));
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

  function fileView(f) {
    const before = typeof f.before === 'string' ? f.before.replace(/\r\n/g, '\n') : null;
    const after = typeof f.after === 'string' ? f.after.replace(/\r\n/g, '\n') : null;
    const kind = after === null ? 'This file will be deleted' : before === null ? 'New file' : 'Lines will be changed in this file';
    let view;
    if (after === null) view = before === null ? null : whole(before, '-');
    else if (before === null) view = whole(after, '+');
    else { const lines = diff(before, after); view = lines ? diffView(lines) : whole(after, '+'); }
    return h('div', { class: 'awi-file' }, h('div', {}, h('span', { class: 'badge' }, kind), h('span', { class: 'awi-path' }, f.path)), view);
  }

  // Protecting (or removing protection from) one tool or several: first exactly what will be
  // written, file by file; nothing is changed until the person confirms.
  function changeDialog(tools, remove) {
    return openDialog(close => {
      let skill = true, busy = false, seq = 0;
      let previews = null; // per tool: { files } or { error }
      const list = h('div', { class: 'stack' });
      const go = h('button', { type: 'submit', class: remove ? 'btn btn-danger' : 'btn btn-primary', disabled: true });
      const names = tools.map(t => t.name).join(', ');
      const ready = () => previews ? tools.filter((t, i) => previews[i].files) : [];

      function render() {
        const ok = ready();
        go.disabled = busy || !previews || !ok.length;
        go.replaceChildren(remove ? 'Remove protection' : ok.length > 1 ? `Protect ${ok.length} tools` : `Protect ${(ok[0] || tools[0]).name}`);
        if (!previews) { list.replaceChildren(h('p', { class: 'muted' }, 'Working out what will be written…')); return; }
        list.replaceChildren(...tools.map((t, i) => {
          const p = previews[i];
          return h('div', { class: 'stack' },
            tools.length > 1 ? h('h4', {}, t.name) : null,
            p.error ? h('div', { class: 'callout bad' }, remove ? 'This cannot be removed right now. ' : 'This tool cannot be protected right now. ', p.error)
              : p.files.length ? p.files.map(fileView)
              : h('p', { class: 'muted' }, remove ? 'There is nothing of AgentWarden\'s left to remove.' : 'Nothing needs to be written: the files are already as they should be.'),
            !remove && !p.error && (t.limits || []).length
              ? h('details', {}, h('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px' }, `What AgentWarden cannot do in ${t.name}`), h('ul', {}, t.limits.map(l => h('li', {}, l)))) : null);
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
        const failed = [];
        let last = null;
        try {
          if (ok.length === 1) last = await api('POST', `/api/integrations/${enc(ok[0].id)}/${remove ? 'unprotect' : 'protect'}`, { skill });
          else for (const r of await api('POST', '/api/integrations/protect', { ids: ok.map(t => t.id), skill })) if (!r.ok) failed.push(`${(tools.find(t => t.id === r.id) || { name: r.id }).name}: ${r.error || 'not protected'}`);
        } catch (err) {
          busy = false; render();
          load(true); // one of several files may have been written before the error
          toast('error', remove ? 'Couldn\'t remove the protection' : 'Couldn\'t protect ' + names, err.message, 'Each file is either changed completely or left as it was. The list shows how things stand now.');
          return;
        }
        close(true);
        await load(true);
        const hint = ok.length === 1 ? ok[0].restart_hint : 'Close the tools and start them again so they read the changed settings.';
        if (failed.length) toast('error', 'Some tools were not protected', failed.join(' '), 'The other tools were protected. Open "Details and limits" of a tool to see what is wrong.');
        else if (remove) toast('ok', `Protection removed from ${names}`, 'AgentWarden no longer checks what it does.' + (skill && last && last.skill ? ' The safety skill stays for now, because another protected tool reads the same folder.' : ''));
        else {
          // A tool can be set up and still wait for the person (Codex wants its hooks approved).
          const waiting = (state.list || []).filter(t => t.status === 'needs_attention' && ok.some(o => o.id === t.id));
          if (waiting.length) toast('warn', `${waiting.map(t => t.name).join(', ')}: one more step`, waiting[0].next_step || 'Open "Details and limits" to see what is missing.');
          if (ok.length > waiting.length) toast('ok', ok.length - waiting.length > 1 ? `${ok.length - waiting.length} tools are protected` : `${ok.find(o => !waiting.some(t => t.id === o.id)).name} is protected`, hint);
        }
      }

      render(); preview();
      return h('form', { class: 'dlg-body awi-dlg', onsubmit: ev => { ev.preventDefault(); submit(); } },
        h('h2', { id: 'dlgTitle' }, remove ? `Remove protection from ${names}` : tools.length > 1 ? 'Protect all AI tools' : `Protect ${names}`),
        h('p', { class: 'muted', style: 'margin:0' }, remove
          ? 'This takes out exactly what AgentWarden added. Everything else in the files stays as it is. Nothing is changed until you confirm.'
          : 'This is exactly what AgentWarden will write. Everything else in the files stays as it is, and a copy of each file is kept first. Nothing is changed until you confirm.'),
        h('label', { class: 'check' },
          h('input', { type: 'checkbox', checked: true, onchange: ev => { skill = ev.target.checked; preview(); } }),
          remove ? 'Also remove the safety skill' : 'Also add the safety skill (advice for the AI on working safely on your PC)'),
        list,
        h('div', { class: 'dlg-actions dlg-sticky' },
          h('button', { type: 'button', class: 'btn', autofocus: true, onclick: () => close(false) }, 'Cancel'), go));
    }, true);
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

  AW.integrations = { section, refresh: () => load(true), repaint: paint, list: () => state.list };

  // Until the Protection page exists, the section gets a page of its own so it can be reached.
  setTimeout(() => {
    if (AW.VIEWS.protection || AW.VIEWS.integrations) return;
    AW.registerPage('integrations', 'AI tools', { mount(el) { el.append(section()); } }, { icon: 'shield' });
  }, 0);
})();
