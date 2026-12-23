// AgentWarden dashboard: the "AI add-ons" page (supply chain check). Extends the dashboard
// only through window.AW. Names, paths and file text come from files someone else may have
// written, so every element is built with AW.h and text is only ever added as text.
// Nothing here opens a file with a program: a file's text is shown, or its path is copied.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, act, icon, card, slot, slotDiv, fmtAgo, fmtDateTime } = AW;
  const fold = AW.fold || ((key, label, ...kids) => h('details', {}, h('summary', {}, label), ...kids));
  const some = (n, one, many) => `${Number(n || 0).toLocaleString()} ${n === 1 ? one : many}`;

  const st = { data: null, at: 0, loading: false, error: null, showIgnored: false }; // data: the answer of GET /api/chain

  const TOOLS = {
    'claude-code': 'Claude Code', 'claude-desktop': 'Claude Desktop', vscode: 'VS Code', codex: 'Codex', copilot: 'GitHub Copilot',
    cursor: 'Cursor', grok: 'Grok', gemini: 'Gemini CLI', antigravity: 'Antigravity', any: 'Several AI tools',
  };
  const LEVEL = { high: ['Serious', 'sev-high'], medium: ['Worth a look', 'sev-medium'], info: ['Note', 'sev-info'] };

  async function load(force) {
    if (st.loading || AW.S.unauth || AW.S.online === false) return;
    const wait = st.data && st.data.scanning ? 1000 : 30000;
    if (!force && st.at && Date.now() - st.at < wait) return;
    st.loading = true;
    try {
      st.data = await api('GET', '/api/chain');
      st.error = null;
    } catch (err) {
      st.error = err.message || String(err);
    } finally {
      st.loading = false;
      st.at = Date.now();
      AW.renderChrome();
      setTimeout(AW.updateMounted, 0); // never re-render (and maybe load again) in the same task
      // While a check runs, look again soon, also when this page is not the one shown.
      if (st.data && st.data.scanning) setTimeout(() => load(), 1100);
    }
  }

  const findings = () => (st.data && st.data.findings) || [];
  const open = (level) => findings().filter(f => !f.ignored && (!level || f.severity === level));

  async function check(project) {
    const r = await act('start the check', () => api('POST', '/api/chain/scan', project ? { project } : {}));
    if (!r) return;
    if (r.started === false) {
      AW.toast('warn', 'A check is already running', 'This one was not started. Wait until the running check is through, then start it again.');
      return load(true);
    }
    if (st.data) st.data.scanning = true;
    AW.updateMounted();
    setTimeout(() => load(true), 400);
  }

  async function checkProject() {
    const path = await AW.promptDialog({
      title: 'Check a project', label: 'Folder of the project', confirm: 'Check this folder',
      hint: 'The full path, for example C:\\Users\\you\\code\\my-project. Only folders on this PC\'s own disk.',
    });
    if (path && path.trim()) check(path.trim());
  }

  async function ignore(f) {
    const changed = f.rule === 'changed';
    const reason = await AW.promptDialog({
      title: changed ? 'You made this change?' : 'Ignore this finding?',
      label: changed ? 'What changed, in your words' : 'Why is this fine?',
      hint: changed ? 'AgentWarden then treats what is there now as known. It tells you again if it changes once more.'
        : 'The finding is hidden until what it is about changes: the server or hook, or anything in the file for a script or a rules file. Your note stays on this PC.',
      confirm: changed ? 'Yes, I made this change' : 'Ignore it',
    });
    if (reason == null) return;
    if (await act('save that', () => api('POST', '/api/chain/ignore', { id: f.id, reason }))) load(true);
  }

  // One answer for many findings of the same kind.
  async function ignoreAll(list) {
    const changed = list[0].rule === 'changed', n = list.length;
    const reason = await AW.promptDialog({
      title: changed ? `You made these ${n} changes?` : `Ignore these ${n} findings?`,
      label: changed ? 'What changed, in your words' : 'Why are these fine?',
      hint: 'Each one shows again when what it is about changes. Your note stays on this PC.',
      confirm: changed ? 'Yes, I made these changes' : `Ignore all ${n}`,
    });
    if (reason == null) return;
    await act('save that', async () => {
      for (const f of list) await api('POST', '/api/chain/ignore', { id: f.id, reason });
      return true;
    });
    load(true);
  }

  async function unignore(f) {
    if (await act('show the finding again', () => api('DELETE', '/api/chain/ignore/' + encodeURIComponent(f.id)))) load(true);
  }

  async function showFile(f) {
    const r = await act('show the file', () => api('GET', '/api/chain/file/' + encodeURIComponent(f.id)));
    if (!r) return;
    AW.openDialog(close => h('div', { class: 'dlg-body' },
      h('h2', {}, 'Text of ' + AW.base(r.path)),
      h('p', { class: 'muted mono' }, r.path),
      h('p', { class: 'faint' }, 'Shown as text only; the file is not opened with any program. Characters you would not see are written out, like ⟦U+200B⟧. Keys and passwords AgentWarden recognises are replaced.'),
      h('pre', { class: 'json', tabindex: '0' }, r.text),
      h('div', { class: 'dlg-actions' }, h('button', { type: 'button', class: 'btn btn-primary', autofocus: true, onclick: () => close(null) }, 'Close'))), true);
  }

  async function copyPath(path) {
    try {
      await navigator.clipboard.writeText(path);
      AW.toast('ok', 'Path copied', 'Paste it into the address bar of a File Explorer window to go to the file.');
    } catch (_) {
      AW.toast('error', 'Couldn\'t copy the path', path);
    }
  }

  async function trust(p, untrusted) {
    if (untrusted) {
      const yes = await AW.confirmDialog({
        title: 'Do not trust this project?', confirm: 'Do not trust it', danger: false,
        body: [p.path, 'AgentWarden then asks you before every risky action in this folder, even where your settings allow it. Risky means: upload, read keys or passwords, run a download, change system settings, open an unknown site, delete files. You can undo this at any time.'],
      });
      if (!yes) return;
    }
    const body = { path: p.path, state: untrusted ? 'untrusted' : 'trusted' };
    if (await act('change that', () => api('PUT', '/api/chain/projects', body))) load(true);
  }

  function findingRow(f) {
    const [label, cls] = LEVEL[f.severity] || LEVEL.info;
    const where = (TOOLS[f.tool] || 'An AI tool') + (f.project ? ', project ' + AW.base(f.project) : ', your own settings');
    return h('div', { class: 'callout' + (f.ignored ? '' : f.severity === 'high' ? ' bad' : f.severity === 'medium' ? ' warn' : ''), key: f.id },
      h('div', { class: 'stack' },
        h('div', { class: 'row' }, h('span', { class: 'badge sev ' + cls }, label),
          f.change ? h('span', { class: 'badge' }, f.change === 'new' ? 'New since the last check' : 'Changed since the last check') : null,
          h('strong', {}, f.plain)),
        h('div', { class: 'muted' }, f.why),
        h('div', {}, h('strong', {}, 'What you can do: '), f.do),
        f.excerpt ? h('pre', { class: 'json', 'aria-label': 'From the file' }, f.excerpt) : null,
        h('div', { class: 'path' }, where + ' · ' + f.file),
        f.ignored ? h('div', { class: 'muted' }, 'You ignored this ' + fmtAgo(f.ignored.ts) + ': ' + f.ignored.reason) : null,
        h('div', { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ch-show-' + f.id, onclick: () => showFile(f) }, icon('eye'), 'Show the file\'s text'),
          h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ch-copy-' + f.id, onclick: () => copyPath(f.file) }, icon('file'), 'Copy path'),
          f.ignored ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ch-ign-' + f.id, onclick: () => unignore(f) }, 'Stop ignoring')
            : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ch-ign-' + f.id, onclick: () => ignore(f) }, f.rule === 'changed' ? 'I made this change' : 'Ignore…'))));
  }

  function headCard() {
    const d = st.data;
    const s = d && d.summary;
    let status;
    if (st.error && !d) status = h('p', { class: 'muted' }, 'The check\'s results could not be loaded: ' + st.error);
    else if (!d) status = h('p', { class: 'muted' }, 'Loading…');
    else if (d.scanning) status = h('p', { class: 'muted' }, 'Checking… This reads files only and takes a few seconds.');
    else if (!d.last_scan) status = h('p', { class: 'muted' }, 'Not checked yet.');
    else status = h('p', { class: 'muted', title: fmtDateTime(d.last_scan) }, `Last checked ${fmtAgo(d.last_scan)}: ${some(s.files, 'file', 'files')} read, ${s.items ? some(s.items, 'connected tool, start-up command or skill', 'connected tools, start-up commands and skills') + ' found' : 'no connected tools, start-up commands or skills found'}.`);
    const stopped = d && (d.scopes || []).filter(x => x.stopped);
    // The buttons are in the card's body, where they wrap on a narrow screen.
    return card('What your AI tools load', 'search', null,
      h('p', {}, 'AI tools load extra parts when they start: connected tools (MCP servers), skills, start-up commands (hooks) and rules files. Whoever changes those files changes what your AI tool does. AgentWarden reads them, never runs them, and shows what looks risky.'),
      status,
      h('div', { class: 'row', style: 'margin-top:12px' },
        h('button', { type: 'button', class: 'btn btn-primary', 'data-fkey': 'ch-all', disabled: d && d.scanning, onclick: () => check() }, icon('refresh'), 'Check my AI tools'),
        h('button', { type: 'button', class: 'btn', 'data-fkey': 'ch-one', disabled: d && d.scanning, onclick: checkProject }, icon('folder'), 'Check a project…')),
      ((d && d.problems) || []).map(text => h('div', { class: 'callout bad', style: 'margin-top:12px' }, text)),
      (stopped || []).map(x => h('div', { class: 'callout warn', style: 'margin-top:12px' }, (x.scope === 'user' ? 'Your own settings: ' : x.name + ': ') + x.stopped)));
  }

  function findingsCard() {
    const d = st.data;
    if (!d || !d.last_scan) return null;
    const shown = open(), hidden = findings().filter(f => f.ignored);
    const more = d.summary.more_findings ? h('p', { class: 'muted' }, `${d.summary.more_findings} more findings are not listed: the list holds 500 per place checked. Fix some of these and check again.`) : null;
    const none = !shown.length ? h('p', {}, icon('check'), ` Nothing risky found in what was read (${some(d.summary.files, 'file', 'files')}).`) : null;
    const toggle = hidden.length ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { st.showIgnored = !st.showIgnored; AW.updateMounted(); } },
      st.showIgnored ? 'Hide what you ignored' : `Show what you ignored (${hidden.length})`) : null;
    return card('Findings', 'alert', toggle,
      h('div', { class: 'stack' }, none, grouped(shown), more, st.showIgnored ? hidden.map(findingRow) : null));
  }

  // Three or more "worth a look" findings of one kind (often: every server that is started
  // with npx and no fixed version) are folded into one line, so that the others stand out.
  function grouped(list) {
    const same = f => list.filter(x => x.severity === 'medium' && x.rule === f.rule);
    const done = {};
    return list.map(f => {
      const group = f.severity === 'medium' ? same(f) : [];
      if (group.length < 3) return findingRow(f);
      if (done[f.rule]) return null;
      done[f.rule] = true;
      const all = f.rule === 'changed' ? `I made all ${group.length} changes` : `Ignore all ${group.length}…`;
      return h('div', { class: 'callout warn', key: 'group-' + f.rule },
        h('div', { class: 'stack' },
          h('div', { class: 'row' }, h('span', { class: 'badge sev sev-medium' }, 'Worth a look'), h('strong', {}, `${group.length} findings of the same kind`)),
          h('div', { class: 'muted' }, f.why),
          h('div', {}, h('strong', {}, 'What you can do: '), f.do),
          h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn btn-sm', onclick: () => ignoreAll(group) }, all)),
          fold('chain-group-' + f.rule, 'Show each of them', h('div', { class: 'stack' }, group.map(findingRow)))));
    });
  }

  function projectsCard() {
    const list = (st.data && st.data.projects) || [];
    if (!list.length) return null;
    return card('Projects', 'folder', null,
      h('p', { class: 'muted' }, 'AgentWarden looks at a project when a protected AI tool starts working in it, and when you check it here. If you do not trust a project, for example one you just downloaded, say so: AgentWarden then asks you before every risky action there.'),
      h('div', { class: 'items', style: 'margin-top:14px' }, list.map(p => h('div', { class: 'stack', style: 'gap:4px', key: p.path },
        h('div', { class: 'row' }, h('strong', {}, p.name), p.state === 'untrusted' ? h('span', { class: 'badge sev sev-medium' }, 'Not trusted') : null,
          p.high ? h('span', { class: 'badge sev sev-high' }, p.high + ' serious') : null, p.medium ? h('span', { class: 'badge sev sev-medium' }, p.medium + ' worth a look') : null),
        h('div', { class: 'path' }, p.path),
        h('div', { class: 'hint' }, !p.last_scan ? 'Not checked yet' : 'Checked ' + fmtAgo(p.last_scan) + (p.stopped ? ', not completely' : '')
          + (p.thorough ? '' : '. That was the quick look when an AI tool started here; "Check again" looks further.')),
        // On a line of their own, so they wrap below the name on a narrow screen.
        h('div', { class: 'row', style: 'margin-top:4px' },
          h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ch-again-' + p.path, disabled: st.data.scanning, onclick: () => check(p.path) }, p.last_scan ? 'Check again' : 'Check it'),
          p.state === 'untrusted' ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ch-trust-' + p.path, onclick: () => trust(p, false) }, 'Trust this project again')
            : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ch-trust-' + p.path, onclick: () => trust(p, true) }, 'Do not trust this project'))))));
  }

  function checkedCard() {
    const d = st.data;
    if (!d) return null;
    const c = d.caps || {};
    const scopes = (d.scopes || []).map(x => h('div', { class: 'stack', key: x.root || 'user' },
      h('strong', {}, x.scope === 'user' ? 'Your own AI tool settings' : 'Project ' + x.name),
      h('div', { class: 'muted' }, `${some(x.files, 'file', 'files')} read in ${x.ms} ms` + (x.reused ? `, ${x.reused} of them unchanged since the last check` : '')
        + (x.thorough ? '' : '. This was the quick look when an AI tool started here.')),
      x.checked_files.length ? h('pre', { class: 'json' }, x.checked_files.join('\n')) : h('div', { class: 'muted' }, 'No file of an AI tool was found here.'),
      x.not_checked.length ? h('div', {}, h('div', { class: 'muted' }, 'Not checked:'), h('pre', { class: 'json' }, x.not_checked.join('\n'))) : null));
    return fold('chain-checked', 'What was checked, and what was not',
      h('div', { class: 'stack' },
        h('p', {}, 'Checked: the settings, lists of connected tools, start-up commands, skills and rules files of Claude Code, Claude Desktop, Codex, GitHub Copilot, VS Code, Cursor, Grok, Gemini CLI and Antigravity, in your own settings and in projects.'),
        h('p', {}, 'Where each tool keeps these files is taken from the tool\'s own documentation. AgentWarden has not yet been tried with every one of these programs installed, so a tool may load a file from a place that is not on this list.'),
        h('p', {}, `One check reads at most ${c.files} files of up to ${c.file_kb} KB each (a tool\'s settings file up to ${c.settings_mb} MB; ${c.total_mb} MB in all), looks at up to ${c.entries} files and folders, searches ${c.depth} folders deep for rules files and stops after ${c.seconds} seconds. If it stops early, it says so above. A file that is too big, locked or a link is listed as a finding.`),
        h('p', {}, 'Not checked: what a package or server does once it runs (nothing is installed or run to look inside), whether a version has a known security problem (AgentWarden ships no such list), editor extensions, Docker images, folders with other people\'s packages such as node_modules, and anything on a network drive or behind a link.'),
        scopes));
  }

  const view = {
    mount(el) {
      el.append(h('h1', {}, 'AI add-ons'), slotDiv('head'), slotDiv('findings'), slotDiv('projects'), slotDiv('checked'));
      load(true);
    },
    update(el) {
      load();
      slot(el, 'head', headCard());
      slot(el, 'findings', findingsCard());
      slot(el, 'projects', projectsCard());
      slot(el, 'checked', checkedCard());
    },
  };

  AW.registerPage('chain', 'AI add-ons', view, {
    icon: 'search',
    order: 20,
    badge: () => { const n = open('high').length; return n ? h('span', { class: 'count hot' }, String(n)) : null; },
  });

  // For other pages. Everything returns null when there is nothing to say.
  AW.chain = {
    // A row for "Needs your decision" on the Protection page.
    notice() {
      const n = open('high').length;
      return n ? { id: 'high', title: n === 1 ? 'One thing your AI tools load looks risky' : `${n} things your AI tools load look risky`,
        text: open('high')[0].plain + (n > 1 ? ` And ${n - 1} more.` : ''), detail: open('high')[0].file,
        buttons: [{ id: 'open', label: n === 1 ? 'Look at it' : 'Look at them', icon: 'eye', onclick: () => AW.goPage('chain') }] } : null;
    },
    // A card for the Protection page: only when something serious is open.
    card() {
      const n = open('high').length;
      if (!n) return null;
      return card('AI add-ons', 'alert', h('button', { type: 'button', class: 'btn btn-sm', onclick: () => AW.goPage('chain') }, 'Look at ' + (n === 1 ? 'it' : 'them')),
        h('p', {}, n === 1 ? 'One thing your AI tools load looks risky.' : `${n} things your AI tools load look risky.`));
    },
    // A small mark for a project folder the person does not trust.
    badge(path) {
      const key = String(path || '').replace(/[\\/]+$/, '').toLowerCase();
      const p = ((st.data && st.data.projects) || []).find(x => x.path.toLowerCase() === key);
      return p && p.state === 'untrusted' ? h('span', { class: 'badge sev sev-medium' }, 'Not trusted') : null;
    },
    // The project marked "not trusted" that holds this folder (or is it), or null: what to
    // take the mark off when the person says "Trust this project again".
    markedFor(path) {
      const key = String(path || '').replace(/[\\/]+$/, '').toLowerCase();
      if (!key) return null;
      return ((st.data && st.data.projects) || []).find(x => x.state === 'untrusted' && (key === x.path.toLowerCase().replace(/[\\/]+$/, '') || key.startsWith(x.path.toLowerCase().replace(/[\\/]+$/, '') + '\\'))) || null;
    },
    open: () => AW.goPage('chain'),
    refresh: () => load(true),
  };

  load(true);
})();
