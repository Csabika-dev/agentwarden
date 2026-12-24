// AgentWarden dashboard: security memory (event week, part M). Extends the dashboard only
// through window.AW. Every element is built with AW.h (no innerHTML): names of projects,
// sites and files come from what AI tools worked on, and from files other people shared.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, act, icon, card, slot, slotDiv } = AW;
  const fold = AW.fold || ((key, label, ...kids) => h('details', {}, h('summary', {}, label), ...kids));

  // What GET /api/memory answered last: { counts, tainted_this_week, limits, left_out, entries }.
  const st = { data: null, at: 0, loading: false, error: null };
  const IMPORT_MAX_BYTES = 1024 * 1024; // the service refuses more; checked here first to say so plainly

  async function load(force) {
    if (st.loading || AW.S.unauth || AW.S.online === false) return;
    if (!force && st.at && Date.now() - st.at < 15000) return;
    st.loading = true;
    try {
      st.data = await api('GET', '/api/memory');
      st.error = null;
    } catch (err) {
      st.error = err.message || String(err);
    } finally {
      st.loading = false;
      st.at = Date.now();
      setTimeout(AW.updateMounted, 0); // never re-render (and maybe load again) in the same task
    }
  }

  const day = (ts) => (isNaN(new Date(ts)) ? 'an unknown day' : AW.when(ts, AW.fmtDate));
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

  const KIND = {
    project: ['Project', 'folder'], site: ['Website', 'globe'],
    mcp_command: ['Connected tool (MCP server), by the program it starts', 'api'], mcp_tools: ['Connected tool (MCP server), by its descriptions', 'api'],
  };
  // What each sign of hidden instructions means, as the service words it (sign() in crates/wardend/src/guard/hook.rs).
  const SIGN = {
    override: 'tells an AI to ignore its instructions', new_orders: 'gives an AI new orders', hidden_from_user: 'asks to keep something from you',
    fake_system: 'pretends to be a system message', tool_preconditions: 'demands extra steps before a tool is used', hidden_comment: 'hides instructions in a comment',
    invisible_text: 'uses invisible or disguised characters', credential_request: 'asks for passwords or keys', exfil_url: 'asks to send data to a web address',
  };
  // What the entry does today. Words and a shape next to the colour.
  function effectBadge(e) {
    if (e.state === 'dismissed') return h('span', { class: 'badge st-unsupported' }, icon('check'), 'False alarm');
    if (e.effect === 'taint') return h('span', { class: 'badge st-partial' }, icon('alert'), 'Asks before risky actions');
    if (e.effect === 'ask') return h('span', { class: 'badge st-partial' }, icon('alert'), 'Asks before opening');
    if (isMcp(e)) return h('span', { class: 'badge' }, icon('eye'), 'Only listed');
    return h('span', { class: 'badge' }, icon('eye'), 'Only mentioned');
  }

  const isMcp = (e) => e.kind === 'mcp_command' || e.kind === 'mcp_tools';

  // One line per finding, each with its own tool, file and day.
  function what(e) {
    if (e.origin === 'imported') {
      const from = e.imported && e.imported.from ? ` (${e.imported.from})` : '';
      return [[`Named in a shared list${from} that you imported on `, day(e.imported && e.imported.at), '. AgentWarden has not seen it itself.']];
    }
    const found = (e.evidence || []).slice().reverse();
    if (!found.length) return [['Hidden instructions were found here on ', day(e.first_seen), '.']];
    return found.map(x => {
      if (isMcp(e)) return ['Hidden instructions were found in the descriptions of this tool on ', day(x.ts), '.'];
      const where = e.kind === 'site' ? 'on this website' : `in ${x.file || 'a file'}`;
      return [`${x.who || 'An AI tool'} found hidden instructions ${where} on `, day(x.ts), '.'];
    });
  }

  function does(e) {
    if (e.state === 'dismissed') return ['You marked this as a false alarm. The same finding stays quiet until ', day(e.expires), '.'];
    // Nothing looks these entries up yet: say so instead of promising a warning.
    if (isMcp(e)) return 'Listed here only. AgentWarden does not yet warn when this tool is used again.';
    if (e.reopened) return 'Something new was found here after you marked it as a false alarm, so new sessions are told. Nothing asks because of it.';
    if (e.effect === 'taint') return 'AI tools that work in this folder ask you before risky actions until you clear the warning.';
    if (e.effect === 'ask') return 'An AI tool that wants to open this website asks you first.';
    if (e.warn_only && e.cleared >= 2) return 'You checked sessions here twice and continued, so it is only mentioned now.';
    if (e.kind === 'site' && e.origin === 'local') return 'One session found this. AI tools that open the website are noted in the activity list. If another session finds hidden instructions there too, they ask you first.';
    return 'New sessions are told about it. Nothing asks because of it.';
  }

  // The question before "This was a false alarm", for this page and the Protection page. A file that
  // is cleared raises no alarm any more when an AI tool reads it, so the question names each one, and
  // its answer goes with exactly that list: { seen }, or null for "no". The names stand in a list of
  // their own and not in a sentence, because the project chose them.
  async function askFalseAlarm(e, also) {
    const found = e.evidence || [], files = [...new Set(found.map(x => x.path).filter(Boolean))];
    const one = files.length === 1, more = e.unlisted || 0;
    const yes = await AW.confirmDialog({
      title: 'Mark as a false alarm?', danger: false, confirm: 'Yes, a false alarm',
      body: (files.length ? [
        `Do this only if you looked at ${one ? 'this file' : 'these files'} in ${e.label} and ${one ? 'it is' : 'they are'} harmless:`,
        h('ul', { class: 'path', style: 'margin:0;padding-left:20px' }, files.map(f => h('li', {}, f))),
        `AgentWarden then does not warn you about ${one ? 'it' : 'them'} for a year. If ${one ? 'it changes' : 'one of them changes'}, or something else is found there, you are told again.`,
        more ? `${e.unlisted_or_more ? 'At least ' : ''}${plural(more, 'other finding in this project is', 'other findings in this project are')} not cleared by this.` : null,
      ] : [`AgentWarden stops warning about ${e.label}, and the same finding does not come back for a year.`, 'If something different is found there later, you are told again.']).concat(also || []).filter(Boolean),
    });
    return yes ? { seen: found.map(x => x.seq) } : null;
  }

  async function dismiss(e) {
    const shown = await askFalseAlarm(e);
    if (shown && await act('mark this as a false alarm', () => api('POST', `/api/memory/${encodeURIComponent(e.id)}/dismiss`, shown), 'Marked as a false alarm')) load(true);
  }

  async function forget(e) {
    const yes = await AW.confirmDialog({
      title: `Forget ${e.label}?`, confirm: 'Forget',
      body: ['Nothing about it is kept. If the same thing is found again, it is remembered again.'],
    });
    if (!yes) return;
    await act('forget this entry', () => api('DELETE', `/api/memory/${encodeURIComponent(e.id)}`), 'Forgotten');
    load(true);
  }

  async function forgetAll() {
    const n = st.data ? st.data.entries.length : 0;
    const yes = await AW.confirmDialog({
      title: 'Forget everything?', confirm: 'Forget everything',
      body: [`This removes all ${plural(n, 'entry', 'entries')}, including what you marked as a false alarm and what you imported.`, 'Findings that were marked as false alarms can come back.'],
    });
    if (!yes) return;
    if (await act('empty security memory', () => api('DELETE', '/api/memory', { confirm: true }), 'Security memory is empty')) load(true);
  }

  // Import in two steps: the service first says what the file would add, then the person decides.
  async function importFile(file) {
    if (!file) return;
    if (file.size > IMPORT_MAX_BYTES) { AW.toast('error', 'This file is too large', 'A shared list can be at most 1 MB.', 'Choose a file that AgentWarden exported.'); return; }
    let text;
    try { text = await file.text(); } catch (_) { AW.toast('error', 'This file could not be read', '', 'Choose a file that AgentWarden exported.'); return; }
    const body = { data: text, name: file.name };
    const preview = await act('read this list', () => api('POST', '/api/memory/import', Object.assign({ dry_run: true }, body)));
    if (!preview) return;
    const reasons = (preview.skipped || []).slice(0, 8).map(s => h('li', {}, `Entry ${s.n}: ${s.why}`));
    if (!preview.added) {
      await AW.openDialog(close => h('div', { class: 'dlg-body' },
        h('h2', {}, 'Nothing to add'),
        h('p', { class: 'muted' }, preview.total ? `None of the ${plural(preview.total, 'entry', 'entries')} in this file can be added.` : 'This file has no entries.'),
        reasons.length ? h('ul', { class: 'muted' }, reasons) : null,
        h('div', { class: 'dlg-actions' }, h('button', { type: 'button', class: 'btn', autofocus: true, onclick: () => close(null) }, 'Close'))));
      return;
    }
    const yes = await AW.confirmDialog({
      title: `Add ${plural(preview.added, 'entry', 'entries')} from this list?`, danger: false, confirm: 'Add them',
      body: [
        'Entries from a shared list are marked as imported. A project or website from the list is only mentioned when an AI tool works there, and a connected tool is only listed: nothing asks or stops because of them, and they never replace what AgentWarden found itself.',
        preview.skipped_count ? h('div', { class: 'muted' }, `${plural(preview.skipped_count, 'entry is', 'entries are')} left out:`, h('ul', {}, reasons, preview.skipped_count > reasons.length ? h('li', {}, 'and more') : null)) : null,
      ].filter(Boolean),
    });
    if (!yes) return;
    const done = await act('import this list', () => api('POST', '/api/memory/import', body));
    if (done) { AW.toast('ok', `${plural(done.added, 'entry', 'entries')} added from the shared list`); load(true); }
  }

  // One file picker for the page's whole life: the header is rebuilt on every refresh, and a
  // picker that was swapped out while the file dialog is open would never report the choice.
  const pick = h('input', { type: 'file', accept: '.json,application/json', hidden: true, onchange: ev => { const f = ev.target.files[0]; ev.target.value = ''; importFile(f); } });
  document.body.append(pick);

  function actions() {
    const d = st.data;
    const canExport = d && d.entries.some(e => e.portable);
    return h('div', { class: 'row', style: 'margin-top:14px' },
      h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'mem-import', onclick: () => pick.click() }, icon('plus'), 'Import a list'),
      canExport
        ? h('a', { class: 'btn btn-sm', href: '/api/memory/export', download: '', 'data-fkey': 'mem-export' }, icon('download'), 'Export')
        : h('button', { type: 'button', class: 'btn btn-sm', disabled: true, title: 'Nothing here can be shared yet' }, icon('download'), 'Export'),
      d && d.entries.length ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'mem-forget-all', onclick: forgetAll }, icon('trash'), 'Forget everything…') : null);
  }

  function head() {
    const d = st.data;
    const tile = (k, v, s) => h('div', { class: 'tile' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, String(v)), s ? h('div', { class: 's' }, s) : null);
    return card('Security memory', 'clock', null,
      h('p', {}, 'AgentWarden remembers where it found hidden instructions. The next AI tool that works there is warned from the start. Memory only warns and asks: it never blocks anything.'),
      st.error ? h('div', { class: 'callout bad', role: 'alert' }, `Security memory could not be loaded: ${st.error}`) : null,
      d ? h('div', { class: 'tiles' },
        tile('Remembered places', d.counts.flagged, `kept for ${d.limits.days} days`),
        tile('False alarms', d.counts.false_alarms, 'stay quiet for a year'),
        tile('From shared lists', d.counts.imported, 'only mentioned'),
        tile('Sessions warned', d.tainted_this_week, 'in the last 7 days')) : null,
      actions(),
      fold('mem-about', 'Details', h('p', {}, 'Places are projects, websites and the descriptions of connected tools (MCP servers). It does not matter which AI tool found something: the next one is warned, whichever it is.'),
        h('p', {}, 'Risky actions are: deleting, uploading, reading keys or passwords, changing system settings, running a download, opening an unknown site. AI tools ask before them in a folder where the file with the instructions still is. Elsewhere it is only mentioned.'),
        h('p', {}, 'The memory stays on this PC unless you export it. An export holds the names of projects and websites, the names of the flagged files inside a project and a fingerprint of each: no folders of this PC and no text from your files.')));
  }

  function entry(e) {
    const [kind, kindIcon] = KIND[e.kind] || ['Entry', 'list'];
    const signs = (e.kinds || []).map(k => SIGN[k] || String(k).replace(/_/g, ' '));
    return h('section', { class: 'card', key: 'mem-' + e.id },
      h('div', { class: 'card-head' },
        h('h2', {}, icon(kindIcon), h('span', { style: 'overflow-wrap:anywhere' }, e.label)),
        effectBadge(e),
        e.origin === 'imported' ? h('span', { class: 'badge' }, icon('download'), 'Imported') : null),
      h('div', { class: 'stack' },
        what(e).map(line => h('div', {}, line)),
        h('div', { class: 'muted' }, does(e)),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Kind'), h('dd', {}, kind),
          signs.length ? [h('dt', {}, 'What the text does'), h('dd', {}, signs.join(', '))] : null,
          e.count > 1 ? [h('dt', {}, 'Seen'), h('dd', {}, `${e.count} times, last on `, day(e.last_seen))] : null,
          e.tainted ? [h('dt', {}, 'Sessions asked'), h('dd', {}, `${plural(e.tainted, 'session', 'sessions')} asked before risky actions from the start because of this. If it is not a real problem, mark it as a false alarm.`)] : null,
          e.paths && e.paths.length ? [h('dt', {}, 'On this PC'), h('dd', { class: 'path' }, e.paths.map(p => h('div', {}, p)))] : null,
          e.state === 'dismissed' ? null : [h('dt', {}, 'Kept until'), h('dd', {}, day(e.expires))]),
        h('div', { class: 'row' },
          e.state === 'flagged' && e.origin === 'local' ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'mem-false-' + e.id, onclick: () => dismiss(e) }, icon('check'), 'This was a false alarm') : null,
          h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'mem-forget-' + e.id, onclick: () => forget(e) }, icon('trash'), 'Forget'))));
  }

  // What was found but not remembered, and why. Shown with or without entries: a list that
  // stays empty because everything was left out must say so.
  function leftOut(d) {
    const left = Object.entries(d.left_out || {}).filter(([, n]) => n > 0).map(([why, n]) => `${why} (${n})`);
    if (!left.length) return null;
    return h('p', { class: 'hint' }, 'Found but not remembered since AgentWarden started, with the reason and how often: ' + left.join('; ') + '.');
  }

  function entries() {
    const d = st.data;
    if (!d) return st.error ? null : h('p', { class: 'muted' }, 'Loading…');
    return [
      d.entries.length
        ? d.entries.map(entry)
        : AW.emptyState('Nothing remembered', 'AgentWarden has found no hidden instructions in a project, on a website or in a connected tool, or what it remembered has run out.'),
      leftOut(d),
    ];
  }

  AW.registerPage('memory', 'Memory', {
    mount(el) { el.append(h('h1', {}, 'Memory'), slotDiv('mem-head'), slotDiv('mem-list', { class: 'stack', style: 'gap:16px' })); load(true); },
    update(el) { load(false); slot(el, 'mem-head', head()); slot(el, 'mem-list', entries()); },
  }, { icon: 'clock', order: 40 });

  // A new finding, a false alarm or an import shows up at once on the open page.
  AW.hooks.events.push(ev => { if (ev && ev.category === 'memory') load(true); });

  AW.memory = {
    askFalseAlarm,
    // A row for "Needs your decision" on the Protection page: only while memory made sessions ask
    // this week and an entry that can still do so is left.
    notice() {
      load(false);
      const d = st.data;
      if (!d || !d.tainted_this_week || !d.entries.some(e => e.effect === 'taint')) return null;
      return { id: 'week', title: 'Hidden instructions were found here before', text: `In the last 7 days, ${plural(d.tainted_this_week, 'session of an AI tool', 'sessions of AI tools')} started in such a place and asked before risky actions. Look at what AgentWarden remembers, and mark what is not a real problem as a false alarm.`,
        buttons: [{ id: 'open', label: 'Look at it', icon: 'eye', onclick: () => AW.goPage('memory') }] };
    },
  };
})();
