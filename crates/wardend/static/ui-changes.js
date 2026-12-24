// Dashboard add-on for the changes feature ("Changes" tab + overview card).
// Uses only the window.AW API defined in index.html. Every name shown here comes
// from a folder the agent could write, so it is always inserted as text (AW.h),
// never as HTML.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, act, toast, icon, card, slot, slotDiv, confirmDialog, fmtBytes, fmtDateTime, fmtTime, fmtSeconds, fmtAt, fmtWas, qs } = AW;

  // ------------------------------------------------------------------ styles (static, no data)
  document.head.append(h('style', {}, `
.chg-sum { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 4px 0 10px; }
.chg-chip { display: inline-flex; align-items: center; gap: 5px; padding: 2px 9px; border-radius: 999px; font-size: 12.5px; font-weight: 600; border: 1px solid var(--border-strong); background: var(--panel-2); }
.chg-created { color: var(--ok); } .chg-modified { color: var(--warn); } .chg-deleted { color: var(--danger-strong); }
.chg-folder { margin-top: 14px; }
.chg-folder > .chg-fhead { display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; padding: 6px 0; border-bottom: 1px solid var(--border); }
.chg-folder > .chg-fhead h3 { margin: 0; font-size: 14px; color: var(--muted); }
.chg-row { display: grid; grid-template-columns: 86px minmax(0,1fr) auto auto; gap: 8px; align-items: center; padding: 5px 6px; border-bottom: 1px solid var(--border); font-size: 13px; }
.chg-row[aria-current="true"] { background: var(--accent-soft); }
.chg-row .chg-path { background: none; border: 0; color: var(--text); text-align: left; cursor: pointer; font: 12.5px/1.4 var(--mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; padding: 2px 0; }
.chg-row .chg-path:hover { text-decoration: underline; }
.chg-row .chg-size { color: var(--faint); font-size: 12px; white-space: nowrap; }
.chg-kind { display: inline-flex; align-items: center; gap: 4px; font-size: 12px; font-weight: 600; }
.chg-kind svg { width: 14px; height: 14px; }
.chg-diff { font: 12.5px/1.45 var(--mono); border: 1px solid var(--border); border-radius: var(--radius-sm); overflow: auto; max-height: 70vh; background: var(--bg); }
.chg-hunk { padding: 3px 8px; color: var(--muted); background: var(--panel-2); border-top: 1px solid var(--border); font-family: var(--font); font-size: 12px; }
.chg-hunk:first-child { border-top: 0; }
.chg-line { display: grid; grid-template-columns: 44px 44px 16px minmax(0,1fr); white-space: pre-wrap; word-break: break-all; }
.chg-line .no { color: var(--faint); text-align: right; padding-right: 6px; user-select: none; }
.chg-line .sg { user-select: none; text-align: center; }
.chg-line.add { background: var(--ok-soft); } .chg-line.add .sg { color: var(--ok); }
.chg-line.del { background: var(--danger-soft); } .chg-line.del .sg { color: var(--danger-strong); }
.chg-big { font-size: 26px; font-weight: 650; font-variant-numeric: tabular-nums; }
.chg-nc li { margin: 2px 0; }
.chg-nc ul { margin: 6px 0; padding-left: 20px; }
.chg-alone { grid-template-columns: minmax(0,1fr); }
.chg-tools > .row > select { width: auto; max-width: 100%; }
@media (max-width: 480px) {
  .chg-row { grid-template-columns: auto minmax(0,1fr) auto; gap: 2px 10px; padding: 8px 4px; }
  .chg-row .chg-path { grid-column: 1 / -1; grid-row: 1; white-space: normal; overflow-wrap: anywhere; }
  .chg-tools > .row > select { flex: 1 1 100%; }
}
`));

  // ------------------------------------------------------------------ state
  // Per sandbox: what the Changes tab shows. Separate small cache for the overview card.
  const ST = {};
  const OV = {};
  const st = id => ST[id] || (ST[id] = { data: null, loading: false, error: null, ck: '', thorough: false, sel: null, diff: null, diffLoading: false, diffError: null, busy: false, seq: 0 });
  const sbUrl = (sb, p) => `/api/sandboxes/${encodeURIComponent(sb.id)}${p}`;
  const isRunning = sb => sb && sb.status === 'running';
  const plural = (n, one, many) => `${Number(n || 0).toLocaleString()} ${Number(n) === 1 ? one : many}`;
  const KIND = {
    created: { label: 'New', icon: 'plus', cls: 'chg-created', verb: 'created' },
    modified: { label: 'Changed', icon: 'file', cls: 'chg-modified', verb: 'changed' },
    deleted: { label: 'Deleted', icon: 'trash', cls: 'chg-deleted', verb: 'deleted' },
  };

  // Short enough for the list on a phone. Two of the same minute show their seconds.
  function ckLabel(c, latestRunId, list) {
    if (!c) return '';
    const same = list.filter(x => fmtDateTime(x.created) === fmtDateTime(c.created)).length > 1;
    const when = same ? fmtDateTime(c.created).replace(fmtTime(c.created), fmtSeconds(c.created)) : fmtDateTime(c.created);
    if (c.reason === 'before_undo') return `Just before your undo (${when})`;
    return `Start of ${c.id === latestRunId ? 'latest run' : 'run'} (${when})${c.failed ? ', not saved' : ''}`;
  }
  /** The end of a long path, which is what tells two folders apart. The whole path goes into the title. */
  function pathEnd(p) {
    const end = /[\\/][^\\/]+[\\/][^\\/]+[\\/]?$/.exec(String(p || ''));
    return end && p.length > 48 ? '…' + end[0] : String(p || '');
  }
  function latestRun(list) {
    const runs = (list || []).filter(c => c.reason === 'run');
    return runs.length ? runs[runs.length - 1] : (list || [])[list.length - 1] || null;
  }

  async function load(sb, opts = {}) {
    const s = st(sb.id);
    const my = ++s.seq;
    s.loading = true; s.error = null;
    if (!opts.quiet) AW.updateMounted();
    try {
      const d = await api('GET', sbUrl(sb, '/changes?' + qs({ checkpoint: s.ck, thorough: s.thorough ? '1' : '' })));
      if (my !== s.seq) return;
      s.data = d;
      if (!s.ck) OV[sb.id] = { data: d, at: Date.now() }; // same comparison as the overview card
      // The selected file may have disappeared from the list (restored, undone).
      if (s.sel && !(d.changes || []).some(c => c.root === s.sel.root && c.path === s.sel.path)) { s.sel = null; s.diff = null; }
    } catch (err) {
      if (my !== s.seq) return;
      s.error = err.message;
      if (err.status === 404) { s.ck = ''; }
    }
    s.loading = false;
    AW.updateMounted();
  }

  async function loadOverview(sb) {
    const o = OV[sb.id] || (OV[sb.id] = { data: null, at: 0 });
    if (o.loading) return;
    o.loading = true;
    try { o.data = await api('GET', sbUrl(sb, '/changes')); o.error = null; } catch (err) { o.error = err.message; }
    o.at = Date.now(); o.loading = false;
    AW.updateMounted();
  }

  async function showDiff(sb, c) {
    const s = st(sb.id);
    s.sel = { root: c.root, path: c.path, change: c.change };
    s.diff = null; s.diffError = null; s.diffLoading = true;
    AW.updateMounted();
    try {
      const d = await api('GET', sbUrl(sb, '/changes/diff?' + qs({ root: c.root, path: c.path, checkpoint: s.ck })));
      if (!s.sel || s.sel.root !== c.root || s.sel.path !== c.path) return;
      s.diff = d;
    } catch (err) { s.diffError = err.message; }
    s.diffLoading = false;
    AW.updateMounted();
  }

  // ------------------------------------------------------------------ actions
  async function restoreFile(sb, c) {
    const s = st(sb.id);
    const name = c.display || c.path;
    const ck = s.data && s.data.checkpoint;
    const when = ck ? fmtDateTime(ck.created) : 'the checkpoint';
    const text = {
      created: { title: `Delete ${name}?`, body: [`The agent created this ${c.kind === 'link' ? 'link' : 'file'} during the run. It will be deleted.`, c.kind === 'link' ? 'Only the link is removed; what it points to is not touched.' : 'Download the changes first if you want to keep a copy of what the agent wrote.'], confirm: 'Delete it', danger: true },
      modified: { title: `Put ${name} back?`, body: [`The agent's version is replaced by the version from ${when}.`, 'The agent\'s version is not kept. Download the changes first if you may need it.'], confirm: 'Put it back', danger: true },
      deleted: { title: `Bring back ${name}?`, body: [`The file is restored as it was ${ck ? fmtAt(ck.created) : 'at the checkpoint'}.`], confirm: 'Bring it back', danger: false },
    }[c.change];
    if (!await confirmDialog(text)) return;
    s.busy = true; AW.updateMounted();
    const r = await act('restore the file', () => api('POST', sbUrl(sb, '/changes/restore'), { root: c.root, path: c.path, checkpoint: s.ck || undefined }));
    s.busy = false;
    if (r) toast('ok', c.change === 'created' ? 'Removed' : 'Restored', r.message || '');
    await load(sb, { quiet: true });
    if (s.sel && s.sel.root === c.root && s.sel.path === c.path) { s.sel = null; s.diff = null; AW.updateMounted(); }
  }

  async function undoAll(sb, data) {
    const s = st(sb.id);
    const d = data || s.data;
    const sum = (d && d.summary) || {};
    const ck = d && d.checkpoint;
    const when = ck ? fmtDateTime(ck.created) : 'the checkpoint';
    const toWhat = ck && ck.reason === 'before_undo' ? `how they were just before your undo ${fmtAt(ck.created)}` : `how they were when the run started (${when})`;
    const ok = await confirmDialog({
      title: 'Undo everything the agent changed?',
      body: [
        `Every file in the folders below is put back to ${toWhat}: ${plural(sum.created, 'new file is', 'new files are')} deleted, ${plural(sum.modified, 'changed file is', 'changed files are')} put back and ${plural(sum.deleted, 'deleted file is', 'deleted files are')} brought back.`,
        'Files the checkpoint did not cover are left as they are.',
        'AgentWarden first saves how things are now, so you can reverse this undo later: choose "Just before your undo" under "Compared with".',
      ],
      confirm: 'Undo everything',
    });
    if (!ok) return;
    s.busy = true; AW.updateMounted();
    const r = await act('undo the changes', () => api('POST', sbUrl(sb, '/changes/undo'), { checkpoint: (ck && ck.id) || undefined }));
    s.busy = false;
    if (r) {
      const msg = `${plural(r.restored, 'file', 'files')} put back, ${plural(r.removed, 'item', 'items')} removed.`;
      if ((r.kept || []).length || (r.errors || []).length) {
        toast('warn', 'Undo finished with exceptions', `${msg} ${plural((r.kept || []).length + (r.errors || []).length, 'item was', 'items were')} left as ${(r.kept || []).length + (r.errors || []).length === 1 ? 'it was' : 'they were'}. See the Activity tab for details.`);
      } else toast('ok', 'Changes undone', msg);
    }
    await load(sb, { quiet: true });
    loadOverview(sb);
  }

  async function pauseAgent(sb) {
    const r = await act('pause the agent', () => api('POST', sbUrl(sb, '/pause'), { reason: 'paused to review or undo changes' }), 'Agent paused');
    if (r) AW.refreshSandboxes();
  }

  // ------------------------------------------------------------------ pieces
  function kindBadge(c) {
    const k = KIND[c.change] || KIND.modified;
    return h('span', { class: 'chg-kind ' + k.cls }, icon(k.icon), c.kind === 'link' ? (c.change === 'created' ? 'New link' : 'Now a link') : k.label);
  }
  function sizeText(c) {
    if (c.kind === 'link') return 'link';
    if (c.change === 'created') return fmtBytes(c.new_size);
    if (c.change === 'deleted') return fmtBytes(c.old_size);
    return c.old_size === c.new_size ? fmtBytes(c.new_size) : `${fmtBytes(c.old_size)} → ${fmtBytes(c.new_size)}`;
  }
  function runningNote(sb) {
    if (!isRunning(sb)) return null;
    return h('div', { class: 'callout warn', style: 'margin-bottom:10px' },
      h('div', {}, h('strong', {}, 'The agent is running. '), 'This list follows what it does. To put files back, pause or stop the agent first.'),
      h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'chg-pause', onclick: () => pauseAgent(sb) }, icon('pause'), 'Pause agent')));
  }
  function restoreBtn(sb, c, s, fkey) {
    const blocked = isRunning(sb) || s.busy;
    const label = c.change === 'created' ? 'Delete' : c.change === 'deleted' ? 'Bring back' : 'Put back';
    return h('button', {
      type: 'button', class: 'btn btn-sm', 'data-fkey': fkey, disabled: blocked,
      title: isRunning(sb) ? 'Pause or stop the agent first' : (c.change === 'created' ? 'Delete what the agent created' : 'Restore the version from before the run'),
      'aria-label': `${label} ${c.display || c.path}`, onclick: () => restoreFile(sb, c),
    }, icon(c.change === 'created' ? 'trash' : 'restore'), label);
  }

  function changeList(sb, s) {
    const d = s.data;
    const rows = (d.changes || []);
    const roots = d.roots || [];
    if (d.checkpoint_failed) {
      return h('div', { class: 'callout warn', style: 'margin-top:10px' }, d.message || 'No checkpoint could be saved for this run, so its changes cannot be shown or undone.');
    }
    if (!rows.length && roots.every(r => !r.error && !r.gone)) {
      return h('p', { class: 'muted', style: 'margin:14px 0 4px' }, d.checkpoint && d.checkpoint.reason === 'before_undo'
        ? 'Nothing differs from how the files were just before your undo.'
        : 'No changes. The folders look exactly as they did when the run started.');
    }
    return roots.map(r => {
      const mine = rows.filter(c => c.root === r.key);
      const counts = [r.created ? `${r.created} new` : null, r.modified ? `${r.modified} changed` : null, r.deleted ? `${r.deleted} deleted` : null].filter(Boolean).join(' · ');
      const folders = [r.folders_created ? plural(r.folders_created, 'new folder', 'new folders') : null, r.folders_deleted ? plural(r.folders_deleted, 'deleted folder', 'deleted folders') : null].filter(Boolean).join(', ');
      return h('div', { class: 'chg-folder', key: 'f-' + r.key },
        h('div', { class: 'chg-fhead' }, icon('folder'), h('h3', {}, r.label), h('code', { class: 'faint', style: 'font-size:12px', title: r.path }, pathEnd(r.path)),
          h('span', { class: 'spacer' }), h('span', { class: 'muted', style: 'font-size:12.5px' }, counts || 'no changes')),
        r.error ? h('div', { class: 'callout bad', style: 'margin-top:6px' }, `Couldn't compare this folder: ${r.error}`) : null,
        r.gone ? h('div', { class: 'callout warn', style: 'margin-top:6px' }, 'This whole folder was deleted or moved away. Undo everything creates it again in the same place and puts the saved files back.') : null,
        folders ? h('p', { class: 'faint', style: 'font-size:12.5px;margin:4px 0' }, `Also: ${folders}. Undo everything takes care of folders too.`) : null,
        mine.map((c, i) => {
          const cur = s.sel && s.sel.root === c.root && s.sel.path === c.path;
          return h('div', { class: 'chg-row', key: 'r-' + c.root + '/' + c.path, 'aria-current': cur ? 'true' : 'false' },
            kindBadge(c),
            h('button', { type: 'button', class: 'chg-path', title: (c.note ? c.note + ' — ' : '') + (c.display || c.path), 'data-fkey': `chg-p-${r.key}-${i}`, onclick: () => showDiff(sb, c) }, c.display || c.path),
            h('span', { class: 'chg-size' }, sizeText(c), c.note ? h('span', { class: 'badge', style: 'margin-left:6px', title: c.note }, '!') : null),
            restoreBtn(sb, c, s, `chg-r-${r.key}-${i}`));
        }));
    });
  }

  // "Lines 12–18 (now)" for a block of the comparison; the old line numbers for a pure deletion.
  function hunkTitle(hk) {
    const [start, len, side] = hk.new_len ? [hk.new_start, hk.new_len, 'now'] : [hk.old_start, hk.old_len, 'before'];
    return len > 1 ? `Lines ${start}–${start + len - 1} (${side})` : `Line ${start} (${side})`;
  }

  function diffView(sb, s) {
    if (!s.sel) return h('p', { class: 'muted' }, 'Choose a file to see exactly what changed in it.');
    const c = (s.data && (s.data.changes || []).find(x => x.root === s.sel.root && x.path === s.sel.path)) || s.sel;
    const head = h('div', { class: 'row', style: 'margin-bottom:8px' },
      kindBadge(c), h('code', { style: 'font-size:12.5px;word-break:break-all' }, c.display || c.path), h('span', { class: 'spacer' }),
      c.change ? restoreBtn(sb, c, s, 'chg-diff-restore') : null);
    if (s.diffLoading) return [head, h('p', { class: 'muted' }, 'Loading…')];
    if (s.diffError) return [head, h('div', { class: 'callout bad' }, `Couldn't show this file: ${s.diffError}`)];
    const d = s.diff;
    if (!d) return head;
    const parts = [head, h('p', { class: 'muted', style: 'margin:0 0 8px' }, d.summary || '')];
    if (d.eol_note) parts.push(h('p', { class: 'hint faint', style: 'font-size:12.5px' }, d.eol_note));
    if (d.text && d.hunks && d.hunks.length) {
      parts.push(h('div', { class: 'chg-diff', 'aria-label': 'Line by line comparison' },
        d.hunks.map((hk, i) => [
          h('div', { class: 'chg-hunk', key: 'h' + i }, hunkTitle(hk)),
          hk.lines.map(l => h('div', { class: 'chg-line' + (l.t === '+' ? ' add' : l.t === '-' ? ' del' : '') },
            h('span', { class: 'no', 'aria-label': 'before' }, l.o == null ? '' : String(l.o)),
            h('span', { class: 'no', 'aria-label': 'after' }, l.n == null ? '' : String(l.n)),
            h('span', { class: 'sg', 'aria-hidden': 'true' }, l.t === ' ' ? '' : l.t === '+' ? '+' : '−'),
            h('span', { class: 'tx' }, l.s, l.t === '+' ? h('span', { class: 'sr-only' }, ' (added)') : l.t === '-' ? h('span', { class: 'sr-only' }, ' (removed)') : null))),
        ])));
      parts.push(h('p', { class: 'faint', style: 'font-size:12px;margin-top:6px' }, 'Green lines were added by the agent, red lines were removed.',
        d.truncated ? ' Only the first part of the comparison is shown; download the changes to see all of it.' : ''));
    } else if (!d.text) {
      parts.push(h('dl', { class: 'kv' },
        h('dt', {}, 'Before'), h('dd', {}, d.old_size == null ? 'did not exist' : fmtBytes(d.old_size)),
        h('dt', {}, 'Now'), h('dd', {}, d.new_size == null ? 'does not exist' : fmtBytes(d.new_size)),
        d.old_sha256 ? [h('dt', {}, 'Checksum before'), h('dd', { class: 'mono faint', style: 'word-break:break-all;font-size:11.5px' }, d.old_sha256)] : null,
        d.new_sha256 ? [h('dt', {}, 'Checksum now'), h('dd', { class: 'mono faint', style: 'word-break:break-all;font-size:11.5px' }, d.new_sha256)] : null));
    }
    return parts;
  }

  const REASON_HELP = {
    temporary: 'The agent\'s temporary folder is never saved.',
    link: 'Links are never followed, so what they point to is not saved.',
    too_many_files: 'The folder has more files than one checkpoint saves.',
    too_big: 'The folder is bigger than one checkpoint saves.',
  };
  function notCovered(s) {
    const d = s.data;
    if (d.checkpoint_failed) return h('p', { class: 'muted' }, 'No checkpoint was saved for this run, so nothing from it can be undone.');
    const roots = (d.roots || []).filter(r => (r.not_covered && r.not_covered.count) || r.not_covered_now || r.unknown || r.checkpoint_error);
    if (!roots.length) return h('p', { class: 'muted' }, 'Everything in these folders was saved before the run, so every change can be undone.');
    return [
      h('p', { class: 'muted', style: 'margin-top:0' }, 'Undo cannot put these back, because the checkpoint did not save them. AgentWarden never deletes or overwrites them.'),
      roots.map(r => {
        const nc = r.not_covered || { by_reason: [], sample: [] };
        return h('div', { class: 'chg-nc section', key: 'nc-' + r.key },
          h('strong', {}, r.label),
          r.checkpoint_error ? h('div', { class: 'callout warn', style: 'margin-top:6px' }, `Saving stopped early: ${r.checkpoint_error}`) : null,
          (nc.by_reason || []).length ? h('ul', {}, nc.by_reason.map(b => h('li', {}, `${plural(b.count, 'item', 'items')}${b.bytes ? ` (${fmtBytes(b.bytes)})` : ''}: ${b.text}.`, REASON_HELP[b.reason] ? h('span', { class: 'faint' }, ' ' + REASON_HELP[b.reason]) : null))) : null,
          r.not_covered_now ? h('p', { class: 'faint', style: 'font-size:12.5px;margin:4px 0' }, `${plural(r.not_covered_now, 'item is', 'items are')} there now that the checkpoint did not cover, so AgentWarden cannot tell whether the agent changed ${r.not_covered_now === 1 ? 'it' : 'them'}.`) : null,
          r.unknown ? h('p', { class: 'faint', style: 'font-size:12.5px;margin:4px 0' }, `${plural(r.unknown, 'saved file is', 'saved files are')} in a part of the folder that is too large to check right now.`) : null,
          (nc.sample || []).length ? h('details', { class: 'adv', style: 'margin-top:6px' },
            h('summary', {}, icon('chevron'), nc.sample.length < nc.count ? `Show the first ${nc.sample.length}` : nc.sample.length === 1 ? 'Show it' : `Show all ${nc.sample.length}`),
            h('div', { class: 'adv-body', style: 'gap:2px' }, nc.sample.map(x => h('div', { class: 'mono', style: 'font-size:12px;word-break:break-all' },
              x.path || '(the whole folder)', x.kind === 'tree' ? '\\ (folder)' : x.kind === 'partial' ? '\\ (folder, only partly looked at)' : '', h('span', { class: 'faint' }, ` — ${x.reason_text}`))))) : null);
      }),
    ];
  }

  function toolbar(sb, s) {
    const d = s.data;
    const list = (d && d.checkpoints) || [];
    const latest = latestRun(list);
    const sel = h('select', { class: 'input', id: 'chg-ck', 'data-fkey': 'chg-ck', onchange: ev => { s.ck = ev.target.value === (latest && latest.id) ? '' : ev.target.value; s.sel = null; s.diff = null; load(sb); } },
      list.slice().reverse().map(c => h('option', { value: c.id, selected: (s.ck ? s.ck === c.id : latest && c.id === latest.id) ? true : null }, ckLabel(c, latest && latest.id, list))));
    const n = d && d.summary ? d.summary.total : 0;
    const blocked = isRunning(sb) || s.busy || !n;
    return h('div', { class: 'stack chg-tools' },
      h('div', { class: 'row' },
        h('label', { for: 'chg-ck', class: 'muted', style: 'font-size:13px' }, 'Compared with'), sel),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'chg-refresh', onclick: () => load(sb) }, icon('refresh'), 'Refresh'),
        d && d.checkpoint_failed ? null : h('a', { class: 'btn btn-sm', 'data-fkey': 'chg-patch', href: sbUrl(sb, '/changes/patch?' + qs({ checkpoint: s.ck })), download: `agentwarden-${sb.id}-changes.patch`, title: 'Every text change in one file, in the standard "patch" format' }, icon('download'), 'Download changes'),
        h('button', { type: 'button', class: 'btn btn-sm btn-danger-outline', 'data-fkey': 'chg-undo', disabled: blocked, title: isRunning(sb) ? 'Pause or stop the agent first' : (!n ? 'Nothing to undo' : 'Put every file back'), onclick: () => undoAll(sb) }, icon('restore'), 'Undo everything')),
      h('div', { class: 'row faint', style: 'font-size:12.5px' },
        s.thorough
          ? ['Thorough check: the contents of every file were compared. ', h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'chg-quick', onclick: () => { s.thorough = false; load(sb); } }, 'Back to quick check')]
          : ['Quick check: files are compared by size and date. A program can fake the date. ', h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'chg-thorough', onclick: () => { s.thorough = true; load(sb); } }, icon('search'), 'Check thoroughly')]));
  }

  function summaryChips(d) {
    const sm = d.summary || {};
    const ck = d.checkpoint;
    return h('div', { class: 'chg-sum' },
      h('span', { class: 'chg-chip chg-created' }, icon('plus'), plural(sm.created, 'new', 'new')),
      h('span', { class: 'chg-chip chg-modified' }, icon('file'), plural(sm.modified, 'changed', 'changed')),
      h('span', { class: 'chg-chip chg-deleted' }, icon('trash'), plural(sm.deleted, 'deleted', 'deleted')),
      ck && ck.failed ? h('span', { class: 'faint', style: 'font-size:12.5px' }, 'No checkpoint was saved when this run started (', AW.when(ck.created, AW.fmtAgo), ')') : null,
      ck && !ck.failed ? h('span', { class: 'faint', style: 'font-size:12.5px' }, `Checkpoint: ${plural(ck.files, 'file', 'files')} (${fmtBytes(ck.bytes)}) saved `, AW.when(ck.created, fmtWas), ck.complete ? null : ' · some files not covered') : null,
      d.truncated ? h('span', { class: 'badge' }, `showing the first ${(d.changes || []).length.toLocaleString()}`) : null);
  }

  // ------------------------------------------------------------------ the tab
  const view = {
    mount(el, sb) {
      if (!sb) return AW.needSandbox(el, 'changes');
      el.append(h('div', { class: 'stack' },
        slotDiv('chg-run'), slotDiv('chg-later'),
        h('div', { class: 'grid-2' },
          card('What the agent changed', 'file', null, h('p', { class: 'muted', style: 'margin-top:0;font-size:13px' }, 'Before every run AgentWarden saves the agent\'s workspace and every folder it may change. Here you see what is different now, and you can put it back.'), slotDiv('chg-tools'), slotDiv('chg-list')),
          h('div', { class: 'stack sb-over' }, slotDiv('chg-diff'), slotDiv('chg-nc')))));
      load(sb); // the last result (if any) stays visible while this runs
    },
    update(el, sb) {
      if (!sb) return;
      const s = st(sb.id);
      slot(el, 'chg-run', runningNote(sb));
      // Files that something runs by itself later (ui-runlater.js).
      slot(el, 'chg-later', AW.runlater && s.data ? AW.runlater.sandboxCard(s.data, (x, i) => restoreBtn(sb, x, s, 'chg-later-' + i)) : null);
      // Before the first run there is nothing to say next to the list.
      el.querySelector('.grid-2').classList.toggle('chg-alone', !!s.data && !s.data.checkpoint);
      if (!s.data) {
        slot(el, 'chg-tools', null);
        slot(el, 'chg-list', s.error ? h('div', { class: 'callout bad' }, `Couldn't load the changes: ${s.error}`) : h('p', { class: 'muted' }, 'Comparing the folders with the checkpoint…'));
        slot(el, 'chg-diff', null); slot(el, 'chg-nc', null);
        return;
      }
      if (!s.data.checkpoint) {
        slot(el, 'chg-tools', null);
        slot(el, 'chg-list', h('div', { class: 'empty', style: 'padding:20px 8px' }, h('h3', {}, 'No checkpoint yet'),
          h('p', {}, 'AgentWarden saves one automatically every time the agent starts. After the next run you will see here exactly what it changed, and you can undo it.')));
        slot(el, 'chg-diff', null); slot(el, 'chg-nc', null);
        return;
      }
      slot(el, 'chg-tools', toolbar(sb, s), summaryChips(s.data),
        s.error ? h('div', { class: 'callout bad' }, `Couldn't refresh: ${s.error}`) : null,
        s.loading ? h('p', { class: 'faint', style: 'font-size:12.5px;margin:0' }, s.thorough ? 'Comparing the contents of every file…' : 'Refreshing…') : null);
      slot(el, 'chg-list', changeList(sb, s));
      slot(el, 'chg-diff', (s.data.changes || []).length ? card('File details', 'eye', null, diffView(sb, s)) : null);
      slot(el, 'chg-nc', card('Not covered by Undo', 'alert', null, notCovered(s)));
    },
  };
  AW.registerTab('changes', 'Changes', view, { after: 'files' });

  // ------------------------------------------------------------------ overview card
  AW.hooks.overviewCards.push(Object.assign(sb => {
    const o = OV[sb.id];
    if (!o || (!o.loading && Date.now() - o.at > 15000)) loadOverview(sb);
    const d = o && o.data;
    const open = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'ov-chg', onclick: () => AW.goTab('changes') }, 'Review changes');
    if (!d) return card('Changes', 'file', open, h('p', { class: 'muted' }, o && o.error ? `Couldn't check for changes: ${o.error}` : 'Checking what the agent changed…'));
    if (!d.checkpoint) return card('Changes', 'file', null, h('p', { class: 'muted' }, 'No checkpoint yet. AgentWarden saves one every time the agent starts, so you can see and undo what it changes.'));
    if (d.checkpoint_failed) return card('Changes', 'file', open, h('div', { class: 'callout warn' }, 'No checkpoint could be saved when this run started, so its changes cannot be shown or undone. See the Changes tab.'));
    const sm = d.summary || {};
    const runLive = isRunning(sb) || sb.status === 'paused';
    return card('Changes', 'file', open,
      h('div', { class: 'chg-big' }, Number(sm.total || 0).toLocaleString()),
      h('div', { class: 'muted' }, `${Number(sm.total) === 1 ? 'file' : 'files'} changed since ${runLive ? 'this run' : 'the last run'} started (`, AW.when(d.checkpoint.created), ')'),
      sm.total ? h('div', { class: 'chg-sum', style: 'margin-top:8px' },
        h('span', { class: 'chg-chip chg-created' }, `${sm.created || 0} new`), h('span', { class: 'chg-chip chg-modified' }, `${sm.modified || 0} changed`), h('span', { class: 'chg-chip chg-deleted' }, `${sm.deleted || 0} deleted`)) : null,
      d.checkpoint.complete ? null : h('p', { class: 'faint', style: 'font-size:12.5px' }, 'Some files are not covered by Undo. See the Changes tab.'),
      sm.total ? h('div', { class: 'row', style: 'margin-top:8px' },
        h('button', { type: 'button', class: 'btn btn-sm btn-danger-outline', 'data-fkey': 'ov-chg-undo', disabled: isRunning(sb), title: isRunning(sb) ? 'Pause or stop the agent first' : 'Put every file back', onclick: () => undoAll(sb, d) }, icon('restore'), 'Undo everything'),
        isRunning(sb) ? h('span', { class: 'faint', style: 'font-size:12.5px' }, 'Pause or stop the agent to undo.') : null) : null);
  }, { at: 'changes' }));

  // ------------------------------------------------------------------ live refresh
  // File activity and changes events make the visible list stale: refresh it,
  // at most every 2.5 seconds per sandbox.
  const timers = {};
  AW.hooks.events.push(e => {
    if (!e || !e.sandbox_id) return;
    const relevant = e.category === 'filesystem' || e.category === 'changes' || e.action === 'sandbox.start' || e.action === 'sandbox.exited';
    if (!relevant || timers[e.sandbox_id]) return;
    timers[e.sandbox_id] = setTimeout(() => {
      delete timers[e.sandbox_id];
      const sb = AW.sbById(e.sandbox_id);
      if (!sb) return;
      // A new run has a new checkpoint: compare with it from now on.
      if (e.action === 'sandbox.start' && ST[sb.id]) { ST[sb.id].ck = ''; ST[sb.id].sel = null; ST[sb.id].diff = null; }
      const shown = AW.S.view === 'sandbox' && AW.S.selectedId === sb.id;
      if (shown && AW.S.tab === 'changes') load(sb, { quiet: true });
      else if (shown && AW.S.tab === 'overview') loadOverview(sb);
      else if (OV[sb.id]) OV[sb.id].at = 0; // refresh when shown next
    }, 2500);
  });
})();
