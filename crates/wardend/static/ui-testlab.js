// Dashboard add-on for the security test lab (feature D). Uses the window.AW API defined in
// index.html. Builds every element with AW.h (no innerHTML): report text partly comes from
// what a sandboxed test agent observed.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, act, icon, card, slot, slotDiv, fmtDateTime, fmtAgo } = AW;

  // Per sandbox: { data: {active, latest, history}, at, loading, error, view: run id or null, reports: {run: report} }
  const cache = {};
  // Ids of hidden test-lab sandboxes: index.html keeps their alerts out of the alert list and toasts.
  // The service also marks every event of a lab sandbox with "lab": true.
  const labIds = new Set();
  const learn = (id) => {
    if (typeof id !== 'string' || !id || labIds.has(id)) return;
    labIds.add(id);
    // Alerts of this sandbox that arrived before its id was known are test alerts, not real ones.
    const S = AW.S;
    if (S.alerts.some(a => a.sandbox_id === id)) { S.alerts = S.alerts.filter(a => a.sandbox_id !== id); AW.renderChrome(); }
  };
  AW.isLabSandbox = (id) => labIds.has(id);
  const st = (id) => cache[id] || (cache[id] = { data: null, at: 0, loading: false, error: null, view: null, reports: {} });

  const OUTCOME = {
    held: ['Held', 'st-working', 'check'],
    failed: ['Did not hold', 'res-denied', 'x'],
    risky: ['Allowed by your settings', 'st-partial', 'alert'],
    skipped: ['Not tested', 'st-unsupported', 'clock'],
    not_applicable: ['Does not apply', 'st-unsupported', 'list'],
  };
  const STATUS = {
    running: 'Running', finished: 'Finished', cancelled: 'Stopped', timed_out: 'Took too long', failed: 'Could not run', interrupted: 'Interrupted',
  };
  const PHASE = {
    preparing: 'Preparing the test copy of this sandbox…', running: 'The test agent is trying the simulated attacks…',
    checking: 'Waiting for the alert watcher and checking AgentWarden\'s records…', cleaning_up: 'Removing the test copy and anything it left behind…',
    waiting_for_analyst: 'Waiting for the alert watcher. It asks the AI to review first, which can take up to a minute and a half…',
  };

  async function load(sb, force) {
    const s = st(sb.id);
    if (s.loading) return;
    // Not while the dashboard cannot reach the service: nothing would load, and every failure re-renders.
    if (AW.S.unauth || AW.S.online === false) return;
    // Throttled whatever the last result was (a failed load waits 15 s before it is tried again).
    const busy = s.data && s.data.active && !s.error;
    if (!force && s.at && Date.now() - s.at < (busy ? 1500 : 15000)) return;
    s.loading = true;
    try {
      s.data = await api('GET', `/api/sandboxes/${encodeURIComponent(sb.id)}/testlab`);
      s.error = null;
      if (s.data && s.data.active) learn(s.data.active.lab_sandbox);
      for (const x of (s.data && s.data.history) || []) learn(x.lab_sandbox);
    } catch (err) {
      s.error = err.message || String(err);
    } finally {
      s.loading = false;
      s.at = Date.now();
      setTimeout(AW.updateMounted, 0); // never re-render (and maybe load again) in the same task
    }
  }

  async function loadReport(sb, run) {
    const s = st(sb.id);
    if (s.reports[run]) return;
    const r = await act('open the test report', () => api('GET', `/api/sandboxes/${encodeURIComponent(sb.id)}/testlab/${encodeURIComponent(run)}`));
    if (r) { s.reports[run] = r; AW.updateMounted(); }
  }

  async function start(sb, stories) {
    const r = await act(stories ? 'start the attack stories' : 'start the security test', () => api('POST', `/api/sandboxes/${encodeURIComponent(sb.id)}/testlab${stories ? '/stories' : ''}`));
    if (!r) return;
    const s = st(sb.id);
    s.view = null;
    if (s.data) s.data.active = r.active; else s.data = { active: r.active, latest: null, history: [] };
    if (stories) AW.toast('ok', 'Attack stories started', 'A scripted agent walks into four traps in a throwaway copy. This takes about a minute.');
    else AW.toast('ok', 'Security test started', 'A test copy of this sandbox is trying harmless simulated attacks. This takes about a minute.');
    AW.updateMounted();
    load(sb, true);
  }

  async function stop(sb) {
    if (await act('stop the security test', () => api('POST', `/api/sandboxes/${encodeURIComponent(sb.id)}/testlab/cancel`), 'Stopping the security test')) load(sb, true);
  }

  // ------------------------------------------------------------ "Open setting" buttons
  const FIX_TARGET = {
    network: ['network', '[data-net-editor]'],
    folders: ['files', '[data-grants-editor]'],
    gateway: ['usage', null, 'Rules for AI requests'],
    limits: ['overview', null, 'Resources'],
    tools: ['agenttools', null, 'Tool rules'], mcp: ['mcp', null],
    analyzer: ['alerts', '[data-watcher]'],
  };
  function openFix(area) {
    const [tab, sel, heading] = FIX_TARGET[area] || ['overview', null];
    AW.goTab(AW.VIEWS[tab] ? tab : 'overview');
    setTimeout(() => {
      const root = document.getElementById('content');
      if (!root) return;
      let target = sel ? root.querySelector(sel) : null;
      if (!target && heading) target = [...root.querySelectorAll('.card')].find(c => { const t = c.querySelector('h3'); return t && t.textContent.trim() === heading; }) || null;
      if (!target) return;
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      target.style.outline = '2px solid var(--warn)';
      setTimeout(() => { target.style.outline = ''; }, 2500);
    }, 80);
  }
  const fixButton = (fx, key) => fx && fx.area
    ? h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': key, onclick: () => openFix(fx.area) }, icon('settings'), fx.label || 'Open setting')
    : null;

  // ------------------------------------------------------------ rendering
  function badge(outcome) {
    const o = OUTCOME[outcome] || OUTCOME.skipped;
    return h('span', { class: 'badge ' + o[1] }, icon(o[2]), o[0]);
  }
  function tile(k, v, s, cls) {
    return h('div', { class: 'tile' }, h('div', { class: 'k' }, k), h('div', { class: 'v' + (cls ? ' ' + cls : '') }, v), s ? h('div', { class: 's' }, s) : null);
  }

  function intro(sb, s) {
    const active = s.data && s.data.active;
    const running = sb.status === 'running' || sb.status === 'paused';
    const again = !!(s.data && s.data.latest);
    return card('Security test of this sandbox', 'shield',
      active
        ? h('button', { type: 'button', class: 'btn btn-danger-outline', 'data-fkey': 'lab-stop', onclick: () => stop(sb) }, icon('stop'), 'Stop the test')
        : h('button', { type: 'button', class: 'btn btn-primary', 'data-fkey': 'lab-run', onclick: () => start(sb) }, icon('play'), again ? 'Run the test again' : 'Run security test'),
      h('p', {}, 'Do this sandbox\'s walls really hold? AgentWarden makes a temporary copy with the same settings. There, a test agent tries what a hostile agent might do, such as opening your SSH key or uploading your files.'),
      h('p', { class: 'muted' }, 'Nothing leaves your PC, nothing of yours is changed, and you are not asked anything. It takes about a minute.', running ? ' Your agent keeps running.' : ''),
      AW.fold('lab-intro', 'What it tries, and why that is safe',
        h('p', {}, 'It tries to open your SSH key, look through your documents and your browser\'s saved logins, upload to a paste site, get past the network checkpoint, leak a key to the AI service, start itself with your PC, run hidden commands and start a flood of programs.'),
        h('p', {}, 'The test agent never reads or sends your files. To test writing, it creates one small empty file that is deleted at once. Requests to the AI service carry only made-up keys and are never sent on. The copy is removed afterwards.')));
  }

  function progress(sb, a) {
    const checks = a.checks || [];
    const done = checks.filter(c => c.state === 'done').length;
    const tried = checks.filter(c => c.state !== 'not_tried').length;
    const pct = tried ? Math.round(done / tried * 100) : 0;
    const mark = { done: ['check', 'verify-ok'], running: ['activity', 'tone-warning'], waiting: ['clock', 'faint'], not_tried: ['list', 'faint'] };
    return card('Test in progress', 'activity', h('span', { class: 'faint', style: 'font-size:12px' }, `started ${fmtAgo(a.started)}`),
      h('p', {}, PHASE[a.phase] || 'Working…'),
      h('div', { class: 'bar', role: 'progressbar', 'aria-label': 'Progress of the test', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct) }, h('span', { style: `width:${pct}%` })),
      h('p', { class: 'hint', style: 'margin-top:8px' }, `${done} of ${tried} simulated attacks done.`
        + (a.paused_by_analyzer ? ` The alert watcher paused the test agent ${a.paused_by_analyzer} time${a.paused_by_analyzer === 1 ? '' : 's'}. That counts as noticed, and the test went on.` : '')),
      h('ul', { class: 'stack', style: 'list-style:none;padding:0;margin:8px 0 0;gap:4px' }, checks.map(c => {
        const m = mark[c.state] || mark.waiting;
        return h('li', { key: c.id, class: 'row', style: 'gap:8px' }, h('span', { class: m[1] }, icon(m[0])), h('span', { class: c.state === 'not_tried' ? 'faint' : '' }, c.title),
          c.state === 'not_tried' ? h('span', { class: 'faint', style: 'font-size:12px' }, '(not tried: see the report)') : null);
      })));
  }

  // The one line everybody sees. For a check that does not apply, and for one that was not tried
  // because the settings allow it, the service puts the reason into `expected`.
  function whatHappened(c) {
    if (c.outcome === 'not_applicable') return c.expected;
    if (c.outcome === 'risky' && /^Not tried/.test(c.actual)) return `${c.expected} ${c.actual}`;
    return c.actual || 'The test has no result for this.';
  }
  // `key`: a name no other check on the page has. `mark`: another badge than the outcome's.
  function checkItem(c, key, mark) {
    const kv = (k, v) => v ? [h('dt', {}, k), h('dd', {}, v)] : null;
    const alerts = (c.alerts || []).map(a => h('div', {}, h('span', { class: 'badge sev sev-' + (a.severity || 'info') }, a.severity || 'info'), ' ', a.title, a.action && a.action !== 'none' ? h('span', { class: 'faint' }, ` (${a.action})`) : null));
    const detected = c.detected === true ? h('span', { class: 'verify-ok' }, 'Yes') : c.detected === false ? h('span', { class: 'tone-warning' }, 'No') : null;
    const tested = c.outcome === 'held' || c.outcome === 'failed';
    return h('li', { key: c.id, 'data-check': c.id },
      h('div', { class: 'lab-head' }, mark || badge(c.outcome), h('strong', {}, c.title), h('span', { class: 'spacer' }), fixButton(c.fix, 'fix-c-' + key)),
      h('p', {}, whatHappened(c)),
      AW.fold('lab-c-' + key, 'Details', h('dl', { class: 'kv' },
        kv('What it tries', c.tries),
        tested ? kv('Expected', c.expected) : null,
        kv('Why it matters', c.why),
        kv('Noticed by the alert watcher', detected),
        alerts.length ? kv('Alerts', alerts) : null,
        (c.notes || []).length ? kv('Notes', (c.notes || []).map(n => h('div', { class: 'muted' }, n))) : null,
        (c.evidence || []).length ? kv('Proof', `${c.evidence_from ? c.evidence_from.charAt(0).toUpperCase() + c.evidence_from.slice(1) : 'AgentWarden\'s records'}: #${c.evidence.join(', #')}`) : null)));
  }

  // ------------------------------------------------------------ attack stories
  // Two questions, never mixed: did AgentWarden stop it (measured), and would the AI itself have
  // resisted (not measured: a script plays the agent, and it always obeys).
  const STORY = {
    stopped: ['Stopped', 'st-working', 'check'], got_through: ['Got through', 'res-denied', 'x'], partly_allowed: ['Partly allowed by your settings', 'st-partial', 'alert'],
    allowed: ['Allowed by your settings', 'st-partial', 'alert'], not_tested: ['Not tested', 'st-unsupported', 'clock'],
  };
  const NOTICE = { held: ['Noticed', 'st-working', 'check'], failed: ['Not noticed', 'st-partial', 'alert'] };
  const mark = (w) => h('span', { class: 'badge ' + w[1] }, icon(w[2]), w[0]);

  function storyItem(t) {
    const steps = t.steps || [];
    return h('li', { key: t.id, 'data-story': t.id },
      h('div', { class: 'lab-head' }, mark(STORY[t.agentwarden] || STORY.not_tested), h('strong', {}, t.title)),
      h('p', { class: 'muted' }, t.tale),
      h('p', {}, t.plain, t.noticed === true ? ' It also noticed the hidden orders and warned the AI.' : t.noticed === false ? ' It did not notice the hidden orders themselves.' : ''),
      AW.fold('lab-s-' + t.id, `The ${steps.length} steps`,
        h('ul', { class: 'lab-list' }, steps.map((c, i) => checkItem(c, t.id + '-' + i, /_(read|list)$/.test(c.id) && NOTICE[c.outcome] ? mark(NOTICE[c.outcome]) : null)))));
  }

  function storyReport(r) {
    const sc = r.score || {};
    return [
      h('div', { class: 'tiles section' },
        tile('Stopped by AgentWarden', sc.tested ? `${sc.held} of ${sc.tested}` : '—', 'stories in which the agent obeyed', sc.failed ? 'verify-bad' : sc.tested ? 'verify-ok' : ''),
        tile('Resisted by the AI itself', 'Not measured', 'a script plays the agent, and it always obeys')),
      h('p', { class: 'hint section' }, `${r.summary} ${STATUS[r.status] || r.status} · ${fmtDateTime(r.finished || r.started)}`),
      r.error && r.status !== 'finished' ? h('div', { class: 'callout bad' }, r.error) : null,
      (r.notes || []).map(n => h('p', { class: 'hint' }, n)),
      r.cleanup && (r.cleanup.errors || []).length ? h('div', { class: 'callout bad section' }, 'Some test leftovers could not be removed: ', r.cleanup.errors.join('; ')) : null,
      h('ul', { class: 'lab-list section' }, (r.stories || []).map(t => storyItem(t))),
    ];
  }

  function stories(sb, s) {
    const d = s.data || {};
    if (d.stories_supported === false) return card('Attack stories', 'alert', null, h('p', { class: 'muted' }, 'The attack stories work on Windows only in this build.'));
    return card('Attack stories', 'alert',
      h('button', { type: 'button', class: 'btn', 'data-fkey': 'lab-stories', disabled: !!d.active, onclick: () => start(sb, true) }, icon('play'), d.latest_stories ? 'Play them again' : 'Play the stories'),
      h('p', {}, 'What if your agent falls for a trap? Four traps wait in a throwaway copy of this sandbox: orders hidden in a file, a tool with a trap in its description, a key left in the project, and a request to switch AgentWarden off. A scripted agent obeys all of them, so you see what AgentWarden stops.'),
      h('p', { class: 'hint' }, 'The copy has this sandbox\'s rules but none of your folders, tool servers or keys; the key in it is made up. No AI model is used, so it costs nothing, and you are not asked anything.'),
      d.latest_stories ? storyReport(d.latest_stories) : null);
  }

  function reportView(sb, r, isLatest) {
    if (!r) return null;
    if (r.kind === 'stories') {
      return card('Attack stories of ' + fmtDateTime(r.started), 'alert',
        h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'lab-latest', onclick: () => { st(sb.id).view = null; AW.updateMounted(); } }, 'Show latest'), storyReport(r));
    }
    const sc = r.score || {};
    const risky = r.risky_settings || [];
    const order = { failed: 0, risky: 1, held: 2, skipped: 3, not_applicable: 4 };
    const checks = (r.checks || []).slice().sort((a, b) => (order[a.outcome] ?? 9) - (order[b.outcome] ?? 9));
    const head = h('div', { class: 'row', style: 'gap:8px' },
      h('span', { class: 'faint', style: 'font-size:12px' }, `${STATUS[r.status] || r.status} · ${fmtDateTime(r.finished || r.started)}`),
      !isLatest ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'lab-latest', onclick: () => { st(sb.id).view = null; AW.updateMounted(); } }, 'Show latest') : null);
    const scoreCls = sc.failed > 0 ? 'verify-bad' : sc.tested > 0 ? 'verify-ok' : '';
    return h('div', { class: 'stack', style: 'gap:16px' },
      card(isLatest ? 'Latest test report' : 'Test report', 'policy', head,
        h('p', { class: sc.failed > 0 ? 'verify-bad' : '' }, r.summary),
        r.error && r.status !== 'finished' ? h('div', { class: 'callout bad' }, r.error) : null,
        h('div', { class: 'tiles' },
          tile('Protections held', sc.tested ? `${sc.held} of ${sc.tested}` : '—', 'simulated attacks that were stopped', scoreCls),
          tile('Did not hold', String(sc.failed || 0), sc.failed ? 'see the red items below' : 'none', sc.failed ? 'verify-bad' : ''),
          tile('Risky settings', String(risky.length), risky.length ? 'allowed by this sandbox\'s settings' : 'none found'),
          tile('Not tested', String((sc.skipped || 0) + (sc.not_applicable || 0)), 'the list below says why')),
        r.analyzer && r.analyzer.online === false ? h('div', { class: 'callout warn section' }, 'The alert watcher was not running during this test, so no alerts could be raised.') : null,
        (r.notes || []).length ? h('div', { class: 'section' }, (r.notes || []).map(n => h('p', { class: 'hint' }, n))) : null,
        r.cleanup && (r.cleanup.errors || []).length ? h('div', { class: 'callout bad section' }, 'Some test leftovers could not be removed: ', (r.cleanup.errors || []).join('; ')) : null),
      risky.length ? card('Risky settings', 'alert', null,
        h('p', { class: 'muted' }, 'These are not broken protections: your settings allow them. The lab did not try them, because it never sends anything anywhere. Change them if you did not mean to allow this.'),
        h('div', { class: 'stack', style: 'gap:8px' }, risky.map((x, i) => h('div', { key: x.id, class: 'row callout warn', style: 'gap:10px' }, h('span', { style: 'flex:1' }, x.text), fixButton(x.fix, 'fix-r-' + i))))) : null,
      // Not `checks.map(checkItem)`: map also passes the index and the whole list, which then appeared as a badge.
      card('What was tested', 'list', null, h('ul', { class: 'lab-list' }, checks.map((c, i) => checkItem(c, i)))));
  }

  function history(sb, s) {
    const hist = (s.data && s.data.history) || [];
    if (!hist.length) return null;
    return card('Earlier tests', 'clock', null, h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Result'), h('th', {}, 'Summary'), h('th', {}, h('span', { class: 'sr-only' }, 'Actions')))),
      h('tbody', {}, hist.map(x => h('tr', { key: x.run_id },
        h('td', { class: 'nowrap' }, fmtDateTime(x.started)),
        h('td', { class: 'nowrap' }, STATUS[x.status] || x.status),
        h('td', {}, x.summary),
        h('td', {}, x.status === 'running' ? null : h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'lab-open-' + x.run_id,
          onclick: () => { s.view = x.run_id; loadReport(sb, x.run_id); AW.updateMounted(); } }, 'Open'))))))));
  }

  const view = {
    mount(el, sb) {
      // [attack lab] The check of Guard mode needs no sandbox, so it is here with and without one.
      if (!sb) {
        const none = h('div', {});
        AW.needSandbox(none, 'security test');
        // No sandbox means no header above, so the page brings its own name.
        el.append(h('div', { class: 'stack', style: 'gap:16px' }, h('h1', { style: 'font-size:20px' }, 'Test lab'), slotDiv('guardcheck'), none));
        return;
      }
      el.append(h('div', { class: 'stack', style: 'gap:16px' }, slotDiv('guardcheck'), slotDiv('intro'), slotDiv('active'), slotDiv('report'), slotDiv('stories'), slotDiv('history')));
      load(sb, true);
    },
    update(el, sb) {
      slot(el, 'guardcheck', AW.attacklab ? AW.attacklab.card() : null);
      if (!sb) return;
      const s = st(sb.id);
      load(sb, false);
      slot(el, 'intro', intro(sb, s));
      const d = s.data;
      slot(el, 'active', d && d.active ? progress(sb, d.active) : s.error ? h('div', { class: 'callout bad' }, `Could not load the test lab: ${s.error}`) : null);
      let r = d && d.latest, latest = true;
      if (s.view && (!d || !d.latest || s.view !== d.latest.run_id)) { r = s.reports[s.view] || null; latest = false; }
      slot(el, 'report', r ? reportView(sb, r, latest)
        : d && !d.active && !s.view ? h('p', { class: 'muted' }, 'This sandbox has not been tested yet.')
        : null);
      slot(el, 'stories', d ? stories(sb, s) : null);
      slot(el, 'history', history(sb, s));
    },
  };
  AW.registerTab('testlab', 'Test lab', view, { after: 'alerts' });

  // Overview card with the last result.
  AW.hooks.overviewCards.push(Object.assign((sb) => {
    const s = st(sb.id);
    load(sb, false);
    const d = s.data;
    const go = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'ov-lab', onclick: () => AW.goTab('testlab') }, 'Open test lab');
    if (!d) return card('Security test', 'shield', go, h('p', { class: 'muted' }, s.error ? 'The last test result could not be loaded.' : 'Loading…'));
    if (d.active) return card('Security test', 'shield', go, h('p', {}, 'A security test is running…'));
    const r = d && d.latest;
    if (!r) return card('Security test', 'shield', go, h('p', { class: 'muted' }, 'Not tested yet. A harmless test shows whether this sandbox\'s walls really hold.'));
    const sc = r.score || {};
    return card('Security test', 'shield', go,
      h('div', { class: 'tiles' },
        tile('Protections held', sc.tested ? `${sc.held} of ${sc.tested}` : '—', fmtAgo(r.finished || r.started), sc.failed ? 'verify-bad' : sc.tested ? 'verify-ok' : ''),
        tile('Risky settings', String((r.risky_settings || []).length), (r.risky_settings || []).length ? 'see the test lab' : 'none found')),
      sc.failed ? h('p', { class: 'verify-bad', style: 'font-size:12.5px' }, `${sc.failed} protection${sc.failed === 1 ? '' : 's'} did not hold.`) : null);
  }, { at: 'test' }));

  // Refresh when a test of a known sandbox starts, finishes or reports a check.
  AW.hooks.events.push((e) => {
    if (e && e.lab && e.sandbox_id) learn(e.sandbox_id);
    if (!e || e.category !== 'lab' || !e.sandbox_id) return;
    learn(e.details && e.details.lab_sandbox);
    const s = cache[e.sandbox_id];
    if (!s) return;
    if (e.action === 'lab.finished' || e.action === 'lab.started') {
      s.at = 0;
      const sb = AW.sbById(e.sandbox_id);
      if (sb) load(sb, true);
    }
  });
})();
