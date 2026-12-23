// Dashboard add-on for the agents feature (Claude Code and other command-line agents).
// Uses only the window.AW API defined in index.html. DOM is built with AW.h; no innerHTML.
//
// - New sandbox dialog: project folder and tool-approval choice for Claude Code, an
//   editable command line for other command-line agents.
// - "Agent" tab: Claude Code's tool calls, live (what, decision, result), and the
//   rules that decide them.
// - Overview card for Claude Code and command-line sandboxes.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, act, icon, card, slot, slotDiv, trunc, fmtTime } = AW;

  const BRIDGED = ['claude-code', 'cli'];
  const isBridged = sb => !!(sb && sb.agent && BRIDGED.includes(sb.agent.kind));
  const isClaude = sb => !!(sb && sb.agent && sb.agent.kind === 'claude-code');
  const enc = encodeURIComponent;

  const PRESETS = [
    ['balanced', 'Ask before commands and web access', 'Reading and changing files in the allowed folders goes ahead; running commands, fetching web pages and unknown tools need your OK. Recommended.'],
    ['careful', 'Ask before every change', 'Only reading and searching goes ahead. Every file change, command and web request needs your OK.'],
    ['developer', 'Allow commands, ask before web access', 'For coding work you watch: commands such as npm and git run without asking. Web pages and unknown tools still need your OK.'],
    ['trusting', 'Allow almost everything', 'Commands and web tools run without asking; only tools AgentWarden does not know need your OK. The folder and network rules still apply.'],
  ];
  const RULE_LABEL = { allow: 'Allow', ask: 'Ask me', block: 'Block' };

  // ------------------------------------------------------------ new sandbox dialog
  AW.hooks.newSandboxFields.push((d, currentOption) => {
    d.aw_project = d.aw_project || '';
    d.aw_preset = d.aw_preset || 'auto';
    d.aw_cli = d.aw_cli == null ? null : d.aw_cli;
    const projErr = h('div', { class: 'err', role: 'alert' });
    const projInp = h('input', { class: 'input mono', id: 'aw-project', value: d.aw_project, spellcheck: 'false', placeholder: AW.pathExample(),
      'aria-describedby': 'aw-project-hint',
      oninput: ev => { d.aw_project = ev.target.value; projErr.textContent = ''; projInp.removeAttribute('aria-invalid'); },
      onblur: () => {
        const bad = d.aw_project.trim() && !AW.isFullPath(d.aw_project.trim());
        projErr.textContent = bad ? `Use the full path of the folder, for example ${AW.pathExample()}.` : '';
        if (bad) projInp.setAttribute('aria-invalid', 'true'); else projInp.removeAttribute('aria-invalid');
      } });
    const projField = h('div', { class: 'field' }, h('label', { for: 'aw-project' }, 'Project folder'), projInp, projErr,
      h('div', { class: 'hint', id: 'aw-project-hint' }, 'The agent works in this folder and may change files in it. AgentWarden adds it to Folder access with write permission. Leave empty to use the sandbox\'s own empty workspace.'));

    const presetBox = h('div', { class: 'stack', style: 'gap:6px', role: 'radiogroup', 'aria-labelledby': 'aw-preset-label' },
      [['auto', 'Automatic', 'Chosen from this sandbox\'s security level: asks before commands and web access (allows commands on the Developer level).']].concat(PRESETS).map(([id, label, desc]) =>
        h('label', { class: 'check', style: 'align-items:flex-start' },
          h('input', { type: 'radio', name: 'aw-preset', value: id, checked: d.aw_preset === id, onchange: () => { d.aw_preset = id; } }),
          h('span', {}, h('strong', {}, label), h('br'), h('small', { class: 'muted' }, desc)))));
    const claudeBox = h('fieldset', { 'data-aw': 'claude' }, h('legend', {}, 'Claude Code'),
      h('p', { class: 'hint muted', style: 'font-size:12.5px' }, 'AgentWarden checks every command, file change and web request of Claude Code before it happens. Claude Code uses your API key from Settings without ever seeing it. It needs a task.'),
      projField,
      h('div', { class: 'field' }, h('div', { id: 'aw-preset-label', class: 'label', style: 'font-weight:600;margin-bottom:4px' }, 'When to ask you'), presetBox));

    const cliInp = h('input', { class: 'input mono', id: 'aw-cli', spellcheck: 'false', value: d.aw_cli || '', oninput: ev => { d.aw_cli = ev.target.value; } });
    const cliProj = h('input', { class: 'input mono', id: 'aw-cli-project', spellcheck: 'false', value: '', placeholder: `Optional: ${AW.pathExample()}`,
      oninput: ev => { d.aw_project = ev.target.value; } });
    const cliBox = h('fieldset', { 'data-aw': 'cli' }, h('legend', {}, 'Command-line agent'),
      h('div', { class: 'field' }, h('label', { for: 'aw-cli' }, 'Command line'), cliInp,
        h('div', { class: 'hint' }, 'The websites it needs, such as its own AI service, must be on the list of allowed websites. AgentWarden sees what it does on this PC and online, but not its single tool calls. The agent finds AgentWarden\'s connection in HTTPS_PROXY and ANTHROPIC_BASE_URL.')),
      h('div', { class: 'field' }, h('label', { for: 'aw-cli-project' }, 'Project folder'), cliProj,
        h('div', { class: 'hint' }, 'Optional. The agent starts in this folder; AgentWarden adds it to Folder access with write permission.')));

    const wrap = h('div', { class: 'stack', style: 'gap:10px' }, claudeBox, cliBox);
    wrap.at = 'agent'; // right below the choice of the agent
    const sync = () => {
      const o = currentOption() || {};
      claudeBox.style.display = o.kind === 'claude-code' ? '' : 'none';
      cliBox.style.display = o.kind === 'cli' ? '' : 'none';
      if (o.kind === 'cli' && (d.aw_cli == null || d._aw_cli_for !== o.key)) {
        d.aw_cli = o.command || ''; d._aw_cli_for = o.key; cliInp.value = d.aw_cli;
      }
      if (o.kind === 'claude-code') projInp.value = d.aw_project; else if (o.kind === 'cli') cliProj.value = d.aw_project;
    };
    sync();
    // The dialog has no "agent changed" hook: follow the agent radio buttons of the form.
    setTimeout(() => {
      const form = wrap.closest('form');
      if (form) form.addEventListener('change', ev => { if (ev.target && ev.target.name === 'nd-agent') sync(); });
    }, 0);
    return wrap;
  });

  AW.hooks.newSandboxBody.push((body, d, opt) => {
    if (!opt || !BRIDGED.includes(opt.kind)) return;
    if (opt.kind === 'cli' && d.aw_cli != null && d.aw_cli.trim()) body.agent.command = d.aw_cli.trim();
    const project = String(d.aw_project || '').trim().replace(/[\\/]+$/, '');
    if (project) {
      body.agent.project = project;
      const same = (body.grants || []).find(g => g.path.replace(/[\\/]+$/, '').toLowerCase() === project.toLowerCase());
      if (same) same.access = 'write';
      else (body.grants = body.grants || []).push({ path: project, access: 'write' });
    }
    if (opt.kind === 'claude-code' && d.aw_preset && d.aw_preset !== 'auto') {
      body.tools = Object.assign({}, body.tools || {}, { preset: d.aw_preset });
    }
  });

  // ------------------------------------------------------------ data: tool events and policy
  // Per sandbox: tool events (category "tool", plus approvals of kind "tool") and the policy view.
  const store = new Map();
  function entry(id) {
    let s = store.get(id);
    if (!s) { s = { calls: new Map(), latest: new Map(), order: [], other: [], seqs: new Set(), loaded: false, loading: null, policy: null, policyErr: '' }; store.set(id, s); }
    return s;
  }
  function addEvent(s, e) {
    if (s.seqs.has(e.seq)) return;
    s.seqs.add(e.seq);
    const dt = e.details || {};
    if (e.action === 'tool.request' || e.action === 'tool.result') {
      // Pair a request with its result by tool_use_id; a repeated id (a new run) starts a new row.
      const id = dt.tool_use_id || ('seq-' + e.seq);
      let key = s.latest.get(id);
      let c = key && s.calls.get(key);
      if (c && (e.action === 'tool.request' ? (c.req || c.res) : c.res)) c = null;
      if (!c) key = s.calls.has(id) ? id + '#' + e.seq : id;
      s.latest.set(id, key);
      if (!c) {
        // A result without a request (hook started late): show it on its own row.
        c = { key, tool: dt.tool, target: dt.target, ts: e.ts, seq: e.seq, req: null, res: null };
        s.calls.set(key, c); s.order.push(key);
      }
      if (e.action === 'tool.request') { c.req = e; c.tool = dt.tool; c.target = dt.target; c.ts = e.ts; } else c.res = e;
      if (s.order.length > 600) { const old = s.order.shift(); s.calls.delete(old); }
    } else {
      s.other.push(e);
      if (s.other.length > 100) s.other.shift();
    }
  }
  async function load(id) {
    const s = entry(id);
    if (s.loaded) return Promise.resolve(s);
    if (s.loading) return s.loading;
    s.loading = (async () => {
      try {
        const evs = await api('GET', `/api/events?${AW.qs({ sandbox: id, category: 'tool', limit: 1000 })}`);
        (Array.isArray(evs) ? evs.slice().reverse() : []).forEach(e => addEvent(s, e));
      } catch (_) { /* shown as empty; live events still arrive */ }
      await loadPolicy(id);
      s.loaded = true; s.loading = null;
      AW.updateMounted();
    })();
    return s.loading;
  }
  async function loadPolicy(id) {
    const s = entry(id);
    try { s.policy = await api('GET', `/api/sandboxes/${enc(id)}/tools`); s.policyErr = ''; }
    catch (err) { s.policyErr = (err && err.message) || 'could not load the tool rules'; }
  }
  AW.hooks.events.push(e => {
    if (!e || !e.sandbox_id || !store.has(e.sandbox_id)) return;
    if (e.category !== 'tool') return;
    const s = store.get(e.sandbox_id);
    addEvent(s, e);
    if (e.action === 'tool.rule_added' || e.action === 'tool.policy') {
      // A rule changed outside the editor (an "Always" answer, or a save elsewhere). A
      // draft without edits is dropped, whichever sandbox is on screen; a draft with
      // edits takes in the new rule, so it is shown and kept by Save.
      const d = drafts.get(e.sandbox_id);
      if (d && !d.dirty) drafts.delete(e.sandbox_id);
      else if (d && e.action === 'tool.rule_added') mergeRule(d, e.details || {});
      loadPolicy(e.sandbox_id).then(() => { const v = AW.S; if (v.selectedId === e.sandbox_id) { drawRulesFor(e.sandbox_id); AW.updateMounted(); } });
    }
    else if (AW.S.view === 'sandbox' && AW.S.selectedId === e.sandbox_id) AW.updateMounted();
  });

  // ------------------------------------------------------------ Agent tab
  function decisionBadge(c) {
    if (!c.req) return h('span', { class: 'badge' }, 'Not recorded');
    const dt = c.req.details || {}, ok = c.req.result === 'ok';
    const who = { user: ok ? 'You allowed it' : 'You blocked it', timeout: 'No answer: blocked', tool_rule: ok ? 'Allowed by your rule' : 'Blocked by your rule',
      command_rule: ok ? 'Allowed by your rule' : 'Blocked by your rule', default: ok ? 'Allowed by default' : 'Blocked by default', mcp: 'Checked as a connected tool', invalid: 'Blocked: malformed',
      too_large: 'Blocked: too large to check', too_long: 'Blocked: too long to show you', hidden_text: 'Blocked: part of it could not be shown to you' }[dt.decided_by] || (ok ? 'Allowed' : 'Blocked');
    return h('span', { class: 'badge ' + (ok ? 'res-ok' : 'res-blocked'), title: dt.why || '' }, who);
  }
  function resultCell(c, running) {
    if (!c.res) return h('span', { class: 'faint' }, c.req && c.req.result !== 'ok' ? 'Did not run' : running ? 'No result yet' : 'No result reported');
    const dt = c.res.details || {};
    return h('div', {},
      h('span', { class: 'badge ' + (dt.ok === false ? 'res-error' : 'res-ok') }, dt.ok === false ? 'Failed' : 'Done'), ' ',
      dt.excerpt ? h('code', { style: 'white-space:pre-wrap;overflow-wrap:anywhere' }, trunc(dt.excerpt, 240)) : h('span', { class: 'faint' }, 'no output'),
      dt.redacted && Object.keys(dt.redacted).length ? h('div', { class: 'faint', style: 'font-size:12px' }, 'Keys in the output are hidden here.') : null);
  }
  /** The name as Claude Code writes it; a connected tool (mcp__notes__read_note) in words. */
  function toolName(t) {
    const m = /^mcp__(.+?)__(.+)$/.exec(t || '');
    return m ? h('span', {}, h('code', {}, m[2]), ` of “${m[1]}”`) : h('code', {}, t || '?');
  }
  function callsTable(sb) {
    const s = entry(sb.id);
    const rows = s.order.slice().reverse().slice(0, 300).map(k => s.calls.get(k)).filter(Boolean);
    if (!s.loaded && !rows.length) return h('p', { class: 'muted' }, 'Loading…');
    if (!rows.length) return h('p', { class: 'muted' }, sb.status === 'running'
      ? 'Claude Code has not used a tool yet. Each command, file change or web request appears here as it happens.'
      : 'No tool calls yet. Start the agent to see each command, file change and web request here as it happens.');
    return h('div', { class: 'table-wrap' }, h('table', { class: 'stack-table' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Tool'), h('th', {}, 'What'), h('th', {}, 'Decision'), h('th', {}, 'Result'))),
      h('tbody', {}, rows.map(c => h('tr', { key: 'call-' + c.key },
        h('td', { class: 'nowrap', title: c.ts || '' }, c.ts ? fmtTime(c.ts) : ''),
        h('td', {}, toolName(c.tool)),
        h('td', { style: 'min-width:240px;max-width:420px;white-space:normal' }, c.target ? h('code', { style: 'white-space:pre-wrap;overflow-wrap:anywhere' }, trunc(c.target, 300)) : null),
        h('td', {}, decisionBadge(c)),
        h('td', { style: 'min-width:220px;white-space:normal' }, resultCell(c, sb.status === 'running')))))));
  }

  // Rules editor. Works on a draft copy; saved with PUT /api/sandboxes/{id}/tools.
  const drafts = new Map();
  let rulesEl = null;
  // Each draft remembers the rules it started from ("base"), so Save sends only the
  // user's own edits on top of the rules as they are on the server at that moment.
  function draftFor(id) {
    const s = entry(id);
    if (!drafts.has(id) && s.policy) {
      const p = s.policy.policy || {};
      const base = { preset: p.preset || 'auto', tools: Object.assign({}, p.tools || {}), commands: Object.assign({}, p.commands || {}) };
      drafts.set(id, { preset: base.preset, tools: Object.assign({}, base.tools), commands: Object.assign({}, base.commands), base, dirty: false, newKind: 'command', newName: '', newRule: 'allow', err: '' });
    }
    return drafts.get(id);
  }
  // A rule added from an approval while the user edits: shown in the draft, and kept
  // by Save. The approval answer is newer than any edit of that same entry, so it wins.
  function mergeRule(d, dt) {
    const map = dt.scope === 'command' ? 'commands' : dt.scope === 'tool' ? 'tools' : null;
    if (!map || typeof dt.key !== 'string' || !['allow', 'ask', 'block'].includes(dt.rule)) return;
    d[map][dt.key] = dt.rule;
    d.base[map][dt.key] = dt.rule;
  }
  // The user's edits (draft against its base) applied to the current rules `now`.
  function applyEdits(base, mine, now) {
    const out = Object.assign({}, now || {});
    for (const k of new Set([...Object.keys(base), ...Object.keys(mine)])) {
      if (!(k in mine)) { if (k in base && out[k] === base[k]) delete out[k]; } // removed by the user (unless changed since)
      else if (mine[k] !== base[k]) out[k] = mine[k];                           // added or changed by the user
    }
    return out;
  }
  function drawRulesFor(id) {
    if (!rulesEl || !rulesEl.isConnected || AW.S.selectedId !== id) return;
    const d = drafts.get(id);
    if (!(d && d.dirty)) drafts.delete(id); // unsaved edits are kept (and redrawn)
    slot(rulesEl, 'rules', rulesCard(AW.sbById(id)));
  }
  function redraw(sb) { if (rulesEl) slot(rulesEl, 'rules', rulesCard(sb)); }
  function ruleSelect(value, onchange, label) {
    return h('select', { class: 'input', style: 'width:auto', 'aria-label': label, onchange: ev => onchange(ev.target.value) },
      ['allow', 'ask', 'block'].map(r => h('option', { value: r, selected: value === r ? 'selected' : null }, RULE_LABEL[r])));
  }
  function rulesCard(sb) {
    if (!sb) return null;
    const s = entry(sb.id);
    if (s.policyErr && !s.policy) return card('Tool rules', 'lock', null, h('p', { class: 'verify-bad' }, `Could not load the rules: ${s.policyErr}`));
    if (!s.policy) return card('Tool rules', 'lock', null, h('p', { class: 'muted' }, 'Loading…'));
    const d = draftFor(sb.id), view = s.policy;
    const touch = () => { d.dirty = true; redraw(sb); };
    const ruleRows = (map, kind) => Object.keys(map).sort().map(k => h('tr', { key: kind + ':' + k },
      h('td', {}, kind === 'command' ? h('span', {}, h('code', {}, k), h('span', { class: 'faint' }, ' commands')) : h('span', {}, 'the ', h('code', {}, k), ' tool')),
      h('td', {}, ruleSelect(map[k], v => { map[k] = v; touch(); }, `Rule for ${k}`)),
      h('td', {}, h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { delete map[k]; touch(); } }, icon('x'), 'Remove'))));
    const rows = ruleRows(d.commands, 'command').concat(ruleRows(d.tools, 'tool'));
    const effective = d.preset === 'auto' ? view.preset : d.preset;
    const nameInp = h('input', { class: 'input mono', style: 'width:16em', value: d.newName, 'aria-label': d.newKind === 'command' ? 'Command name, for example npm' : 'Tool name, for example WebFetch',
      placeholder: d.newKind === 'command' ? 'npm' : 'WebFetch', oninput: ev => { d.newName = ev.target.value; } });
    const addRule = () => {
      const name = d.newName.trim();
      const okName = d.newKind === 'command' ? /^[a-z0-9][a-z0-9._+\-]{0,63}$/i.test(name) : /^[A-Za-z0-9_.:\-]{1,200}$/.test(name);
      if (!okName) { d.err = d.newKind === 'command' ? 'Enter one command word, like npm or git.' : 'Enter a tool name exactly as shown in the list above, like WebFetch.'; redraw(sb); return; }
      (d.newKind === 'command' ? d.commands : d.tools)[d.newKind === 'command' ? name.toLowerCase() : name] = d.newRule;
      d.newName = ''; d.err = ''; touch();
    };
    const save = async () => {
      // Read the rules again first: an approval answered with "Always" may have added
      // one since this draft was made, and a plain PUT would drop it.
      const r = await act('save the tool rules', async () => {
        const now = (await api('GET', `/api/sandboxes/${enc(sb.id)}/tools`)).policy || {};
        const preset = d.preset !== d.base.preset ? d.preset : (now.preset || 'auto');
        const body = { preset: preset === 'auto' ? null : preset, tools: applyEdits(d.base.tools, d.tools, now.tools), commands: applyEdits(d.base.commands, d.commands, now.commands) };
        return api('PUT', `/api/sandboxes/${enc(sb.id)}/tools`, body);
      }, 'Tool rules saved');
      if (r) { s.policy = r; drafts.delete(sb.id); redraw(sb); }
    };
    return card('Tool rules', 'lock', d.dirty ? h('span', { class: 'badge res-pending' }, 'Unsaved changes') : null,
      h('p', { class: 'muted' }, 'These rules decide what Claude Code may do without asking you. The folder, network and AI rules of this sandbox apply in any case.'),
      h('div', { class: 'field', style: 'margin-bottom:10px' }, h('label', { for: 'aw-rules-preset' }, 'Default'),
        h('select', { class: 'input', id: 'aw-rules-preset', style: 'width:auto', onchange: ev => { d.preset = ev.target.value; touch(); } },
          [['auto', `Automatic (from the security level: ${(PRESETS.find(p => p[0] === view.preset) || [0, view.preset])[1]})`]].concat(PRESETS.map(p => [p[0], p[1]]))
            .map(([v, l]) => h('option', { value: v, selected: d.preset === v ? 'selected' : null }, l)))),
      h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Kind of tool'), h('th', {}, 'Tools'), h('th', {}, effective === view.preset ? 'Now' : 'After saving'))),
        h('tbody', {}, (view.defaults || []).map(g => {
          const rule = previewRule(effective, g.group);
          return h('tr', { key: 'def-' + g.group }, h('td', {}, g.label), h('td', { class: 'faint' }, (g.tools || []).length ? trunc(g.tools.join(', '), 160) : 'Anything else'), h('td', {}, h('span', { class: 'badge ' + (rule === 'block' ? 'res-blocked' : rule === 'ask' ? 'res-pending' : 'res-ok') }, RULE_LABEL[rule])));
        })))),
      h('p', { class: 'faint', style: 'font-size:12.5px;margin-top:8px' }, 'Connected tools have rules of their own, on the MCP tab.'),
      h('h4', {}, 'Your rules'),
      rows.length ? h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Applies to'), h('th', {}, 'Rule'), h('th', {}, h('span', { class: 'sr-only' }, 'Actions')))), h('tbody', {}, rows)))
        : h('p', { class: 'muted' }, 'No rules yet. Choose "Always allow" or "Always block" when Claude Code asks, or add one here.'),
      h('p', { class: 'faint', style: 'font-size:12.5px' }, 'A command rule (for example npm) applies to simple commands only. A command that chains several commands (with &&, |, ; or redirections) always follows the default, though a Block rule for any part of it still blocks it.'),
      h('div', { class: 'row', style: 'flex-wrap:wrap;gap:8px;align-items:center' },
        h('select', { class: 'input', style: 'width:auto', 'aria-label': 'Rule applies to', onchange: ev => { d.newKind = ev.target.value; redraw(sb); } },
          h('option', { value: 'command', selected: d.newKind === 'command' ? 'selected' : null }, 'Command'), h('option', { value: 'tool', selected: d.newKind === 'tool' ? 'selected' : null }, 'Tool')),
        nameInp,
        ruleSelect(d.newRule, v => { d.newRule = v; }, 'New rule'),
        h('button', { type: 'button', class: 'btn btn-sm', onclick: addRule }, icon('plus'), 'Add rule')),
      d.err ? h('div', { class: 'err', role: 'alert' }, d.err) : null,
      h('div', { class: 'row', style: 'gap:8px;margin-top:12px' },
        h('button', { type: 'button', class: 'btn btn-primary', disabled: !d.dirty, onclick: save }, 'Save rules'),
        h('button', { type: 'button', class: 'btn', disabled: !d.dirty, onclick: () => { drafts.delete(sb.id); redraw(sb); } }, 'Discard changes')));
  }
  // Same table as agents.rs preset_rule, for showing a preset before it is saved.
  function previewRule(preset, group) {
    if (group === 'read') return 'allow';
    if (group === 'other') return 'ask';
    if (preset === 'careful') return 'ask';
    if (group === 'edit') return 'allow';
    if (group === 'shell') return preset === 'developer' || preset === 'trusting' ? 'allow' : 'ask';
    if (group === 'web') return preset === 'trusting' ? 'allow' : 'ask';
    return 'ask';
  }

  AW.registerTab('agenttools', 'Agent', {
    mount(el, sb) {
      if (!sb) { AW.needSandbox(el, 'agent activity'); return; }
      if (!isClaude(sb)) {
        el.append(card('Agent activity', 'sandbox', null,
          h('p', { class: 'muted' }, isBridged(sb)
            ? 'AgentWarden sees what this agent does on this PC (Processes, Files, Network, Terminal), but not its single tool calls. It sees and checks those only for Claude Code.'
            : 'Single tool calls are shown and checked only for Claude Code in a sandbox.')));
        return;
      }
      el.append(h('div', { class: 'stack sb-over' }, slotDiv('calls'), slotDiv('rules')));
      rulesEl = el;
      slot(el, 'rules', rulesCard(sb));
      load(sb.id).then(() => { if (AW.S.selectedId === sb.id && el.isConnected) slot(el, 'rules', rulesCard(sb)); });
    },
    update(el, sb) {
      if (!isClaude(sb)) return;
      const s = entry(sb.id);
      // The rules card is drawn on mount and when rules change; draw it here too if it
      // is missing, so one failed drawing cannot hide the editor.
      const rs = el.querySelector('[data-slot="rules"]');
      if (rs && !rs.firstChild) slot(el, 'rules', rulesCard(sb));
      const pending = AW.S.approvals.filter(a => a.kind === 'tool' && a.sandbox_id === sb.id).length;
      const calls = [...s.calls.values()];
      const blocked = calls.filter(c => c.req && c.req.result !== 'ok').length;
      slot(el, 'calls', card('Tool calls', 'activity',
        h('span', { class: 'faint', style: 'font-size:12px' }, `${calls.length} call${calls.length === 1 ? '' : 's'} · ${blocked} blocked${pending ? ` · ${pending} waiting for you` : ''}`),
        pending ? h('div', { class: 'callout warn', style: 'margin-bottom:10px' }, `Claude Code waits for your answer to ${pending === 1 ? 'the question' : pending + ' questions'} at the top of this page.`) : null,
        callsTable(sb),
        h('p', { class: 'faint', style: 'font-size:12.5px;margin-top:8px' }, 'This is what Claude Code reported. What really happened on this PC is under Processes, Files and Network.')));
    },
  }, { after: 'overview' });

  // ------------------------------------------------------------ Overview card
  AW.hooks.overviewCards.push(sb => {
    if (!isBridged(sb)) return null;
    const a = sb.agent || {}, claude = isClaude(sb);
    const st = AW.S.status;
    const noKey = st && st.api_key_configured === false;
    let stats = null;
    if (claude) {
      const s = entry(sb.id);
      if (!s.loaded && !s.loading) load(sb.id);
      const calls = [...s.calls.values()];
      const pending = AW.S.approvals.filter(x => x.kind === 'tool' && x.sandbox_id === sb.id).length;
      stats = [h('dt', {}, 'Tool calls'), h('dd', {}, s.loaded ? `${calls.length} (${calls.filter(c => c.req && c.req.result !== 'ok').length} blocked)${pending ? `, ${pending} waiting for you` : ''}` : 'Loading…'),
        h('dt', {}, 'When it asks you'), h('dd', {}, s.policy ? (PRESETS.find(p => p[0] === s.policy.preset) || [0, s.policy.preset])[1] : '…')];
    }
    return card(claude ? 'Claude Code' : 'Command-line agent', 'sandbox',
      claude ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'ov-agenttools', onclick: () => AW.goTab('agenttools') }, 'Show tool calls') : null,
      h('dl', { class: 'kv' },
        h('dt', {}, 'Program'), h('dd', {}, h('code', {}, trunc(a.command || '—', 200))),
        h('dt', {}, 'Works in'), h('dd', {}, a.project ? h('code', {}, a.project) : h('span', { class: 'faint' }, 'Its own workspace')),
        stats),
      noKey && claude ? h('div', { class: 'callout warn section' }, 'Claude Code cannot work yet: no API key is set. AgentWarden keeps the key; Claude Code never sees it. ',
        h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ov-key', onclick: () => AW.goSettings('keystate') }, 'Add a key')) : null,
      claude && !a.task ? h('p', { class: 'faint' }, 'Claude Code needs a task: give one when you start it.') : null);
  });

  // ------------------------------------------------------------ the question about a tool
  // It shows the request in full, not cut short: for a command, exactly the command
  // that will run. AgentWarden blocks a command it cannot show that way (too long,
  // holding something that looks like a secret, or invisible characters) instead of
  // asking about it.
  const WISH = [['run a command: ', 'run a command'], ['create or replace the file ', 'create or replace a file'], ['change the file ', 'change a file'], ['fetch a web page: ', 'open a web page'], ['search the web for: ', 'search the web']];
  const PART = { file_path: 'File', notebook_path: 'Notebook', content: 'New content', old_string: 'Takes out', new_string: 'Puts in', url: 'Address', prompt: 'What it wants to know from the page', query: 'Searches for', description: 'Description' };
  /** A simple request as named parts, each in a box of its own, so that text in one part cannot
   *  pass for another. The file or address comes first. Null when it is not simple: then it is
   *  shown exactly as it came. */
  function partsOf(text) {
    let v; try { v = JSON.parse(text); } catch (_) { return null; }
    const list = v && typeof v === 'object' && !Array.isArray(v) ? Object.entries(v) : [];
    const plain = ([k, x]) => /^[\w-]{1,60}$/.test(k) && ['string', 'number', 'boolean'].includes(typeof x) && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]|\r(?!\n)/.test(String(x));
    const known = Object.keys(PART), at = k => known.includes(k) ? known.indexOf(k) : known.length;
    return list.length && list.every(plain) ? list.sort((a, b) => at(a[0]) - at(b[0])).map(([k, x]) => [PART[k] || k, String(x)]) : null;
  }
  AW.hooks.approvalKinds.tool = (a, decide) => {
    const title = String(a.title || 'use a tool'), wish = WISH.find(([t]) => title.startsWith(t));
    const scope = String(a.kind_label || '').split(' · ')[1] || '';
    // A step that cannot be taken back: AgentWarden's own sentence about it stands before the command.
    const said = /^This step cannot be taken back/.test(scope) ? /^(.+?)\n\n([^]*)$/.exec(String(a.detail || '')) : null;
    const request = said ? said[2] : String(a.detail || '');
    const parts = wish && wish[1] === 'run a command' ? null : partsOf(request);
    const long = (parts ? parts.map(p => p[1]) : [request]).some(t => t.length > 220 || t.split('\n').length > 6); // more than a box shows on a phone
    const box = (text, label) => h('pre', { class: 'ap-detail', tabindex: '0', 'aria-label': label }, text);
    const el = AW.question(a, {
      title: `${AW.sbName(a.sandbox_id)} wants to ${wish ? wish[1] : title}`,
      why: [
        long ? 'Read all of it before you answer. Scroll in the box if it does not fit.' : null,
        said ? said[1] : 'The tool rules of this sandbox say to ask you first.',
        scope ? scope.replace(/`([^`]+)`/g, '“$1”').replace(/^"Always" applies to/, '“Always” counts for') + '.' : null,
      ], decide });
    // AW.question would cut a long text. Nobody can judge what is not shown.
    if (parts) el.querySelector('.ask-title').after(...parts.flatMap(([label, text]) => [h('div', { class: 'ask-part' }, label), box(text, label)]));
    else if (request) el.querySelector('.ask-title').after(box(request, 'The whole request'));
    return el;
  };
})();
