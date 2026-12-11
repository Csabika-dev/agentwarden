// Dashboard add-on for the MCP security gateway (feature B). Uses only the
// window.AW API defined in index.html. Everything shown here that came from a
// sandbox or an MCP server (tool names, descriptions, arguments) is untrusted:
// it is only ever inserted as text through AW.h, never as HTML.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, act, toast, icon, card, slot, slotDiv, openDialog, confirmDialog, trunc, fmtTime, fmtDateTime, fmtBytes, S } = AW;

  const RULES = [['ask', 'Ask me'], ['allow', 'Allow'], ['block', 'Block']];
  const RULE_WORD = { allow: 'Allow', ask: 'Ask me', block: 'Block' };
  const RULE_HELP = {
    ask: 'Every tool call waits for you to allow or block it.',
    allow: 'Tools are used without asking, unless you set a tool to Ask or Block.',
    block: 'Tools are refused, unless you allow a tool by name.',
  };
  const BY_WORD = {
    tool_rule: 'your rule for this tool', server_default: "the server's default rule", user: 'you', no_answer: 'nobody answered in time',
    not_configured: 'server not on the list', disabled: 'server turned off', invalid: 'invalid tool name',
  };
  const KIND_WORD = {
    override: 'tells the AI to ignore its instructions', new_orders: 'gives the AI new orders', hidden_from_user: 'asks to hide something from you',
    fake_system: 'pretends to be a system message', tool_preconditions: 'demands extra steps before the tool works', credential_request: 'asks for keys, passwords or private files',
    exfil_url: 'asks to send data to a web address', hidden_comment: 'hides instructions in a comment', invisible_text: 'contains invisible text',
  };
  const nameOk = n => /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(n) && !n.includes('__'); // as name_ok in mcp.rs
  const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

  // ------------------------------------------------------------ data
  // Per sandbox: { policy, calls, at, loading, err }.
  const cache = new Map();
  const enc = encodeURIComponent;
  function entry(id) { if (!cache.has(id)) cache.set(id, { policy: null, calls: null, at: 0, loading: null, err: '' }); return cache.get(id); }
  function load(id, force) {
    const c = entry(id);
    if (c.loading) return c.loading;
    if (!force && c.policy && Date.now() - c.at < 10000) return Promise.resolve(c);
    c.loading = (async () => {
      try {
        const [policy, calls] = await Promise.all([api('GET', `/api/sandboxes/${enc(id)}/mcp`), api('GET', `/api/sandboxes/${enc(id)}/mcp/calls?limit=200`)]);
        c.policy = policy; c.calls = Array.isArray(calls) ? calls : []; c.err = '';
      } catch (err) { c.err = err.message || 'Could not load the MCP settings.'; }
      c.at = Date.now(); c.loading = null;
      refreshViews(id);
      return c;
    })();
    return c.loading;
  }
  function refreshViews(id) {
    const sb = AW.selected();
    if (!sb || sb.id !== id || S.view !== 'sandbox') return;
    if (S.tab === 'mcp' || S.tab === 'overview') AW.updateMounted();
    if (S.approvals.some(a => a.kind === 'mcp' && a.sandbox_id === id)) AW.renderApprovals();
  }
  // New MCP events or MCP approvals: reload (at most every 1.5 s) for the sandbox on screen.
  const timers = new Map();
  AW.hooks.events.push(e => {
    if (!e || !e.sandbox_id) return;
    const d = AW.details(e);
    if (e.category !== 'mcp' && !(e.category === 'approval' && d.kind === 'mcp') && e.action !== 'sandbox.updated') return;
    if (!cache.has(e.sandbox_id) || timers.has(e.sandbox_id)) return;
    timers.set(e.sandbox_id, setTimeout(() => { timers.delete(e.sandbox_id); load(e.sandbox_id, true); }, 1500));
  });

  // Reads the current policy, changes it and saves it, so rules remembered in
  // the meantime (from approvals) are not overwritten by an old copy.
  async function savePolicy(id, mutate, what) {
    const r = await act(what || 'save the MCP settings', async () => {
      const cur = await api('GET', `/api/sandboxes/${enc(id)}/mcp`);
      const servers = (cur.servers || []).map(s => Object.assign({}, s, { args: [...(s.args || [])], env: Object.assign({}, s.env || {}), tools: Object.assign({}, s.tools || {}) }));
      const next = mutate(servers);
      return api('PUT', `/api/sandboxes/${enc(id)}/mcp`, { servers: next || servers });
    });
    if (r) { const c = entry(id); c.policy = r; c.at = Date.now(); refreshViews(id); AW.refreshSandboxes(); }
    return r;
  }
  async function setToolRule(id, server, tool, rule) {
    const r = await act(`change the rule for ${tool}`, () => api('POST', `/api/sandboxes/${enc(id)}/mcp/servers/${enc(server)}/tools/${enc(tool)}`, { rule }));
    if (r) {
      const c = entry(id); c.policy = r; c.at = Date.now(); refreshViews(id);
      toast('ok', rule === 'default' ? `${tool} now follows the server's default rule` : `${tool}: ${RULE_WORD[rule]}`, 'This applies to the next tool call, also while the agent is running.');
    } else load(id, true);
  }

  // ------------------------------------------------------------ small pieces
  const ruleBadge = r => h('span', { class: 'badge ' + (r === 'block' ? 'res-blocked' : r === 'ask' ? 'res-pending' : 'res-ok') }, RULE_WORD[r] || r);
  const decisionBadge = c => c.decision === 'allow' ? h('span', { class: 'badge res-ok' }, icon('check'), 'Allowed') : h('span', { class: 'badge res-blocked' }, icon('x'), 'Blocked');
  const kindsText = kinds => (Array.isArray(kinds) ? kinds : []).map(k => KIND_WORD[k] || String(k)).join('; ');
  const flagBadge = (kinds, label) => h('span', { class: 'badge sev sev-high', title: 'The text ' + (kindsText(kinds) || 'looks like instructions for the AI') }, icon('alert'), label || 'Hidden instructions');
  const cmdLine = s => [s.command, ...(s.args || [])].map(a => /\s/.test(a) ? `"${a}"` : a).join(' ');
  // Node.js from its installer (Program Files\nodejs) gives app sandboxes no access, so
  // a server started with it fails inside the sandbox (seen on Windows 11; see docs/features/mcp.md).
  const knownBlocked = cmd => /^[a-z]:\\program files( \(x86\))?\\nodejs\\/i.test(String(cmd || ''));
  const BLOCKED_NOTE = 'Windows will not let the sandbox start this program: Node.js installed in Program Files does not allow app sandboxes to run it. Use a copy of Node.js in a folder you own (for example the portable zip in your user folder) as the program.';

  // ------------------------------------------------------------ server editor (dialog and New sandbox form)
  function toRow(s) {
    return {
      name: s.name || '', command: s.command || '', argsText: (s.args || []).join('\n'),
      envText: Object.entries(s.env || {}).map(([k, v]) => `${k}=${v}`).join('\n'),
      default_rule: s.default_rule || 'ask', enabled: s.enabled !== false, tools: Object.assign({}, s.tools || {}),
    };
  }
  function fromRow(r) {
    const env = {};
    for (const line of r.envText.split(/\r?\n/)) { const t = line.trim(); if (!t) continue; const i = t.indexOf('='); env[t.slice(0, i).trim()] = t.slice(i + 1); }
    return { name: r.name.trim(), command: r.command.trim(), args: r.argsText.split(/\r?\n/).map(a => a.trim()).filter(Boolean), env, enabled: r.enabled, default_rule: r.default_rule, tools: r.tools };
  }
  // Returns a list of problems (plain sentences); empty when the rows can be sent.
  function checkRows(rows) {
    const errs = [], seen = new Set();
    rows.forEach((r, i) => {
      const label = r.name.trim() ? `"${trunc(r.name.trim(), 40)}"` : `Server ${i + 1}`;
      const n = r.name.trim();
      if (!nameOk(n)) errs.push(`${label}: use a name of up to 48 letters, digits, - or _ (starting with a letter or digit, no "__").`);
      else if (seen.has(n.toLowerCase())) errs.push(`${label}: two servers have the same name.`);
      seen.add(n.toLowerCase());
      const c = r.command.trim();
      if (!c) errs.push(`${label}: enter the program that starts the server, for example node or a full path to an .exe.`);
      else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(c)) errs.push(`${label}: servers reached over the web (HTTP or SSE) are not supported yet. Only servers started as a program on this PC can be protected.`);
      for (const line of r.envText.split(/\r?\n/)) {
        const t = line.trim(); if (!t) continue;
        const k = t.includes('=') ? t.slice(0, t.indexOf('=')).trim() : '';
        if (!ENV_RE.test(k)) { errs.push(`${label}: write environment variables as NAME=value, one per line.`); break; }
        if (/^WARDEN_/i.test(k) || /^ANTHROPIC_API_KEY$/i.test(k)) { errs.push(`${label}: ${k} is reserved for AgentWarden.`); break; }
      }
    });
    return errs;
  }
  // Claude Code / Claude Desktop style {"mcpServers": {...}}, {servers: [...]}, or one server object.
  function importJson(text) {
    const v = JSON.parse(text);
    let list = [];
    if (v && v.mcpServers && typeof v.mcpServers === 'object') list = Object.entries(v.mcpServers).map(([name, s]) => Object.assign({ name }, s));
    else if (v && Array.isArray(v.servers)) list = v.servers;
    else if (v && typeof v === 'object' && (v.command || v.url)) list = [v];
    else throw new Error('No MCP servers found. Paste a {"mcpServers": {...}} block.');
    const rows = [], skipped = [];
    for (const s of list) {
      const t = String(s.type || s.transport || '').toLowerCase();
      if (s.url || (t && t !== 'stdio')) { skipped.push(String(s.name || 'unnamed')); continue; }
      rows.push(toRow({ name: String(s.name || ''), command: String(s.command || ''), args: Array.isArray(s.args) ? s.args.map(String) : [], env: s.env && typeof s.env === 'object' ? Object.fromEntries(Object.entries(s.env).map(([k, x]) => [k, String(x)])) : {}, default_rule: 'ask' }));
    }
    return { rows, skipped };
  }

  let uid = 0;
  function serverEditor(rows, opts) {
    const box = h('div', { class: 'stack', style: 'gap:12px' });
    const errBox = h('div', { class: 'err', role: 'alert' });
    const pasteBox = h('div', { class: 'stack', style: 'display:none' });
    const showPaste = on => { pasteBox.style.display = on ? '' : 'none'; };
    const draw = () => {
      box.replaceChildren(...rows.map((r, i) => {
        const id = 'mcps' + (++uid);
        const ruleSel = h('select', { class: 'input', id: id + 'r', onchange: ev => { r.default_rule = ev.target.value; } }, RULES.map(([v, l]) => h('option', { value: v }, l)));
        ruleSel.value = r.default_rule;
        return h('div', { class: 'callout', style: 'border-left-color:var(--border-strong)' },
          h('div', { class: 'form-grid' },
            h('div', { class: 'field' }, h('label', { for: id + 'n' }, 'Name'), h('input', { class: 'input mono', id: id + 'n', value: r.name, placeholder: 'files', oninput: ev => { r.name = ev.target.value; errBox.textContent = ''; } })),
            h('div', { class: 'field' }, h('label', { for: id + 'c' }, 'Program'), h('input', { class: 'input mono', id: id + 'c', value: r.command, placeholder: 'node', oninput: ev => { r.command = ev.target.value; errBox.textContent = ''; } })),
            h('div', { class: 'field' }, h('label', { for: id + 'r' }, 'Tool calls'), ruleSel)),
          h('div', { class: 'form-grid' },
            h('div', { class: 'field' }, h('label', { for: id + 'a' }, 'Arguments (one per line)'), h('textarea', { class: 'input mono', id: id + 'a', rows: 2, placeholder: 'C:\\Users\\you\\mcp\\server.js', oninput: ev => { r.argsText = ev.target.value; } }, r.argsText)),
            h('div', { class: 'field' }, h('label', { for: id + 'e' }, 'Environment variables (NAME=value, optional)'), h('textarea', { class: 'input mono', id: id + 'e', rows: 2, oninput: ev => { r.envText = ev.target.value; errBox.textContent = ''; } }, r.envText))),
          h('div', { class: 'row' },
            opts && opts.showEnabled ? h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: r.enabled, onchange: ev => { r.enabled = ev.target.checked; } }), 'Turned on') : null,
            Object.keys(r.tools || {}).length ? h('span', { class: 'muted', style: 'font-size:12.5px' }, `${Object.keys(r.tools).length} tool rule${Object.keys(r.tools).length === 1 ? '' : 's'} kept`) : null,
            h('span', { class: 'spacer' }),
            h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { rows.splice(i, 1); draw(); } }, icon('trash'), 'Remove')));
      }), rows.length ? '' : h('p', { class: 'muted', style: 'margin:0' }, opts && opts.emptyText || 'No MCP servers.'));
    };
    const pasteArea = h('textarea', { class: 'input mono', rows: 6, 'aria-label': 'MCP servers as JSON', placeholder: '{"mcpServers": {"files": {"command": "node", "args": ["C:\\\\mcp\\\\files.js"]}}}' });
    pasteBox.append(h('label', { class: 'muted', style: 'font-size:12.5px' }, 'Paste the "mcpServers" block from a Claude Code or Claude Desktop configuration.'), pasteArea,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn btn-sm', onclick: () => {
        try {
          const { rows: got, skipped } = importJson(pasteArea.value);
          rows.push(...got); pasteArea.value = ''; showPaste(false); draw();
          errBox.textContent = skipped.length ? `Skipped ${skipped.join(', ')}: servers reached over the web (HTTP or SSE) are not supported yet.` : '';
          if (got.length) toast('ok', `Added ${got.length} server${got.length === 1 ? '' : 's'}`, 'Check the program paths, then save.');
        } catch (err) { errBox.textContent = `That is not valid MCP server JSON: ${err.message}`; }
      } }, 'Add these servers')));
    draw();
    const el = h('div', { class: 'stack', style: 'gap:10px' }, box, errBox,
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm', onclick: () => { rows.push(toRow({})); draw(); const ins = box.querySelectorAll('input.mono'); if (ins.length >= 2) ins[ins.length - 2].focus(); } }, icon('plus'), 'Add MCP server'),
        h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { const on = pasteBox.style.display === 'none'; showPaste(on); if (on) pasteArea.focus(); } }, 'Paste JSON…')),
      pasteBox,
      h('p', { class: 'hint muted', style: 'font-size:12.5px;margin:0' },
        'Only servers that run as a program on this PC (stdio) are supported. The program and a script given as a full path are made readable for the sandbox. ',
        'Windows only lets a sandbox start programs that allow it: Node.js installed in Program Files does not, so use a copy in a folder you own (for example a portable Node.js in your user folder).'));
    el._check = () => { const errs = checkRows(rows); errBox.textContent = errs.join(' '); return errs.length === 0; };
    return el;
  }

  async function editServers(sb) {
    const c = entry(sb.id);
    const rows = ((c.policy && c.policy.servers) || []).map(toRow);
    let ed;
    const saved = await openDialog(close => {
      ed = serverEditor(rows, { showEnabled: true, emptyText: 'No MCP servers yet. Add one, or paste a configuration.' });
      let busy = false;
      return h('form', { class: 'dlg-body', novalidate: true, onsubmit: async ev => {
        ev.preventDefault();
        if (busy || !ed._check()) return;
        busy = true;
        const r = await savePolicy(sb.id, () => rows.map(fromRow), 'save the MCP servers');
        busy = false;
        if (r) close(true);
      } },
        h('h2', {}, 'MCP servers of ', AW.sbName(sb.id)),
        h('p', { class: 'muted' }, 'Each server gives the agent extra tools. AgentWarden starts every server behind its guard, checks each tool call against your rules, removes secrets from answers and warns the AI about hidden instructions.'),
        ed,
        h('p', { class: 'hint muted', style: 'font-size:12.5px' }, 'Rules apply right away. A new server, or a changed program, is used the next time the agent starts.'),
        h('div', { class: 'dlg-actions dlg-sticky' },
          h('button', { type: 'button', class: 'btn', onclick: () => close(null) }, 'Cancel'),
          h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save servers')));
    }, true);
    if (saved) toast('ok', 'MCP servers saved', 'Restart the agent to use new or changed servers.');
  }

  // ------------------------------------------------------------ the MCP tab
  function guardCallout(p) {
    if (!p || !p.guard || p.guard.found) return null;
    return h('div', { class: 'callout bad' }, h('b', {}, 'The MCP guard is missing. '), 'warden-mcp.exe was not found next to wardend.exe, so MCP servers cannot be protected and are not started. Reinstall AgentWarden.');
  }

  function serversCard(sb, c) {
    const p = c.policy;
    const servers = (p && p.servers) || [];
    const actions = h('button', { type: 'button', class: 'btn btn-sm', onclick: () => editServers(sb) }, icon('settings'), servers.length ? 'Edit servers' : 'Add servers');
    if (!servers.length) {
      return card('MCP servers', 'api', actions, h('p', { class: 'muted' }, 'This sandbox has no MCP servers. MCP servers give an agent extra tools, such as reading notes, searching the web or using a database. Add one and AgentWarden will check every tool call before it runs.'));
    }
    return card('MCP servers', 'api', actions, h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Server'), h('th', {}, 'Program'), h('th', {}, 'Tool calls'), h('th', {}, ''))),
      h('tbody', {}, servers.map(s => {
        const sel = h('select', { class: 'input', 'aria-label': `Default rule for ${s.name}`, onchange: ev => {
          const v = ev.target.value;
          savePolicy(sb.id, list => { const x = list.find(y => y.name === s.name); if (x) x.default_rule = v; return list; }, `change the rule for ${s.name}`)
            .then(r => { if (r) toast('ok', `${s.name}: ${RULE_WORD[v]}`, RULE_HELP[v]); });
        } }, RULES.map(([v, l]) => h('option', { value: v }, l)));
        sel.value = s.default_rule;
        return h('tr', { key: 'srv-' + s.name },
          h('td', { class: 'nowrap' }, h('strong', {}, s.name), ' ', s.enabled ? null : h('span', { class: 'badge' }, 'Off')),
          h('td', { class: 'trunc mono', title: cmdLine(s) }, cmdLine(s),
            knownBlocked(s.command) ? h('div', { class: 'tone-warning', style: 'font-family:inherit;font-size:12px;white-space:normal' }, icon('alert'), ' ', BLOCKED_NOTE) : null),
          h('td', {}, sel),
          h('td', { class: 'nowrap' }, h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: async () => {
            if (!s.enabled || await confirmDialog({ title: `Turn off ${s.name}?`, body: 'The agent can no longer use this server. Every tool call to it is blocked; the next start leaves it out.', confirm: 'Turn off' }))
              savePolicy(sb.id, list => { const x = list.find(y => y.name === s.name); if (x) x.enabled = !s.enabled; return list; }, `turn ${s.enabled ? 'off' : 'on'} ${s.name}`);
          } }, s.enabled ? 'Turn off' : 'Turn on')));
      })))),
      h('p', { class: 'hint muted', style: 'font-size:12.5px;margin:8px 0 0' }, 'Tool calls: what happens with a tool that has no rule of its own. Rules apply right away; new or changed servers are used the next time the agent starts.'));
  }

  function toolsCard(sb, c, server) {
    const tools = (c.policy.tools && c.policy.tools[server.name]) || [];
    const flagged = tools.filter(t => t.flagged && t.flagged.length).length;
    return card(`Tools of ${server.name}`, 'list', flagged ? flagBadge([], `${flagged} suspicious`) : null,
      tools.length ? h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Tool'), h('th', {}, 'What the server says it does'), h('th', {}, 'Rule'))),
        h('tbody', {}, tools.map(t => {
          const sel = h('select', { class: 'input', style: 'min-width:190px', 'aria-label': `Rule for ${t.name}`, onchange: ev => setToolRule(sb.id, server.name, t.name, ev.target.value) },
            h('option', { value: 'default' }, `Server default (${RULE_WORD[server.default_rule]})`), RULES.map(([v, l]) => h('option', { value: v }, l)));
          sel.value = t.own_rule ? t.rule : 'default';
          const desc = String(t.description || '');
          return h('tr', { key: 'tool-' + t.name },
            h('td', { class: 'nowrap mono' }, t.name, t.unlisted ? h('div', { class: 'faint', style: 'font-family:inherit;font-size:11.5px' }, 'not offered by the server yet') : null),
            h('td', { class: 'what', title: desc }, t.flagged && t.flagged.length ? [flagBadge(t.flagged), ' '] : null, desc ? trunc(desc, 220) : h('span', { class: 'faint' }, '—')),
            h('td', {}, sel));
        }))),
        flagged ? h('p', { class: 'hint', style: 'font-size:12.5px;margin:8px 0 0' }, 'A description marked "Hidden instructions" tries to tell the AI what to do. AgentWarden passes it on with a warning to treat it as untrusted; consider blocking that tool.') : null)
      : h('p', { class: 'muted' }, server.enabled ? 'The list of tools appears here after the agent first connects to this server.' : 'This server is turned off.'));
  }

  function callsTable(el, c) {
    const flt = el._mcpFilter || '';
    const rows = (c.calls || []).filter(x => !flt || (flt === 'blocked' ? x.decision !== 'allow' : (x.warnings && x.warnings.length) || (x.result && x.result.redacted && Object.keys(x.result.redacted).length))).slice(0, 200);
    if (!rows.length) return h('p', { class: 'muted' }, flt ? 'Nothing matches this filter.' : 'No tool calls yet.');
    return h('div', { class: 'table-wrap', style: 'max-height:560px;overflow:auto' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Tool'), h('th', {}, 'Decision'), h('th', {}, 'Decided by'), h('th', {}, 'Arguments'), h('th', {}, 'Answer'))),
      h('tbody', {}, rows.map(x => {
        const r = x.result;
        const red = r && r.redacted ? Object.entries(r.redacted) : [];
        const warn = x.warnings || [];
        const args = typeof x.arguments === 'string' ? x.arguments : JSON.stringify(x.arguments ?? null);
        return h('tr', { key: 'call-' + x.seq },
          h('td', { class: 'nowrap faint', title: fmtDateTime(x.ts) }, fmtTime(x.ts)),
          h('td', { class: 'nowrap mono' }, `${x.server}/${x.tool}`),
          h('td', {}, decisionBadge(x)),
          h('td', { class: 'trunc', title: String(x.reason || '') }, BY_WORD[x.by] || String(x.by || '')),
          h('td', { class: 'trunc mono', title: args }, trunc(args.replace(/\s+/g, ' '), 120)),
          h('td', {},
            r ? h('span', {}, r.is_error ? 'Error, ' : '', fmtBytes(Number(r.bytes) || 0), r.truncated ? ', shortened' : '') : h('span', { class: 'faint' }, x.decision === 'allow' ? 'no answer yet' : '—'),
            red.length ? [' ', h('span', { class: 'badge sev sev-medium', title: 'Removed before the agent saw the answer: ' + red.map(([k, n]) => `${n} × ${k.replace(/_/g, ' ')}`).join(', ') }, icon('lock'), 'Secrets removed')] : null,
            warn.length ? [' ', flagBadge(warn.flatMap(w => w.kinds || []), 'Possible injection')] : null));
      }))));
  }

  function configBox(sb) {
    const out = h('div', { class: 'stack' });
    const det = h('details', { class: 'adv', ontoggle: async () => {
      if (!det.open || out.childElementCount) return;
      out.append(h('p', { class: 'muted' }, 'Loading…'));
      const r = await act('load the MCP configuration', () => api('GET', `/api/sandboxes/${enc(sb.id)}/mcp/config`));
      if (!r) { out.replaceChildren(); return; }
      if (!r.config) { out.replaceChildren(h('p', { class: 'muted' }, 'There is nothing to configure: this sandbox has no MCP server that is turned on, or the guard is missing.')); return; }
      const text = JSON.stringify(r.config, null, 2);
      out.replaceChildren(
        h('p', { class: 'muted', style: 'font-size:12.5px' }, 'AgentWarden passes this to Claude Code agents automatically. For another MCP client running inside this sandbox, give it this configuration (for Claude Code: --mcp-config with --strict-mcp-config). Every server is wrapped by warden-mcp.exe. It contains this sandbox\'s access key: keep it private.'),
        h('pre', { class: 'ap-detail', style: 'max-height:280px;overflow:auto' }, text),
        h('div', {}, h('button', { type: 'button', class: 'btn btn-sm', onclick: async () => {
          try { await navigator.clipboard.writeText(text); toast('ok', 'Copied the MCP configuration'); } catch (_) { toast('error', "Couldn't copy", 'Your browser did not allow it. Select the text and copy it instead.'); }
        } }, 'Copy')));
    } }, h('summary', {}, icon('chevron'), 'Use these servers with another MCP client'), h('div', { class: 'adv-body' }, out));
    return det;
  }

  AW.registerTab('mcp', 'MCP', {
    mount(el, sb) {
      if (!sb) return AW.needSandbox(el, 'MCP servers and tool calls');
      el._mcpFilter = '';
      el.append(
        h('p', { class: 'muted', style: 'margin:0 0 14px' }, 'MCP servers give the agent extra tools. AgentWarden sits between the agent and every server: it checks each tool call against your rules, removes secrets from answers and warns the AI when a tool tries to slip it instructions.'),
        slotDiv('mcp-guard'), slotDiv('mcp-err'), slotDiv('mcp-servers'), slotDiv('mcp-tools', { class: 'stack', style: 'gap:14px;margin-top:14px' }),
        h('div', { class: 'section' }, h('div', { class: 'toolbar' }, h('h3', {}, 'Tool calls'), h('span', { class: 'spacer' }),
          h('div', { class: 'field' }, h('label', { for: 'mcpFlt' }, 'Show'),
            h('select', { class: 'input', id: 'mcpFlt', onchange: ev => { el._mcpFilter = ev.target.value; AW.updateMounted(); } },
              h('option', { value: '' }, 'All tool calls'), h('option', { value: 'blocked' }, 'Blocked only'), h('option', { value: 'warn' }, 'With warnings or removed secrets')))),
          slotDiv('mcp-calls')),
        h('div', { class: 'section' }, configBox(sb)));
      load(sb.id, true);
    },
    update(el, sb) {
      if (!sb) return;
      const c = entry(sb.id);
      if (!c.policy) { slot(el, 'mcp-servers', c.err ? null : h('p', { class: 'muted' }, 'Loading MCP settings…')); slot(el, 'mcp-err', c.err ? h('div', { class: 'callout bad' }, c.err) : null); load(sb.id); return; }
      slot(el, 'mcp-err', c.err ? h('div', { class: 'callout warn', style: 'margin-bottom:14px' }, 'Showing older data: ', c.err) : null);
      slot(el, 'mcp-guard', guardCallout(c.policy));
      slot(el, 'mcp-servers', serversCard(sb, c));
      slot(el, 'mcp-tools', ((c.policy.servers) || []).map(s => toolsCard(sb, c, s)));
      slot(el, 'mcp-calls', callsTable(el, c));
      load(sb.id); // refreshes when older than 10 s
    },
  }, { after: 'network' });

  // ------------------------------------------------------------ Overview card
  AW.hooks.overviewCards.push(sb => {
    const servers = (sb.ext && sb.ext.mcp && sb.ext.mcp.servers) || [];
    if (!servers.length) return null;
    const c = entry(sb.id);
    if (!c.policy && !c.loading) load(sb.id);
    const calls = c.calls || [];
    const blocked = calls.filter(x => x.decision !== 'allow').length;
    const warns = calls.filter(x => x.warnings && x.warnings.length).length;
    const secrets = calls.filter(x => x.result && x.result.redacted && Object.keys(x.result.redacted).length).length;
    return card('MCP tools', 'api', h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => AW.goTab('mcp') }, 'Open'),
      h('div', { class: 'tiles' },
        h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Servers'), h('div', { class: 'v' }, String(servers.filter(s => s.enabled !== false).length)), h('div', { class: 's' }, trunc(servers.map(s => s.name).join(', '), 60))),
        h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Tool calls'), h('div', { class: 'v' }, c.calls ? String(calls.length) : '…'), h('div', { class: 's' }, `${blocked} blocked`)),
        h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Warnings'), h('div', { class: 'v' + (warns ? ' tone-danger' : '') }, c.calls ? String(warns) : '…'), h('div', { class: 's' }, `secrets removed in ${secrets} answer${secrets === 1 ? '' : 's'}`))));
  });

  // ------------------------------------------------------------ New sandbox form
  AW.hooks.newSandboxFields.push(d => {
    if (!d.mcpRows) d.mcpRows = [];
    const ed = serverEditor(d.mcpRows, { emptyText: 'None. The agent gets no extra tools.' });
    d.mcpCheck = ed._check;
    return h('details', { class: 'adv' }, h('summary', {}, icon('chevron'), 'MCP servers (optional): extra tools for the agent, checked by AgentWarden'),
      h('div', { class: 'adv-body' }, ed));
  });
  AW.hooks.newSandboxBody.push((body, d) => {
    const rows = (d.mcpRows || []).filter(r => r.name.trim() || r.command.trim());
    if (!rows.length) return;
    if (d.mcpCheck) d.mcpCheck(); // shows problems next to the servers; the service refuses bad entries with the same reasons
    body.mcp = { servers: rows.map(fromRow) };
  });

  // ------------------------------------------------------------ approval card
  AW.hooks.approvalKinds.mcp = (a, decide) => {
    const m = /^use the "(.+)" tool of the "(.+)" MCP server$/.exec(String(a.title || ''));
    const tool = m ? m[1] : '', server = m ? m[2] : '';
    const c = cache.get(a.sandbox_id);
    if (!c || (!c.policy && !c.loading)) load(a.sandbox_id);
    const info = c && c.policy && c.policy.tools && (c.policy.tools[server] || []).find(t => t.name === tool);
    const desc = info && info.description ? String(info.description) : '';
    return h('div', { key: 'ap-' + a.id, class: 'approval', 'data-aid': a.id },
      icon('approval'),
      h('div', { class: 'what' },
        h('div', {}, h('span', { class: 'muted' }, `${AW.sbName(a.sandbox_id)} wants to use the MCP tool `), h('strong', { class: 'mono' }, tool || trunc(a.title || '', 80)), server ? h('span', { class: 'muted' }, ` of the “${server}” server`) : null),
        desc ? h('div', { class: 'muted', style: 'font-size:12.5px;margin-top:2px' }, info.flagged && info.flagged.length ? [flagBadge(info.flagged), ' '] : null, 'The server says: ', trunc(desc, 200)) : null,
        a.detail ? h('pre', { class: 'ap-detail', 'aria-label': 'Arguments' }, trunc(a.detail, 1200)) : h('div', { class: 'faint', style: 'font-size:12.5px' }, 'No arguments.'),
        h('div', { class: 'ttl', 'data-ttl': '' }, '')),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'ap-once-' + a.id, onclick: () => decide(a, true, false) }, icon('check'), 'Allow once'),
        h('button', { type: 'button', class: 'btn btn-sm btn-primary', 'data-fkey': 'ap-always-' + a.id, title: 'Allow now and set this tool to Allow for this sandbox', onclick: () => decide(a, true, true) }, 'Always allow'),
        h('button', { type: 'button', class: 'btn btn-sm btn-danger-outline', 'data-fkey': 'ap-block-' + a.id, onclick: () => decide(a, false, false) }, icon('x'), 'Block'),
        h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'data-fkey': 'ap-blockall-' + a.id, title: 'Block now and set this tool to Block for this sandbox', onclick: () => decide(a, false, true) }, 'Always block')));
  };
})();
