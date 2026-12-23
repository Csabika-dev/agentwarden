// Dashboard add-on for the MCP security gateway (feature B). Uses only the
// window.AW API defined in index.html. Everything shown here that came from a
// sandbox or an MCP server (tool names, descriptions, arguments) is untrusted:
// it is only ever inserted as text through AW.h, never as HTML.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h, api, act, toast, icon, card, slot, slotDiv, openDialog, confirmDialog, trunc, fmtBytes, S } = AW;

  const RULES = [['ask', 'Ask me'], ['allow', 'Allow'], ['block', 'Block']];
  const RULE_WORD = { allow: 'Allow', ask: 'Ask me', block: 'Block' };
  const RULE_HELP = {
    ask: 'Every tool call waits for you to allow or block it.',
    allow: 'Tools are used without asking, unless you set a tool to Ask me or Block.',
    block: 'Tools are blocked, unless you allow a tool by name.',
  };
  // Who or what decided about a call, to be read after "blocked … :". Anything else brings its own reason.
  const BY_WORD = {
    tool_rule: 'your rule for this tool', server_default: 'your rule for the server', user: 'you said no', no_answer: 'nobody answered in time',
    not_configured: 'this server is not on the list', disabled: 'this server is turned off', invalid: 'the name of the tool is not valid', decoy: 'it carried a decoy key',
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
  // After a failure, nothing is reloaded for 15 s (not even when asked to), and
  // nothing at all once the session is not authorised: a view that keeps asking
  // for missing data can never turn into a request storm.
  const RETRY_AFTER_ERROR = 15000;
  function load(id, force) {
    const c = entry(id);
    if (c.loading) return c.loading;
    if (S.unauth) return Promise.resolve(c);
    const age = Date.now() - c.at;
    if (c.err && age < RETRY_AFTER_ERROR) return Promise.resolve(c);
    if (!force && c.policy && age < 10000) return Promise.resolve(c);
    c.loading = (async () => {
      try {
        const [policy, calls] = await Promise.all([api('GET', `/api/sandboxes/${enc(id)}/mcp`), api('GET', `/api/sandboxes/${enc(id)}/mcp/calls?limit=200`)]);
        c.policy = policy; c.calls = Array.isArray(calls) ? calls : []; c.err = '';
      } catch (err) { c.err = err.message || 'Could not load the connected tools.'; }
      c.at = Date.now(); c.loading = null;
      refreshViews(id);
      return c;
    })();
    return c.loading;
  }
  function refreshViews(id) {
    // Approval cards are shown for every sandbox, wherever the user is: rebuild them
    // so a tool description (or its "Hidden instructions" flag) loaded just now appears.
    if (S.approvals.some(a => a.kind === 'mcp' && a.sandbox_id === id)) {
      const box = document.getElementById('approvals');
      if (box) delete box.dataset.ids; // renderApprovals only redraws when this changes
      AW.renderApprovals();
    }
    const sb = AW.selected();
    if (!sb || sb.id !== id || S.view !== 'sandbox') return;
    if (S.tab === 'mcp' || S.tab === 'overview') AW.updateMounted();
  }
  // New MCP events or MCP approvals: reload (at most every 1.5 s) for the sandbox on screen.
  const timers = new Map();
  AW.hooks.events.push(e => {
    if (!e || !e.sandbox_id) return;
    const d = AW.details(e);
    if (e.category !== 'mcp' && !(e.category === 'approval' && d.kind === 'mcp') && e.action !== 'sandbox.updated') return;
    // A new MCP approval loads the tool list even if the MCP tab was never opened.
    if (!cache.has(e.sandbox_id) && !(e.category === 'approval' && d.kind === 'mcp')) return;
    if (timers.has(e.sandbox_id)) return;
    timers.set(e.sandbox_id, setTimeout(() => { timers.delete(e.sandbox_id); load(e.sandbox_id, true); }, 1500));
  });

  // Reads the current policy, changes it and saves it, so rules remembered in
  // the meantime (from approvals) are not overwritten by an old copy.
  async function savePolicy(id, mutate, what) {
    const r = await act(what || 'save the connected tools', async () => {
      const cur = await api('GET', `/api/sandboxes/${enc(id)}/mcp`);
      const servers = (cur.servers || []).map(s => Object.assign({}, s, { args: [...(s.args || [])], env: Object.assign({}, s.env || {}), tools: Object.assign({}, s.tools || {}), folders: (s.folders || []).map(f => Object.assign({}, f)) }));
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
      toast('ok', rule === 'default' ? `${tool} now follows the server's rule` : `${tool}: ${RULE_WORD[rule]}`, 'This counts from the next call on, also while the agent is running.');
    } else load(id, true);
  }

  // ------------------------------------------------------------ small pieces
  const ruleBadge = r => h('span', { class: 'badge ' + (r === 'block' ? 'res-blocked' : r === 'ask' ? 'res-pending' : 'res-ok') }, RULE_WORD[r] || r);

  const kindsText = kinds => (Array.isArray(kinds) ? kinds : []).map(k => KIND_WORD[k] || String(k)).join('; ');
  const flagBadge = (kinds, label) => h('span', { class: 'badge sev sev-high', title: 'The text ' + (kindsText(kinds) || 'looks like instructions for the AI') }, icon('alert'), label || 'Hidden instructions');
  const cmdLine = s => [s.command, ...(s.args || [])].map(a => /\s/.test(a) ? `"${a}"` : a).join(' ');

  // ------------------------------------------------------------ server editor (dialog and New sandbox form)
  const lines = t => String(t || '').split(/\r?\n/).map(a => a.trim()).filter(Boolean);
  function toRow(s) {
    const folders = s.folders || [];
    return {
      origName: s.name || '', name: s.name || '', command: s.command || '', argsText: (s.args || []).join('\n'),
      envText: Object.entries(s.env || {}).map(([k, v]) => `${k}=${v}`).join('\n'),
      readText: folders.filter(f => f.access !== 'write').map(f => f.path).join('\n'),
      writeText: folders.filter(f => f.access === 'write').map(f => f.path).join('\n'),
      default_rule: s.default_rule || 'ask', enabled: s.enabled !== false, tools: Object.assign({}, s.tools || {}),
    };
  }
  // Lines without "=" are never sent (checkRows reports them); they are not guessed at.
  function fromRow(r) {
    const env = {};
    for (const line of r.envText.split(/\r?\n/)) { const t = line.trim(); const i = t.indexOf('='); if (i <= 0) continue; env[t.slice(0, i).trim()] = t.slice(i + 1); }
    const folders = [...lines(r.readText).map(path => ({ path, access: 'read' })), ...lines(r.writeText).map(path => ({ path, access: 'write' }))];
    return { name: r.name.trim(), command: r.command.trim(), args: lines(r.argsText), env, folders, enabled: r.enabled, default_rule: r.default_rule, tools: r.tools };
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
      if (!c) errs.push(`${label}: enter the program that starts the server, for example node or a full path to ${AW.onWindows() ? 'an .exe' : 'a program'}.`);
      else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(c)) errs.push(`${label}: servers reached over the web (HTTP or SSE) are not supported yet. Only servers started as a program on this PC can be protected.`);
      for (const line of r.envText.split(/\r?\n/)) {
        const t = line.trim(); if (!t) continue;
        const k = t.includes('=') ? t.slice(0, t.indexOf('=')).trim() : '';
        if (!ENV_RE.test(k)) { errs.push(`${label}: write environment variables as NAME=value, one per line.`); break; }
        if (/^WARDEN_/i.test(k) || /^ANTHROPIC_API_KEY$/i.test(k)) { errs.push(`${label}: ${k} is reserved for AgentWarden.`); break; }
      }
      for (const p of [...lines(r.readText), ...lines(r.writeText)]) {
        if (!AW.isFullPath(p)) { errs.push(`${label}: "${trunc(p, 60)}" is not a full folder path (for example ${AW.pathExample()}).`); break; }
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
            h('div', { class: 'field' }, h('label', { for: id + 'a' }, 'Arguments (one per line)'), h('textarea', { class: 'input mono', id: id + 'a', rows: 2, placeholder: `${AW.pathExample()}${AW.pathExample().startsWith('/') ? '/' : '\\'}server.js`, oninput: ev => { r.argsText = ev.target.value; } }, r.argsText)),
            h('div', { class: 'field' }, h('label', { for: id + 'e' }, 'Environment variables (NAME=value, optional)'), h('textarea', { class: 'input mono', id: id + 'e', rows: 2, 'aria-describedby': id + 'eh', oninput: ev => { r.envText = ev.target.value; errBox.textContent = ''; } }, r.envText),
              h('div', { class: 'hint muted', id: id + 'eh', style: 'font-size:12px' }, 'Given only to this server, not to the agent. A server can still pass a value on in its answers; AgentWarden only removes known key formats from them.'))),
          h('div', { class: 'form-grid' },
            h('div', { class: 'field' }, h('label', { for: id + 'fr' }, 'Folders this server may read (one per line, optional)'), h('textarea', { class: 'input mono', id: id + 'fr', rows: 1, placeholder: AW.pathExample(), oninput: ev => { r.readText = ev.target.value; errBox.textContent = ''; } }, r.readText)),
            h('div', { class: 'field' }, h('label', { for: id + 'fw' }, 'Folders this server may change (optional)'), h('textarea', { class: 'input mono', id: id + 'fw', rows: 1, oninput: ev => { r.writeText = ev.target.value; errBox.textContent = ''; } }, r.writeText))),
          h('div', { class: 'row' },
            opts && opts.showEnabled ? h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: r.enabled, onchange: ev => { r.enabled = ev.target.checked; } }), 'Turned on') : null,
            Object.keys(r.tools || {}).length ? h('span', { class: 'muted', style: 'font-size:12.5px' }, `${Object.keys(r.tools).length} tool rule${Object.keys(r.tools).length === 1 ? '' : 's'} kept`) : null,
            h('span', { class: 'spacer' }),
            h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { rows.splice(i, 1); draw(); } }, icon('trash'), 'Remove')));
      }), rows.length ? '' : h('p', { class: 'muted', style: 'margin:0' }, opts && opts.emptyText || 'No connected tools.'));
    };
    const pasteArea = h('textarea', { class: 'input mono', rows: 6, 'aria-label': 'MCP servers as JSON', placeholder: `{"mcpServers": {"files": {"command": "node", "args": ["${AW.onWindows() ? 'C:\\\\mcp\\\\files.js' : '/home/you/mcp/files.js'}"]}}}` });
    pasteBox.append(h('label', { class: 'muted', style: 'font-size:12.5px' }, 'Paste the "mcpServers" block from a Claude Code or Claude Desktop configuration.'), pasteArea,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn btn-sm', onclick: () => {
        try {
          const { rows: got, skipped } = importJson(pasteArea.value);
          rows.push(...got); pasteArea.value = ''; showPaste(false); draw();
          errBox.textContent = skipped.length ? `Skipped ${skipped.join(', ')}: servers reached over the web (HTTP or SSE) are not supported yet.` : '';
          if (got.length) toast('ok', `Added ${got.length} server${got.length === 1 ? '' : 's'}`, 'Check the program paths, then save.');
        } catch (err) { errBox.textContent = `This is not such a configuration: ${err.message}`; }
      } }, 'Add these servers')));
    draw();
    const el = h('div', { class: 'stack', style: 'gap:10px' }, box, errBox,
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm', onclick: () => { rows.push(toRow({})); draw(); const ins = box.querySelectorAll('input.mono'); if (ins.length >= 2) ins[ins.length - 2].focus(); } }, icon('plus'), 'Add a server'),
        h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { const on = pasteBox.style.display === 'none'; showPaste(on); if (on) pasteArea.focus(); } }, 'Paste a configuration')),
      pasteBox,
      h('p', { class: 'hint muted', style: 'font-size:12.5px;margin:0' },
        'Only servers that run as a program on this PC (stdio) are supported. Each server runs in a sandbox of its own, separate from the agent: it can read its program, a script given as a full path (for Node.js also the package.json beside it), and the folders you list here, nothing else of yours. Keep these out of the folders the agent may change: AgentWarden does not start a server the agent could rewrite. ',
        'Its internet access follows this sandbox\'s network rules. Node.js from Program Files is swapped for AgentWarden\'s own copy; other programs in Program Files may not be allowed to run in a sandbox, so use a copy in a folder you own.'));
    el._check = () => { const errs = checkRows(rows); errBox.textContent = errs.join(' '); return errs.length === 0; };
    return el;
  }

  async function editServers(sb) {
    const c = entry(sb.id);
    const rows = ((c.policy && c.policy.servers) || []).map(toRow);
    let ed;
    const saved = await openDialog(close => {
      ed = serverEditor(rows, { showEnabled: true, emptyText: 'Nothing here yet. Add a server, or paste a configuration.' });
      let busy = false;
      return h('form', { class: 'dlg-body', novalidate: true, onsubmit: async ev => {
        ev.preventDefault();
        if (busy || !ed._check()) return;
        busy = true;
        // Tool rules come from the server's current settings, not from the copy this
        // dialog was opened with: a rule remembered meanwhile (an approval) is kept.
        const r = await savePolicy(sb.id, fresh => rows.map(row => {
          const s = fromRow(row);
          const cur = fresh.find(x => x.name === (row.origName || s.name));
          if (cur) s.tools = Object.assign({}, cur.tools || {});
          return s;
        }), 'save the connected tools');
        busy = false;
        if (r) close(true);
      } },
        h('h2', {}, 'Connected tools of ', AW.sbName(sb.id)),
        h('p', { class: 'muted' }, 'Each one is an MCP server: a program that gives the agent extra tools. AgentWarden runs it in a sandbox of its own, apart from the agent, and checks every call before it gets there.'),
        ed,
        h('p', { class: 'hint muted', style: 'font-size:12.5px' }, 'Rules apply right away. A changed program, argument, variable or folder is used from the agent\'s next connection to the server; a new server is offered the next time the agent starts.'),
        h('div', { class: 'dlg-actions dlg-sticky' },
          h('button', { type: 'button', class: 'btn', onclick: () => close(null) }, 'Cancel'),
          h('button', { type: 'submit', class: 'btn btn-primary' }, 'Save servers')));
    }, true);
    if (saved) toast('ok', 'Connected tools saved', 'The agent gets a new server the next time it starts.');
  }

  // ------------------------------------------------------------ the MCP tab
  function guardCallout(sb, p) {
    // Each server gets a sandbox of its own, which exists on Windows only (mcp.rs).
    if (!AW.onWindows()) return h('div', { class: 'callout warn', style: 'margin-bottom:14px' }, h('b', {}, 'Connected tools work on Windows only in this build. '), `On ${AW.osName()} no server is started: the agent gets none of these tools, whatever is set here.`);
    if (p && p.revoked) {
      return h('div', { class: 'callout warn', style: 'margin-bottom:14px' }, h('b', {}, 'The connected tools are off. '),
        'You took this sandbox\'s permissions away, so AgentWarden stopped its servers and took back the folders they could use. They stay off until you turn them on again. ',
        h('button', { type: 'button', class: 'btn btn-sm', onclick: async () => {
          const r = await act('turn the connected tools on again', async () => {
            const cur = await api('GET', `/api/sandboxes/${enc(sb.id)}/mcp`);
            return api('PUT', `/api/sandboxes/${enc(sb.id)}/mcp`, { servers: cur.servers || [], restore: true });
          });
          if (r) { const c = entry(sb.id); c.policy = r; c.at = Date.now(); refreshViews(sb.id); toast('ok', 'Connected tools are on again', 'The agent gets them the next time it starts.'); }
        } }, 'Turn them on again'));
    }
    if (!p || !p.guard || p.guard.found) return null;
    return h('div', { class: 'callout bad' }, h('b', {}, 'A part of AgentWarden is missing. '), 'The program that checks the calls (warden-mcp) is not next to wardend, so no server is started and the agent gets none of these tools. Install AgentWarden again.');
  }

  function serversCard(sb, c) {
    const p = c.policy;
    const servers = (p && p.servers) || [];
    const edit = (label, name) => h('button', { type: 'button', class: 'btn btn-sm', 'data-fkey': 'mcp-edit', onclick: () => editServers(sb) }, icon(name), label);
    if (!servers.length) return h('section', { class: 'card empty' }, h('h3', {}, 'No connected tools'), h('p', {}, 'The agent in this sandbox has only the tools it brings along.'), edit('Add a server', 'plus'));
    return card('Servers', 'api', edit('Edit servers', 'settings'), h('div', { class: 'table-wrap' }, h('table', { class: 'stack-table' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Server'), h('th', {}, 'Program'), h('th', {}, 'Rule for its tools'), h('th', {}, h('span', { class: 'sr-only' }, 'Actions')))),
      h('tbody', {}, servers.map(s => {
        const sel = h('select', { class: 'input', 'aria-label': `Rule for the tools of ${s.name}`, onchange: ev => {
          const v = ev.target.value;
          savePolicy(sb.id, list => { const x = list.find(y => y.name === s.name); if (x) x.default_rule = v; return list; }, `change the rule for ${s.name}`)
            .then(r => { if (r) toast('ok', `${s.name}: ${RULE_WORD[v]}`, RULE_HELP[v]); });
        } }, RULES.map(([v, l]) => h('option', { value: v }, l)));
        sel.value = s.default_rule;
        return h('tr', { key: 'srv-' + s.name },
          h('td', { class: 'nowrap' }, h('strong', {}, s.name), ' ', s.enabled ? null : h('span', { class: 'badge' }, 'Off')),
          h('td', { class: 'trunc mono', title: cmdLine(s) }, cmdLine(s),
            (s.folders || []).length ? h('div', { class: 'faint', style: 'font-family:inherit;font-size:12px' }, `may use ${s.folders.length} folder${s.folders.length === 1 ? '' : 's'}`) : null),
          h('td', {}, sel),
          h('td', { class: 'nowrap' }, h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: async () => {
            if (!s.enabled || await confirmDialog({ title: `Turn off ${s.name}?`, body: 'The agent can no longer use this server: every call to it is blocked, and the next start leaves it out.', confirm: 'Turn off' }))
              savePolicy(sb.id, list => { const x = list.find(y => y.name === s.name); if (x) x.enabled = !s.enabled; return list; }, `turn ${s.enabled ? 'off' : 'on'} ${s.name}`);
          } }, s.enabled ? 'Turn off' : 'Turn on')));
      })))),
      h('p', { class: 'hint muted', style: 'font-size:12.5px;margin:8px 0 0' }, 'This rule counts for every tool without a rule of its own, from the next call on. The agent gets a new server the next time it starts.'));
  }

  function toolsCard(sb, c, server) {
    const tools = (c.policy.tools && c.policy.tools[server.name]) || [];
    const flagged = tools.filter(t => t.flagged && t.flagged.length).length;
    const changed = tools.filter(t => t.changed).length;
    return card(`Tools of ${server.name}`, 'list', flagged ? flagBadge([], `${flagged} suspicious`) : null,
      tools.length ? [h('div', { class: 'table-wrap' }, h('table', { class: 'stack-table' },
        h('thead', {}, h('tr', {}, h('th', {}, 'Tool'), h('th', {}, 'What the server says it does'), h('th', {}, 'Rule'))),
        h('tbody', {}, tools.map(t => {
          const sel = h('select', { class: 'input', style: 'min-width:190px', 'aria-label': `Rule for ${t.name}`, onchange: ev => setToolRule(sb.id, server.name, t.name, ev.target.value) },
            h('option', { value: 'default' }, `As the server (${RULE_WORD[server.default_rule]})`), RULES.map(([v, l]) => h('option', { value: v }, l)));
          sel.value = t.own_rule ? t.rule : 'default';
          const desc = String(t.description || '');
          return h('tr', { key: 'tool-' + t.name },
            h('td', { class: 'nowrap mono' }, t.name, t.unlisted ? h('div', { class: 'faint', style: 'font-family:inherit;font-size:11.5px' }, 'not offered by the server yet') : null),
            h('td', { class: 'what', title: desc }, t.flagged && t.flagged.length ? [flagBadge(t.flagged), ' '] : null,
              t.changed ? [h('span', { class: 'badge sev sev-medium', title: 'Before: ' + String(t.previous || '(empty)') }, icon('alert'), 'Changed'), ' '] : null,
              desc ? trunc(desc, 220) : h('span', { class: 'faint' }, '—')),
            h('td', {}, sel));
        })))),
        flagged ? h('p', { class: 'hint', style: 'font-size:12.5px;margin:8px 0 0' }, 'A description marked "Hidden instructions" tries to tell the AI what to do. The AI gets it with a warning. Consider blocking that tool.') : null,
        changed ? h('p', { class: 'hint', style: 'font-size:12.5px;margin:8px 0 0' }, 'A tool marked "Changed" describes itself differently than when AgentWarden first saw it (point at it to see the old text). A server can change what a tool does after you allowed it.') : null,
        h('p', { class: 'hint muted', style: 'font-size:12.5px;margin:8px 0 0' }, 'This is what the server itself says. A tool that disappears and comes back keeps your rule.')]
      : h('p', { class: 'muted' }, server.enabled ? 'Its tools are listed here once the agent has connected to it.' : 'This server is turned off.'));
  }

  function callsList(el, c) {
    const flt = el._mcpFilter || '';
    const rows = (c.calls || []).filter(x => !flt || (flt === 'blocked' ? x.decision !== 'allow' : (x.warnings && x.warnings.length) || (x.result && x.result.redacted && Object.keys(x.result.redacted).length))).slice(0, 200);
    if (!rows.length) return h('p', { class: 'muted' }, flt ? 'Nothing matches this filter.' : 'The agent has not used one of these tools yet.');
    return h('ul', { class: 'rec-list' }, rows.map(x => {
      const r = x.result, ok = x.decision === 'allow', kinds = (x.warnings || []).flatMap(w => w.kinds || []);
      const red = Object.entries((r && r.redacted) || {}).map(([k, n]) => `${n} × ${k.replace(/_/g, ' ')}`).join(', ');
      const why = BY_WORD[x.by] || String(x.reason || '').replace(/\.$/, '') || 'your rules', what = `“${x.tool}” of “${x.server}”`;
      const args = typeof x.arguments === 'string' ? x.arguments : x.arguments == null ? '' : JSON.stringify(x.arguments);
      return AW.factRow({ seq: x.seq, ts: x.ts, category: 'mcp', action: 'mcp.call', result: ok ? 'ok' : 'blocked', severity: 'info', tone: ok ? 'ok' : 'blocked',
        summary: ok ? `The agent used ${what}.` : `Blocked ${what}: ${why}.` },
      () => [
        ['Sent along', args || 'nothing'],
        ['Answer', r ? fmtBytes(Number(r.bytes) || 0) + (r.is_error ? ', an error' : '') + (r.truncated ? ', shortened' : '') : ok ? 'none yet' : ''],
        ['Allowed by', !ok ? '' : x.by === 'user' ? 'you' : why],
        ['Taken out', red && red + ', before the agent saw the answer'],
        ['Warning', kinds.length ? 'The answer ' + kindsText(kinds) : ''],
      ],
      red || kinds.length ? [red ? h('span', { class: 'badge sev sev-medium' }, icon('lock'), 'Keys taken out') : null, red && kinds.length ? ' ' : null, kinds.length ? flagBadge(kinds, 'Possible hidden instructions') : null] : null);
    }));
  }

  function configBox(sb) {
    const out = h('div', { class: 'stack' });
    const det = h('details', { class: 'adv', ontoggle: async () => {
      if (!det.open || out.childElementCount) return;
      out.append(h('p', { class: 'muted' }, 'Loading…'));
      const r = await act('load the configuration', () => api('GET', `/api/sandboxes/${enc(sb.id)}/mcp/config`));
      if (!r) { out.replaceChildren(); return; }
      if (!r.config) { out.replaceChildren(h('p', { class: 'muted' }, 'There is nothing to configure: no server of this sandbox is turned on, or a part of AgentWarden is missing.')); return; }
      const text = JSON.stringify(r.config, null, 2);
      out.replaceChildren(
        h('p', { class: 'muted', style: 'font-size:12.5px' }, 'AgentWarden passes this to Claude Code agents automatically. For another MCP client running inside this sandbox, give it this configuration (for Claude Code: --mcp-config with --strict-mcp-config). Each entry only connects to AgentWarden through its program warden-mcp; it holds no program paths, keys or passwords, and only works from inside this sandbox while AgentWarden runs.'),
        h('pre', { class: 'ap-detail', style: 'max-height:280px;overflow:auto' }, text),
        h('div', {}, h('button', { type: 'button', class: 'btn btn-sm', onclick: async () => {
          try { await navigator.clipboard.writeText(text); toast('ok', 'Configuration copied'); } catch (_) { toast('error', "Couldn't copy", 'Your browser did not allow it. Select the text and copy it instead.'); }
        } }, 'Copy')));
    } }, h('summary', {}, icon('chevron'), 'Use these servers with another MCP client'), h('div', { class: 'adv-body' }, out));
    return det;
  }

  AW.registerTab('mcp', 'MCP', {
    mount(el, sb) {
      if (!sb) return AW.needSandbox(el, 'connected tools');
      el._mcpFilter = '';
      el.append(
        AW.tabHead('Connected tools (MCP servers)', 'Programs that give the agent extra tools, such as reading your notes or using a database. AgentWarden runs each one apart from the agent and checks every call before it gets there.'),
        slotDiv('mcp-guard'), slotDiv('mcp-err'), slotDiv('mcp-servers'), slotDiv('mcp-tools', { class: 'stack', style: 'gap:14px;margin-top:14px' }),
        h('div', { class: 'section', 'data-mcp-used': '', hidden: true }, h('div', { class: 'toolbar' }, h('h2', {}, 'Every call'), h('span', { class: 'spacer' }),
          h('select', { class: 'input', id: 'mcpFlt', 'aria-label': 'Which calls to show', onchange: ev => { el._mcpFilter = ev.target.value; AW.updateMounted(); } },
            h('option', { value: '' }, 'All calls'), h('option', { value: 'blocked' }, 'Only blocked ones'), h('option', { value: 'warn' }, 'With a warning or keys taken out'))),
          slotDiv('mcp-calls')),
        h('div', { class: 'section stack', 'data-mcp-used': '', hidden: true },
          AW.fold('mcp-about', 'What AgentWarden checks, and what it cannot', h('p', {}, 'Every call is checked against your rules. Keys in known formats are taken out of the answers. When an answer or a description looks like it carries instructions for the AI, the AI is warned; that check looks for patterns and can miss things. What a server does with a call you allowed is up to the server.')),
          configBox(sb)));
      load(sb.id, true);
    },
    update(el, sb) {
      if (!sb) return;
      const c = entry(sb.id);
      if (!c.policy) { slot(el, 'mcp-servers', c.err ? null : h('p', { class: 'muted' }, 'Loading…')); slot(el, 'mcp-err', c.err ? h('div', { class: 'callout bad' }, c.err) : null); load(sb.id); return; }
      // Without a server there is nothing to filter, explain or configure. Old calls stay visible.
      for (const x of el.querySelectorAll('[data-mcp-used]')) x.hidden = !(c.policy.servers || []).length && !(c.calls || []).length;
      slot(el, 'mcp-err', c.err ? h('div', { class: 'callout warn', style: 'margin-bottom:14px' }, 'Showing older data: ', c.err) : null);
      slot(el, 'mcp-guard', guardCallout(sb, c.policy));
      slot(el, 'mcp-servers', serversCard(sb, c));
      slot(el, 'mcp-tools', ((c.policy.servers) || []).map(s => toolsCard(sb, c, s)));
      slot(el, 'mcp-calls', callsList(el, c));
      load(sb.id); // refreshes when older than 10 s
    },
  }, { after: 'network' });

  // ------------------------------------------------------------ Overview card
  AW.hooks.overviewCards.push(sb => {
    const servers = (sb.ext && sb.ext.mcp && sb.ext.mcp.servers) || [];
    if (!servers.length) return null;
    const c = entry(sb.id);
    if (!c.policy && !c.loading) load(sb.id); // at most every 15 s after a failure (see load)
    const calls = c.calls || [];
    const blocked = calls.filter(x => x.decision !== 'allow').length;
    const warns = calls.filter(x => x.warnings && x.warnings.length).length;
    const secrets = calls.filter(x => x.result && x.result.redacted && Object.keys(x.result.redacted).length).length;
    return card('Connected tools', 'api', h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => AW.goTab('mcp') }, 'Show calls'),
      h('div', { class: 'tiles' },
        h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Servers'), h('div', { class: 'v' }, String(servers.filter(s => s.enabled !== false).length)), h('div', { class: 's' }, trunc(servers.map(s => s.name).join(', '), 60))),
        h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Calls'), h('div', { class: 'v' }, c.calls ? String(calls.length) : '…'), h('div', { class: 's' }, `${blocked} blocked`)),
        h('div', { class: 'tile' }, h('div', { class: 'k' }, 'Warnings'), h('div', { class: 'v' + (warns ? ' tone-danger' : '') }, c.calls ? String(warns) : '…'), h('div', { class: 's' }, `keys taken out of ${secrets} answer${secrets === 1 ? '' : 's'}`))));
  });

  // ------------------------------------------------------------ New sandbox form
  AW.hooks.newSandboxFields.push(d => {
    if (!d.mcpRows) d.mcpRows = [];
    const ed = serverEditor(d.mcpRows, { emptyText: 'None. The agent gets no extra tools.' });
    d.mcpCheck = ed._check;
    const det = h('details', { class: 'adv' }, h('summary', {}, icon('chevron'), 'Connected tools (MCP servers), optional'),
      h('div', { class: 'adv-body' }, ed));
    d.mcpOpen = () => { for (let x = det; x; x = x.parentElement.closest('details')) x.open = true; const err = det.querySelector('.err'); if (err) err.scrollIntoView({ block: 'nearest' }); };
    return det;
  });
  AW.hooks.newSandboxBody.push((body, d) => {
    const rows = (d.mcpRows || []).filter(r => r.name.trim() || r.command.trim());
    if (!rows.length) return;
    // Problems are shown next to the servers and the sandbox is not created.
    if (d.mcpCheck && !d.mcpCheck()) { if (d.mcpOpen) d.mcpOpen(); return false; }
    body.mcp = { servers: rows.map(fromRow) };
  });

  // ------------------------------------------------------------ the question about a call
  AW.hooks.approvalKinds.mcp = (a, decide) => {
    const m = /^use the "(.+)" tool of the "(.+)" MCP server$/.exec(String(a.title || ''));
    const tool = m ? m[1] : '', server = m ? m[2] : '', who = AW.sbName(a.sandbox_id);
    const c = cache.get(a.sandbox_id);
    if (!c || (!c.policy && !c.loading)) load(a.sandbox_id); // redraws this card when done (refreshViews)
    const info = c && c.policy && c.policy.tools && (c.policy.tools[server] || []).find(t => t.name === tool);
    const desc = info && info.description ? String(info.description) : '', odd = !!(info && info.flagged && info.flagged.length);
    const el = AW.question(a, {
      title: tool ? `${who} wants to use “${tool}” of the connected tool “${server}”` : `${who} wants to ${a.title || 'use a connected tool'}`,
      why: [
        odd ? [flagBadge(info.flagged), ' The description of this tool tries to tell the AI what to do.'] : null,
        info && info.changed ? [h('span', { class: 'badge sev sev-medium', title: 'Before: ' + String(info.previous || '(empty)') }, icon('alert'), 'Changed'), ' The tool describes itself differently than before.'] : null,
        desc ? `The server says about it: ${trunc(desc, 200)}` : null,
        a.can_remember ? '“Always” counts for this tool in this sandbox.' : 'Not everything it sends fits here, so your answer counts for this one call only.',
      ], decide });
    // The whole text the service sent: it lists every argument and says plainly what is not shown.
    const sent = String(a.detail || '').replace(/^Arguments \((.+)\):\n/, 'Sent along ($1):\n');
    el.querySelector('.ask-title').after(h('pre', { class: 'ap-detail', tabindex: '0', 'aria-label': 'What it sends' }, /^(Sent along .+\n\(no arguments\)\s*)?$/.test(sent) ? 'Nothing is sent along.' : sent));
    return el;
  };
})();
