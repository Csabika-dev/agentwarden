// Dashboard add-on for the setup feature. Uses the window.AW API defined in index.html.
//
// "Run an agent in a sandbox": a guided flow that asks which agent to run and what it should do,
// lets AgentWarden suggest the permissions the task needs (POST /api/setup/propose),
// shows them in plain words with a checkbox for each, and only creates the sandbox once
// the user approves (POST /api/setup/apply). Also: low-impact (gaming) mode in the
// New sandbox dialog, a "How this sandbox was set up" card on the Overview tab, and the
// programs found on this PC, each with a button that runs it in a sandbox.
//
// Everything shown here that came from the AI or a file name is inserted as text with
// AW.h(...), never as HTML.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { S, $, h, api, act, toast, icon, card, openDialog, trunc } = AW;

  const REFERENCE_MODEL = 'claude-opus-5-6';
  const TASK_MAX = 8000;
  const LOW_FALLBACK = { memory_mb: 1536, cpu_percent: 15, max_processes: 32 };
  const PROFILE_ORDER = ['casual', 'developer', 'strict', 'research'];
  // Agent kinds that start in a project folder (agents.rs BRIDGED_KINDS).
  const BRIDGED = ['claude-code', 'cli'];
  // Files written in these can run outside the sandbox later (PowerShell start-up
  // scripts, Desktop shortcuts), so the quick setup shares them read-only.
  const READ_ONLY_FOLDERS = ['documents', 'desktop'];

  // ------------------------------------------------------------ styles (static text only)
  document.head.append(h('style', {}, `
.aw-steps { display: flex; gap: 6px; list-style: none; padding: 0; margin: 6px 0 0; font-size: 12.5px; color: var(--faint); flex-wrap: wrap; }
.aw-steps li { display: flex; align-items: center; gap: 6px; }
.aw-steps li + li::before { content: ''; width: 18px; height: 1px; background: var(--border-strong); }
.aw-steps li[aria-current="step"] { color: var(--accent-strong); font-weight: 600; }
.aw-pick { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; padding: 10px 12px; border: 1px solid var(--border-strong); border-radius: var(--radius); background: var(--panel-2); }
.aw-pick .aw-path { font-family: var(--mono); font-size: 12.5px; color: var(--muted); overflow-wrap: anywhere; }
.aw-perm { display: grid; grid-template-columns: 20px minmax(0, 1fr) auto; gap: 4px 10px; align-items: start; padding: 9px 0; border-top: 1px solid var(--border); }
.aw-perm:first-child { border-top: 0; }
.aw-perm input[type=checkbox] { width: 16px; height: 16px; margin-top: 2px; accent-color: var(--accent); }
.aw-perm .aw-what { font-weight: 560; overflow-wrap: anywhere; }
.aw-perm .aw-why { grid-column: 2 / 4; font-size: 12.5px; color: var(--faint); }
.aw-perm select { height: 28px; font-size: 12.5px; }
.aw-never li { margin: 3px 0; }
.aw-never .aw-why { color: var(--faint); font-size: 12.5px; }
.aw-agents { display: grid; gap: 8px; }
.aw-agent-row { display: flex; gap: 10px; align-items: center; padding: 8px 0; border-top: 1px solid var(--border); }
.aw-agent-row:first-child { border-top: 0; }
.aw-agent-row .aw-grow { flex: 1; min-width: 0; }
.aw-agent-row small { display: block; color: var(--faint); font-size: 12px; overflow-wrap: anywhere; }
.aw-loading { display: inline-flex; gap: 8px; align-items: center; color: var(--muted); font-size: 13px; }
.aw-spin { width: 14px; height: 14px; border: 2px solid var(--border-strong); border-top-color: var(--accent); border-radius: 50%; animation: aw-spin .8s linear infinite; }
@keyframes aw-spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .aw-spin { animation: none; } }
`));

  // ------------------------------------------------------------ data
  let profilesCache = null;
  async function loadProfiles() {
    if (profilesCache) return profilesCache;
    try { profilesCache = await api('GET', '/api/setup/profiles'); } catch (_) { profilesCache = null; }
    return profilesCache;
  }
  const lowInfo = () => (profilesCache && profilesCache.low_impact) || LOW_FALLBACK;
  const profileById = id => ((profilesCache && profilesCache.profiles) || []).find(p => p.id === id) || null;

  function lowImpactLimits(l) {
    const li = lowInfo();
    const cpu = Number(l.cpu_percent) || 0;
    return {
      memory_mb: Math.max(64, Math.min(Number(l.memory_mb) || li.memory_mb, li.memory_mb)),
      cpu_percent: Math.max(1, cpu <= 0 || cpu >= 100 ? li.cpu_percent : Math.min(cpu, li.cpu_percent)),
      max_processes: Math.max(1, Math.min(Number(l.max_processes) || li.max_processes, li.max_processes)),
      low_priority: true,
    };
  }

  // The agents a user can pick: detected agents first (Claude Code first of all), then
  // the built-in agent and any other program. Mirrors the New sandbox dialog.
  async function agentOptions() {
    if (S.agents == null) await AW.loadAgents();
    // Node.js, Python and a server for AI models are no agents: whoever needs one has a script to run ("Another program").
    const detected = (S.agents || []).filter(a => a.kind !== 'runtime').map(a => ({
      key: 'det:' + a.id, label: a.name || a.id, id: a.id, help: a.kind === 'cli' ? a.note : '',
      desc: a.launchable === false ? (a.note || 'Found, but it cannot run in a sandbox yet.') : (a.path || a.note || ''),
      kind: a.launch && a.launch.kind ? a.launch.kind : (a.kind === 'reference' ? 'reference' : 'command'),
      command: a.launch && a.launch.command != null ? a.launch.command : AW.quoteCmd(a.path),
      disabled: a.launchable === false, detected: true,
    }));
    const rank = o => (o.id === 'claude-code' ? 0 : 1);
    const usable = detected.filter(o => !o.disabled).sort((a, b) => rank(a) - rank(b));
    return usable.concat([
      { key: 'reference', label: 'Built-in agent (Claude)', desc: 'Comes with AgentWarden. Works with Claude, with your API key from Settings.', kind: 'reference', command: '' },
      { key: 'custom', label: 'Another program', desc: 'Run any program or script you choose.', kind: 'command', command: '' },
    ], detected.filter(o => o.disabled));
  }
  function agentPayload(opt, command) {
    if (opt.kind === 'reference') return { kind: 'reference', model: REFERENCE_MODEL };
    return { kind: opt.kind, command: (opt.key === 'custom' ? command : opt.command || command || '').trim() };
  }

  // ------------------------------------------------------------ small pieces
  const spinner = text => h('span', { class: 'aw-loading', role: 'status' }, h('span', { class: 'aw-spin', 'aria-hidden': 'true' }), text);
  const access = a => (a === 'write' ? 'Read and change' : 'Read only');
  const domainLabel = d => String(d || '').replace(/^=/, '');
  function stepper(cur) {
    const names = ['Agent', 'Task', 'Review'];
    return h('ol', { class: 'aw-steps', 'aria-label': 'Steps' }, names.map((n, i) => h('li', { 'aria-current': i === cur ? 'step' : null }, `${i + 1}. ${n}`)));
  }
  function errBox() { return h('div', { class: 'err', role: 'alert', style: 'font-size:12.5px;color:var(--danger-strong)' }); }

  // Folder chooser: the native Windows folder window, with a typed path as a fallback. There is no
  // such window on Linux and macOS (setup.rs): there the path is typed.
  // onChosen({path, name}) is called with a folder the service accepted. `label` names the
  // path box for screen readers when no visible <label for=id> exists.
  function folderChooser({ id, onChosen, title, hint, label }) {
    const err = errBox();
    const inp = h('input', { class: 'input mono', id, spellcheck: 'false', autocomplete: 'off', placeholder: AW.pathExample(),
      'aria-label': label || null, 'aria-describedby': hint ? id + '-hint' : null });
    let busy = false;
    const pickBtn = h('button', { type: 'button', class: 'btn' }, icon('folder'), 'Choose folder…');
    const useBtn = h('button', { type: 'button', class: 'btn' }, 'Use this path');
    const status = h('div', { 'aria-live': 'polite' });
    const setBusy = (b, msg) => { busy = b; pickBtn.disabled = b; useBtn.disabled = b; status.replaceChildren(b ? spinner(msg) : ''); };
    const accept = r => {
      if (r && r.ok && r.folder) { err.textContent = ''; inp.value = ''; inp.removeAttribute('aria-invalid'); onChosen(r.folder); return true; }
      if (r && r.problem) { err.textContent = r.problem; inp.setAttribute('aria-invalid', 'true'); }
      return false;
    };
    pickBtn.onclick = async () => {
      if (busy) return;
      err.textContent = '';
      setBusy(true, 'A folder window is open on your desktop. It may be behind this browser window.');
      try {
        const r = await api('POST', '/api/setup/pick-folder', { title: title || 'Choose the folder the agent may use' });
        if (!r || r.cancelled) return;
        accept(r);
      } catch (e) {
        err.textContent = e.status === 409 ? e.message : `The folder window could not be opened (${e.message}). Type the folder path instead.`;
        inp.focus();
      } finally { setBusy(false); }
    };
    const useTyped = async () => {
      if (busy) return false;
      const raw = inp.value.trim();
      if (!raw) { err.textContent = AW.onWindows() ? 'Type a folder path first, or choose a folder.' : 'Type a folder path first.'; inp.setAttribute('aria-invalid', 'true'); inp.focus(); return false; }
      setBusy(true, 'Checking the folder…');
      try { return accept(await api('POST', '/api/setup/check-folder', { path: raw })); }
      catch (e) { err.textContent = e.message; return false; }
      finally { setBusy(false); }
    };
    useBtn.onclick = useTyped;
    inp.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); useTyped(); } });
    inp.addEventListener('input', () => { err.textContent = ''; inp.removeAttribute('aria-invalid'); });
    const el = h('div', { class: 'stack', style: 'gap:6px' },
      AW.onWindows() ? h('div', { class: 'row' }, pickBtn, h('span', { class: 'faint', style: 'font-size:12.5px' }, 'or type the path:'))
        : h('div', { class: 'faint', style: 'font-size:12.5px' }, 'Type the full path of the folder:'),
      h('div', { class: 'row', style: 'flex-wrap:nowrap' }, inp, useBtn),
      status, err,
      hint ? h('div', { class: 'hint', id: id + '-hint', style: 'font-size:12px;color:var(--faint)' }, hint) : null);
    // A path that was typed but not confirmed: whoever goes on means it. False when it cannot be used.
    el._take = async () => !inp.value.trim() || await useTyped() || (inp.focus(), false);
    return el;
  }

  // ------------------------------------------------------------ the guided flow
  // What somebody entered and closed without creating a sandbox. Offered the next time; only in memory.
  let draft = null;
  async function openProtect(preset) {
    preset = preset || {};
    const [options] = await Promise.all([agentOptions(), loadProfiles()]);
    const ai = !!(profilesCache && profilesCache.ai_available);
    const st = {
      step: 0,
      agentKey: (options.find(o => o.key === preset.agentKey && !o.disabled) || options.find(o => !o.disabled) || options[0]).key,
      command: '', task: preset.task || '', project: null,
      proposal: null, folders: [], allow: [], profile: 'casual', low: false, budget: 2, name: '',
    };
    const opt = () => options.find(o => o.key === st.agentKey) || options[0];
    let offer = draft;

    const made = await openDialog(close => {
      const root = h('div', { class: 'dlg-body' });
      const show = n => {
        st.step = n;
        root.replaceChildren(n === 0 ? stepAgent() : n === 1 ? stepTask() : stepReview());
        const f = root.querySelector('[data-first]') || root.querySelector('h2');
        if (f) { if (f.tagName === 'H2') f.setAttribute('tabindex', '-1'); f.focus(); }
      };
      const head = (title, sub) => h('div', {}, h('h2', { id: 'awpTitle' }, title), sub ? h('p', { class: 'muted', style: 'margin-top:4px' }, sub) : null, stepper(st.step));

      // ---- step 1: agent
      function stepAgent() {
        const err = errBox();
        const cmdInp = h('input', { class: 'input mono', id: 'awp-cmd', value: st.command, spellcheck: 'false', placeholder: 'python agent.py', oninput: ev => { st.command = ev.target.value; err.textContent = ''; } });
        const cmdField = h('div', { class: 'field' }, h('label', { for: 'awp-cmd' }, 'Program to run'), cmdInp,
          h('div', { class: 'hint' }, 'It starts inside the sandbox, in its own workspace folder.'));
        const hint = AW.keyHint(() => close(null));
        const syncCmd = () => { cmdField.style.display = st.agentKey === 'custom' ? '' : 'none'; hint.style.display = AW.keyMissing(opt().kind) ? '' : 'none'; };
        const radios = h('div', { class: 'agent-opts' }, options.filter(o => !o.disabled).map(o => h('label', { class: 'agent-opt' },
          h('input', { type: 'radio', name: 'awp-agent', value: o.key, checked: st.agentKey === o.key, 'data-first': st.agentKey === o.key ? '' : null,
            onchange: () => { st.agentKey = o.key; err.textContent = ''; syncCmd(); } }),
          h('span', { class: 'box' }, h('strong', {}, o.label, o.detected ? h('span', { class: 'badge', style: 'margin-left:6px' }, 'Found on this PC') : null), h('small', {}, trunc(o.desc || '', 160))))));
        syncCmd();
        return h('form', { class: 'stack', style: 'gap:16px', onsubmit: ev => {
          ev.preventDefault();
          if (st.agentKey === 'custom' && !st.command.trim()) { err.textContent = 'Enter the program to run, for example python agent.py.'; cmdInp.focus(); return; }
          show(1);
        } },
          head('Run an agent in a sandbox', 'It can use only the folders and websites you approve. Nothing changes until then.'),
          offer ? AW.unfinished(offer.task.trim(), () => { Object.assign(st, offer, { again: true }); offer = null; show(st.step); }) : null,
          h('fieldset', {}, h('legend', {}, 'Which agent do you want to run?'), radios, AW.cannotRun(options)),
          hint, cmdField, err,
          h('div', { class: 'dlg-actions dlg-sticky' },
            h('button', { type: 'button', class: 'btn', onclick: () => close(null) }, 'Cancel'),
            h('button', { type: 'submit', class: 'btn btn-primary' }, 'Next')));
      }

      // ---- step 2: task and project folder
      function stepTask() {
        const err = errBox();
        const taskInp = h('textarea', { class: 'input', id: 'awp-task', rows: 4, maxlength: String(TASK_MAX), 'data-first': '',
          placeholder: 'For example: Make me a website for my Minecraft server', oninput: ev => { st.task = ev.target.value; err.textContent = ''; } }, st.task);
        const projBox = h('div');
        let chooser = null;
        const drawProject = () => projBox.replaceChildren(st.project
          ? h('div', { class: 'aw-pick' }, icon('folder'), h('div', { style: 'flex:1;min-width:0' }, h('strong', {}, st.project.name), h('div', { class: 'aw-path' }, st.project.path)),
            h('button', { type: 'button', class: 'btn btn-sm', onclick: () => { st.project = null; drawProject(); } }, 'Change'))
          : chooser = folderChooser({ id: 'awp-proj', title: 'Choose the project folder', onChosen: f => { st.project = f; drawProject(); },
            hint: 'Optional. The agent will be allowed to work in this folder. Without one it works in an empty workspace of its own, and what it makes is on its page under “Files”. System folders, whole drives, sign-in keys and app settings are refused.' }));
        drawProject();
        let busy = false;
        const go = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Suggest permissions');
        const busyBox = h('div', { 'aria-live': 'polite' });
        const submit = async ev => {
          ev.preventDefault();
          if (busy) return;
          if (!st.task.trim()) { err.textContent = 'Describe the task in a sentence or two, so AgentWarden can work out what the agent needs.'; taskInp.setAttribute('aria-invalid', 'true'); taskInp.focus(); return; }
          busy = true; go.disabled = true;
          if (!st.project && !(await chooser._take())) { busy = false; go.disabled = false; return; }
          busyBox.replaceChildren(spinner(ai ? 'Asking Claude what this task needs… this can take up to a minute.' : 'Working out what this task needs…'));
          const o = opt();
          try {
            const p = await api('POST', '/api/setup/propose', { task: st.task.trim(), agent: { kind: o.kind, command: o.key === 'custom' ? st.command : (o.command || '') }, project: st.project ? st.project.path : null });
            takeProposal(p);
            show(2);
          } catch (e) {
            err.textContent = e.message || 'The permissions could not be worked out.';
          } finally { busy = false; go.disabled = false; busyBox.replaceChildren(); }
        };
        return h('form', { class: 'stack', style: 'gap:16px', onsubmit: submit },
          head('What should it do?', `Agent: ${opt().label}`),
          h('div', { class: 'field' }, h('label', { for: 'awp-task' }, 'Describe the task in your own words'), taskInp,
            h('div', { class: 'hint' }, ai
              ? `Claude (${(profilesCache && profilesCache.ai_model) || 'AI'}) reads the task to suggest permissions, using your API key. Only the task, the agent's name and the project folder's name are sent.`
              : 'AgentWarden suggests permissions from the words in your task. Add an API key in Settings to let Claude suggest them instead.')),
          h('div', { class: 'field' }, h('label', { for: 'awp-proj' }, 'Project folder'), projBox),
          busyBox, err,
          h('div', { class: 'dlg-actions dlg-sticky' },
            h('button', { type: 'button', class: 'btn', onclick: () => show(0) }, 'Back'),
            go));
      }

      function takeProposal(p) {
        st.proposal = p;
        st.folders = (p.folders || []).map(f => Object.assign({}, f));
        st.allow = ((p.network && p.network.allow) || []).map(d => Object.assign({}, d));
        st.profile = PROFILE_ORDER.includes(p.profile) ? p.profile : 'casual';
        st.low = !!p.low_impact;
        const prof = profileById(st.profile);
        st.budget = prof && prof.gateway ? prof.gateway.budget_usd : (Number(p.budget_usd) || 2);
        st.name = st.task.trim().split(/\s+/).slice(0, 8).join(' ').slice(0, 60);
      }

      // ---- step 3: review and approve
      function stepReview() {
        const p = st.proposal || {};
        const err = errBox();
        const fromAi = p.source === 'ai';

        // Claude Code and command-line agents work in their project folder and can only
        // start if they may change it, so that row stays "Read and change".
        const bridged = BRIDGED.includes(opt().kind);
        const isProject = f => !f.known && st.project && f.path === st.project.path;
        const folderRows = h('div');
        const drawFolders = () => folderRows.replaceChildren(...(st.folders.length ? st.folders.map((f, i) => {
          const cid = 'awp-f' + i;
          const locked = bridged && isProject(f);
          if (locked) f.access = 'write';
          const readOnly = !locked && READ_ONLY_FOLDERS.includes(f.known);
          if (readOnly) f.access = 'read';
          return h('div', { class: 'aw-perm' },
            h('input', { type: 'checkbox', id: cid, checked: f.checked, onchange: ev => { f.checked = ev.target.checked; refreshReview(); } }),
            h('label', { for: cid, class: 'aw-what' }, f.label, f.personal ? h('span', { class: 'badge', style: 'margin-left:6px' }, 'Personal folder') : null,
              f.path && !f.personal ? h('span', { class: 'aw-path mono faint', style: 'display:block;font-size:12px;font-weight:400' }, f.path) : null),
            h('select', { class: 'input', 'aria-label': `Access to ${f.label}`, value: f.access, disabled: locked, 'aria-describedby': locked || readOnly ? cid + '-lock' : null,
              onchange: ev => { f.access = ev.target.value; refreshReview(); } },
              h('option', { value: 'read' }, 'Read only'), h('option', { value: 'write', disabled: readOnly }, 'Read and change')),
            f.why || locked || readOnly ? h('div', { class: 'aw-why', id: locked || readOnly ? cid + '-lock' : null }, f.why || '',
              locked ? `${f.why ? ' ' : ''}${opt().kind === 'claude-code' ? 'Claude Code' : 'A command-line agent'} works in this folder and needs to change files in it. Untick it to keep the agent in its own empty workspace instead.` : '',
              readOnly && !/Read only/.test(f.why || '') ? `${f.why ? ' ' : ''}Shared as “Read only”, because files written in ${f.label} could run outside the sandbox later. To let the agent change files, add a folder inside ${f.label} instead.` : '') : null);
        }) : [h('p', { class: 'faint', style: 'font-size:13px' }, 'No folders. The agent works only in its own empty workspace. What it makes is on its page under “Files”.')]));
        drawFolders();
        let addingFolder = false, chooser = null;
        const addFolderBox = h('div');
        const drawAddFolder = () => addFolderBox.replaceChildren(addingFolder
          ? chooser = folderChooser({ id: 'awp-addf', title: 'Choose a folder the agent may use', label: 'Folder to add (full path)', onChosen: f => {
            if (!st.folders.some(x => x.path === f.path)) st.folders.push({ known: null, path: f.path, label: f.name, access: 'read', why: 'You added this folder.', personal: false, checked: true });
            addingFolder = false; drawFolders(); drawAddFolder(); refreshReview();
          } })
          : h('button', { type: 'button', class: 'btn btn-sm', onclick: () => { addingFolder = true; drawAddFolder(); const i = addFolderBox.querySelector('button'); if (i) i.focus(); } }, icon('plus'), 'Add a folder'));
        drawAddFolder();

        const siteRows = h('div');
        const drawSites = () => siteRows.replaceChildren(...(st.allow.length ? st.allow.map((d, i) => {
          const cid = 'awp-d' + i;
          return h('div', { class: 'aw-perm' },
            h('input', { type: 'checkbox', id: cid, checked: d.checked, onchange: ev => { d.checked = ev.target.checked; refreshReview(); } }),
            h('label', { for: cid, class: 'aw-what mono' }, domainLabel(d.domain)),
            h('span', {}),
            d.why ? h('div', { class: 'aw-why' }, d.why) : null);
        }) : [h('p', { class: 'faint', style: 'font-size:13px' }, 'No websites are allowed in advance.')]));
        drawSites();
        const siteErr = errBox();
        const siteInp = h('input', { class: 'input mono', id: 'awp-site', placeholder: 'example.com', spellcheck: 'false', autocomplete: 'off', oninput: () => { siteErr.textContent = ''; } });
        const addSite = () => {
          let v = siteInp.value.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/\.$/, '');
          if (!v) return true;
          if (!/^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/.test(v)) { siteErr.textContent = `“${trunc(siteInp.value, 60)}” is not a website name. Use a form like example.com.`; return false; }
          v = v.replace(/^\*\./, '');
          if (!st.allow.some(d => domainLabel(d.domain) === v)) st.allow.push({ domain: v, why: 'You added this website.', checked: true });
          siteInp.value = ''; drawSites(); refreshReview();
          return true;
        };
        siteInp.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); addSite(); } });

        const profHelp = h('div', { class: 'hint', 'aria-live': 'polite' });
        const budgetInp = h('input', { class: 'input', id: 'awp-budget', type: 'number', min: '0', max: '1000', step: '0.5', value: String(st.budget), oninput: ev => { st.budget = ev.target.value; } });
        const drawProfHelp = () => {
          const pr = profileById(st.profile);
          // Only what the profile adds to the reviewed lists: its website rule for sites not
          // listed above, the spending limit and the computer-use limits.
          const lines = pr ? [pr.other_websites].concat((pr.details || []).slice(1, 3)).filter(Boolean) : [];
          profHelp.replaceChildren(lines.length ? h('ul', { style: 'margin:4px 0 0;padding-left:18px' }, lines.map(x => h('li', {}, x))) : '');
        };
        drawProfHelp();
        const profSeg = h('fieldset', {}, h('legend', {}, 'Security profile'),
          h('div', { class: 'seg', role: 'radiogroup' }, PROFILE_ORDER.map(id => {
            const pr = profileById(id);
            return h('label', {}, h('input', { type: 'radio', name: 'awp-prof', value: id, checked: st.profile === id, onchange: () => {
              st.profile = id;
              if (pr && pr.gateway) { st.budget = pr.gateway.budget_usd; budgetInp.value = String(st.budget); }
              drawProfHelp(); refreshReview();
            } }), h('span', {}, pr ? pr.name : id));
          })), profHelp);

        const li = lowInfo();
        const lowBox = h('label', { class: 'check', style: 'align-items:flex-start' },
          h('input', { type: 'checkbox', checked: st.low, onchange: ev => { st.low = ev.target.checked; } }),
          h('span', {}, h('strong', {}, 'Low-impact mode (for gaming)'), h('br'),
            h('span', { class: 'faint', style: 'font-size:12.5px' }, li.summary || `At most ${li.cpu_percent}% of the processor, ${(li.memory_mb / 1024).toFixed(1)} GB of memory and ${li.max_processes} programs, at lower priority than your games and apps.`)));

        const nameInp = h('input', { class: 'input', id: 'awp-name', maxlength: '80', value: st.name, oninput: ev => { st.name = ev.target.value; } });

        const removed = p.removed || [];
        const notes = p.notes || [];

        // The headline, the "never" list and the warnings always come from AgentWarden and
        // describe exactly what is ticked: they are rebuilt by the service after every change.
        const summaryEl = h('span', { 'data-first': '', tabindex: '-1' }, p.summary || '');
        const neverBox = h('div');
        const warnBox = h('div', { 'aria-live': 'polite' });
        const reviewErr = h('div', { class: 'err', role: 'alert', style: 'font-size:12.5px;color:var(--danger-strong)' });
        const drawReview = r => {
          summaryEl.textContent = r.summary || '';
          const never = r.never || [];
          neverBox.replaceChildren(never.length ? h('fieldset', {}, h('legend', {}, 'It will never see'),
            h('ul', { class: 'aw-never', style: 'margin:0;padding-left:18px' }, never.map(n => h('li', {}, n.what, n.why ? h('div', { class: 'aw-why' }, n.why) : null)))) : '');
          const warns = r.warnings || [];
          warnBox.replaceChildren(warns.length ? h('div', { class: 'callout warn' }, h('strong', {}, 'Be careful'),
            h('ul', { style: 'margin:6px 0 0;padding-left:18px' }, warns.map(w => h('li', {}, w)))) : '');
        };
        drawReview(p);
        const bodyFor = start => ({
          name: st.name.trim(), agent: agentPayload(opt(), st.command), task: st.task.trim(),
          project: st.project ? st.project.path : null, profile: st.profile,
          folders: st.folders.filter(f => f.checked).map(f => (f.known ? { known: f.known, access: f.access } : { path: f.path, access: f.access })),
          allow: st.allow.filter(d => d.checked).map(d => d.domain),
          low_impact: st.low, budget_usd: Number(st.budget) || 0, source: p.source || 'rules', start,
        });
        let reviewSeq = 0, reviewTimer = null;
        function refreshReview() {
          clearTimeout(reviewTimer);
          const seq = ++reviewSeq;
          reviewTimer = setTimeout(async () => {
            try {
              const r = await api('POST', '/api/setup/review', bodyFor(false));
              if (seq !== reviewSeq) return;
              reviewErr.textContent = '';
              drawReview(r || {});
            } catch (e) {
              if (seq !== reviewSeq) return;
              // The old summary described the old ticks: never leave it on screen.
              summaryEl.textContent = 'AgentWarden could not check your current choices, so there is no summary for them yet.';
              neverBox.replaceChildren();
              warnBox.replaceChildren();
              reviewErr.textContent = `This can't be applied as it is: ${e.message || 'the choices could not be checked.'}`;
            }
          }, 150);
        }

        let busy = false;
        const buttons = [];
        const apply = async start => {
          if (busy) return;
          const b = Number(st.budget);
          if (st.budget === '' || !isFinite(b) || b < 0 || b > 1000) { err.textContent = 'The spending limit must be a number from 0 to 1000.'; budgetInp.focus(); return; }
          // Typed but not added: it goes on the list, and one more click approves the list with it.
          const more = [siteInp.value.trim(), addingFolder && chooser.querySelector('input').value.trim()].filter(Boolean);
          if (more.length) {
            const taken = addSite() && (!addingFolder || await chooser._take());
            err.replaceChildren(taken ? h('span', { style: 'color:var(--text)' }, `Added to the list: ${more.join(' and ')}. Check it, then select the button again.`) : 'One of your additions could not be used. Correct it or clear its box.');
            return;
          }
          busy = true; buttons.forEach(x => { x.disabled = true; });
          err.replaceChildren(spinner(start ? 'Creating the sandbox and starting the agent…' : 'Creating the sandbox…'));
          const body = Object.assign(bodyFor(start), { budget_usd: b });
          // What happens with other websites, for the profile that was applied.
          const pr = profileById(st.profile);
          const mode = pr && pr.network && pr.network.mode;
          const otherSites = mode === 'allowlist' ? 'It cannot visit any other website.'
            : mode === 'blocklist' ? 'It can also visit other websites, except sites known for leaking data.'
            : mode === 'ask' ? 'It asks you before visiting any other website.' : '';
          try {
            const r = await api('POST', '/api/setup/apply', body);
            close(true);
            const sb = r && r.sandbox;
            await AW.refreshSandboxes();
            if (sb && sb.id) { S.tab = 'overview'; AW.selectSandbox(sb.id); AW.renderChrome(); AW.remount(); }
            if (r && r.start_error) toast('error', 'The sandbox was created, but the agent did not start', r.start_error, AW.startHelp(((sb && sb.agent) || {}).kind));
            else if (r && r.started) toast('ok', `Started in a sandbox: “${(sb && sb.name) || body.name}”`, `Watch what it does live in this view. ${otherSites}`.trim());
            else toast('ok', `Created “${(sb && sb.name) || body.name}”`, 'Select Start agent when you are ready.');
          } catch (e) {
            err.textContent = e.message || 'The sandbox could not be created.';
            busy = false; buttons.forEach(x => { x.disabled = false; });
          }
        };
        if (st.again) { st.again = false; refreshReview(); } // the summary has to describe the ticks as they were left
        const mk = (cls, label, fn, ic) => { const b = h('button', { type: 'button', class: cls, onclick: fn }, ic ? icon(ic) : null, label); buttons.push(b); return b; };

        return h('div', { class: 'stack', style: 'gap:16px' },
          head('Review the permissions', null),
          h('div', { class: 'callout' },
            h('div', { class: 'row', style: 'margin-bottom:4px' },
              h('span', { class: fromAi ? 'badge badge-ai' : 'badge' }, fromAi ? 'Suggested by Claude' : 'Suggested by AgentWarden’s built-in rules'),
              h('span', { class: 'faint', style: 'font-size:12px' }, 'Untick anything you do not want. Nothing is applied until you click a button below.')),
            summaryEl, reviewErr),
          warnBox,
          p.ai_error ? h('div', { class: 'callout warn' }, `Claude could not be asked (${p.ai_error}). These suggestions come from the built-in rules instead.`) : null,
          removed.length ? h('div', { class: 'callout warn' },
            h('strong', {}, `AgentWarden left out ${removed.length} suggestion${removed.length === 1 ? '' : 's'} that ${removed.length === 1 ? 'was' : 'were'} not safe or not valid:`),
            h('ul', { style: 'margin:6px 0 0;padding-left:18px' }, removed.map(r => h('li', {}, h('span', { class: 'mono' }, r.what), ' — ', r.why)))) : null,
          h('fieldset', {}, h('legend', {}, 'Folders it may use'), folderRows, h('div', { style: 'margin-top:6px' }, addFolderBox)),
          h('fieldset', {}, h('legend', {}, 'Websites it may visit without asking'), siteRows,
            h('div', { class: 'row', style: 'flex-wrap:nowrap;margin-top:6px' }, h('label', { for: 'awp-site', class: 'sr-only' }, 'Add a website'), siteInp, h('button', { type: 'button', class: 'btn', onclick: addSite }, 'Add a website')), siteErr),
          neverBox,
          notes.length ? h('div', { class: 'callout' }, h('strong', {}, 'Good to know'), h('ul', { style: 'margin:6px 0 0;padding-left:18px' }, notes.map(n => h('li', {}, n)))) : null,
          profSeg,
          lowBox,
          h('div', { class: 'form-grid' },
            h('div', { class: 'field' }, h('label', { for: 'awp-name' }, 'Sandbox name'), nameInp),
            h('div', { class: 'field' }, h('label', { for: 'awp-budget' }, 'AI spending limit (USD)'), budgetInp, h('div', { class: 'hint' }, 'For AI requests through AgentWarden. 0 means no limit.'))),
          err,
          h('div', { class: 'dlg-actions dlg-sticky' },
            mk('btn', 'Back', () => show(1)),
            mk('btn btn-ghost', 'Advanced settings', () => { close(null); setTimeout(() => openAdvanced(st, opt()), 0); }),
            h('span', { class: 'spacer' }),
            mk('btn', 'Create only', () => apply(false)),
            mk('btn btn-primary', 'Create and start', () => apply(true), 'play')));
      }

      show(0);
      return root;
    }, true);
    if (made === true) draft = null;
    else if (st.task.trim() || st.project || (st.agentKey === 'custom' && st.command.trim())) draft = st;
  }

  // ------------------------------------------------------------ hand-off to the New sandbox dialog
  // "Advanced settings" opens the existing dialog with the reviewed values filled in (and so without its own offer).
  let prefill = null;
  function setVal(sel, v, evName) {
    const el = $(sel);
    if (!el) return;
    el.value = String(v);
    el.dispatchEvent(new Event(evName || 'input', { bubbles: true }));
  }
  async function openAdvanced(st, o) {
    const pr = profileById(st.profile);
    prefill = { profile: st.profile, low: st.low };
    const p = AW.openNewSandbox({});
    // The dialog is built synchronously once the agent list is loaded; fill it on the next tick.
    const known = st.folders.some(f => f.checked && f.known) ? await knownFolders() : [];
    setTimeout(() => {
      const dlg = $('#dlg');
      if (!dlg || !dlg.open) return;
      const adv = $('#nd-adv'); if (adv) adv.open = true;
      if (st.name.trim()) setVal('#nd-name', st.name.trim());
      setVal('#nd-task', st.task.trim());
      const radio = dlg.querySelector(`input[name="nd-agent"][value="${CSS.escape(o.key)}"]`);
      if (radio && !radio.disabled) { radio.checked = true; radio.dispatchEvent(new Event('change', { bubbles: true })); }
      if (o.key === 'custom') setVal('#nd-cmd', st.command);
      if (pr) {
        const m = dlg.querySelector(`input[name="nd-mode"][value="${CSS.escape(pr.network.mode)}"]`);
        if (m) { m.checked = true; m.dispatchEvent(new Event('change', { bubbles: true })); }
        setVal('#nd-budget', st.budget);
        setVal('#nd-mem', pr.limits.memory_mb); setVal('#nd-cpu', pr.limits.cpu_percent); setVal('#nd-procs', pr.limits.max_processes);
      }
      const allow = $('#nd-allow');
      if (allow) for (const d of st.allow.filter(x => x.checked)) {
        allow.value = domainLabel(d.domain);
        allow.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      }
      for (const f of st.folders.filter(x => x.checked)) {
        const k = f.known ? known.find(x => x.id === f.known) : null;
        const path = f.path || (k && k.path);
        // The folder list is redrawn after every click, so look the button up each time.
        const addBtn = [...dlg.querySelectorAll('button')].find(b => b.textContent.trim() === 'Add folder');
        if (!path || !addBtn) continue;
        addBtn.click();
        const rows = dlg.querySelectorAll('.grant-row');
        const row = rows[rows.length - 1];
        const inp = row && row.querySelector('input'), sel = row && row.querySelector('select');
        if (!inp || !sel) continue;
        inp.value = path; inp.dispatchEvent(new Event('input', { bubbles: true }));
        sel.value = f.access; sel.dispatchEvent(new Event('change', { bubbles: true }));
      }
      // Claude Code and command-line agents start in the project folder (as with "Create
      // and start"), if it is still ticked. The agents add-on then makes it writable.
      const proj = st.project && st.folders.find(f => f.checked && !f.known && f.path === st.project.path);
      if (proj && BRIDGED.includes(o.kind)) setVal(o.kind === 'claude-code' ? '#aw-project' : '#aw-cli-project', proj.path);
      const nm = $('#nd-name'); if (nm) nm.focus();
    }, 0);
    if (await p) draft = null;
    prefill = null;
  }
  let foldersCache = null;
  async function knownFolders() {
    if (!foldersCache) { try { foldersCache = (await api('GET', '/api/setup/folders')).folders || []; } catch (_) { foldersCache = []; } }
    return foldersCache;
  }

  // Low-impact mode in the New sandbox dialog.
  AW.hooks.newSandboxFields.push(d => {
    loadProfiles();
    d.lowImpact = prefill ? !!prefill.low : !!d.lowImpact;
    d.setupProfile = prefill ? prefill.profile : d.setupProfile || null;
    const li = lowInfo();
    return h('label', { class: 'check', style: 'align-items:flex-start' },
      h('input', { type: 'checkbox', checked: d.lowImpact, onchange: ev => { d.lowImpact = ev.target.checked; } }),
      h('span', {}, h('strong', {}, 'Low-impact mode (for gaming)'), h('br'),
        h('span', { class: 'faint', style: 'font-size:12.5px' }, `Caps the agent at ${li.cpu_percent}% of the processor, ${(li.memory_mb / 1024).toFixed(1)} GB of memory and ${li.max_processes} programs, and runs it at lower priority so your games and apps stay smooth.`)));
  });
  AW.hooks.newSandboxBody.push((body, d) => {
    if (!d.lowImpact && !d.setupProfile) return;
    if (d.lowImpact && body.limits) body.limits = lowImpactLimits(body.limits);
    if (!body.profile) body.profile = { name: d.setupProfile || 'custom', low_impact: !!d.lowImpact };
  });

  // ------------------------------------------------------------ Overview: how it was set up
  AW.hooks.overviewCards.push(sb => {
    const pm = sb && sb.ext && sb.ext.profile;
    if (!pm || (!pm.name && !pm.low_impact)) return null;
    const pr = pm.name ? profileById(pm.name) : null;
    const lim = sb.limits || {};
    const rec = pm.proposal && typeof pm.proposal === 'object' ? pm.proposal : null;
    const pname = pr ? pr.name : (pm.name ? pm.name.charAt(0).toUpperCase() + pm.name.slice(1) : 'None');
    return card('How this sandbox was set up', 'sandbox', null,
      h('dl', { class: 'kv' },
        h('dt', {}, 'Profile'), h('dd', {}, pname),
        h('dt', {}, 'Low-impact mode'), h('dd', {}, pm.low_impact
          ? `On: at most ${lim.cpu_percent ?? '—'}% of the processor, ${lim.memory_mb ?? '—'} MB of memory and ${lim.max_processes ?? '—'} programs, ${lim.low_priority ? 'at below-normal priority' : 'at normal priority'}.`
          : 'Off'),
        rec ? [
          h('dt', {}, 'You approved'), h('dd', {}, rec.summary || '—'),
          Array.isArray(rec.warnings) && rec.warnings.length ? [h('dt', {}, 'Warnings shown'), h('dd', {}, h('ul', { style: 'margin:0;padding-left:18px' }, rec.warnings.map(w => h('li', {}, String(w)))))] : null,
          h('dt', {}, 'Folders'), h('dd', {}, (rec.folders || []).length ? h('ul', { style: 'margin:0;padding-left:18px' }, rec.folders.map(f => h('li', {}, `${f.label} (${access(f.access).toLowerCase()})`))) : 'None, only its own workspace'),
          h('dt', {}, 'Websites'), h('dd', {}, (rec.allow || []).length ? rec.allow.map(domainLabel).join(', ') : 'None in advance'),
          h('dt', {}, 'Suggested by'), h('dd', {}, rec.source === 'ai' ? 'Claude, then checked by AgentWarden' : rec.source === 'rules' ? 'AgentWarden’s built-in rules' : 'You'),
          rec.approved_at ? [h('dt', {}, 'Approved'), h('dd', {}, AW.when(rec.approved_at))] : null,
        ] : null),
      h('p', { class: 'faint', style: 'font-size:12.5px;margin-top:8px' }, 'Folders can be changed on the Files tab, websites on the Network tab and the spending limit on the API usage tab. Computer-use limits are fixed when the sandbox is created.'));
  });

  // ------------------------------------------------------------ agents on this PC
  // The list itself. The welcome card has a button to start without a known agent, and leaves out what cannot run.
  function agentsList(welcome) {
    const body = h('div', { class: 'aw-agents' }, spinner('Looking for AI agents on this PC…'));
    (async () => {
      const opts = await agentOptions();
      const found = opts.filter(o => o.detected && !(welcome && o.disabled));
      const rows = found.length ? found.map(o => h('div', { class: 'aw-agent-row' },
        h('div', { class: 'aw-grow' }, h('strong', {}, o.label), h('small', {}, trunc(o.desc || '', 160))),
        o.disabled ? h('span', { class: 'badge' }, 'Not supported yet')
          : h('button', { type: 'button', class: 'btn btn-sm', 'aria-label': `Run ${o.label} in a sandbox`, onclick: () => openProtect({ agentKey: o.key }) }, icon('sandbox'), 'Run in a sandbox')))
        : [h('p', { class: 'faint', style: 'font-size:13px' }, (AW.onWindows() ? 'No known agent was found.' : 'Claude Code was not found.') + ' You can still run the built-in agent or any program.'),
          welcome ? '' : h('div', {}, h('button', { type: 'button', class: 'btn btn-sm', onclick: () => openProtect() }, icon('sandbox'), 'Run an agent in a sandbox'))];
      // detect.rs: no other agent was tried in a sandbox there.
      if (!AW.onWindows() && !welcome) rows.push(h('p', { class: 'faint', style: 'font-size:13px' }, `On ${AW.osName()} AgentWarden looks for Claude Code only. For another agent choose Another program and type its command.`));
      body.replaceChildren(...rows);
    })();
    return body;
  }
  const agentsCard = () => card('Programs you can run in a sandbox', 'sandbox', null,
    h('p', { class: 'muted', style: 'font-size:13px' }, 'Found in their usual folders. In a sandbox, a program gets only the folders and websites its task needs. To protect the AI tools you already use, open the Protection page.'),
    agentsList(false));
  const VIEWS = AW.VIEWS;
  if (VIEWS.overview) {
    const orig = VIEWS.overview.mount;
    VIEWS.overview.mount = function (el, sb) {
      orig.call(this, el, sb);
      const w = sb ? null : el.querySelector('.welcome');
      if (w) w.append(h('h3', {}, 'Found on this PC'), agentsList(true));
    };
  }
  if (VIEWS.system) {
    const orig = VIEWS.system.mount;
    VIEWS.system.mount = function (el, sb) {
      orig.call(this, el, sb);
      ((AW.settingsSlot && AW.settingsSlot('sandboxes')) || el).append(h('div', { class: 'section' }, agentsCard()));
    };
  }

  // If the sandbox list was already loaded, show the welcome view again with the additions.
  if (S.sbLoaded && S.view !== 'system' && S.tab === 'overview' && !AW.selected()) AW.remount();
  loadProfiles();
  AW.openProtect = openProtect;
})();
