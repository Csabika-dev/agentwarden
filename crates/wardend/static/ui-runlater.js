// AgentWarden dashboard: files that run later (event week, part F). Extends the dashboard
// only through window.AW: the "Runs later" card of a sandbox's Changes tab (ui-changes.js
// asks for it) and of a Guard session (ui-guard.js does). File names and what is new in them
// come from an AI tool's work, so they are inserted as text (AW.h), never as HTML.
(() => {
'use strict';
const AW = window.AW;
if (!AW) return;
const { h, icon, card } = AW;

document.head.append(h('style', {}, `
.rl-list { list-style: none; margin: 0; padding: 0; }
.rl-list > li { max-width: none; display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; padding: 10px 0; border-top: 1px solid var(--border); }
.rl-list > li > div { flex: 1 1 240px; min-width: 0; }
.rl-path { font: 13px/1.4 var(--mono); overflow-wrap: anywhere; }
.rl-new { font-size: 13px; overflow-wrap: anywhere; }
`));

// Control and direction-changing characters made visible, so a name cannot pretend.
const plain = s => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, c => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);
const later = d => d && Array.isArray(d.items) ? d.items : [];

/** The card, or null when nothing runs later. `button(item, i)`: how it is put back. */
function listCard(d, name, button, note) {
  const items = later(d);
  if (!items.length) return null;
  return card('Runs later', 'clock', null,
    h('p', { class: 'muted', style: 'margin-top:0;font-size:13px' }, 'These changes do something after the work is done: a program runs them by itself, or they change what an AI tool may do. Check that you want them.'),
    h('ul', { class: 'rl-list' }, items.map((x, i) => h('li', { key: 'rl-' + (x.n || x.root + '/' + x.path) },
      h('div', {},
        h('div', { class: 'rl-path' }, plain(name(x))),
        x.leads_to ? h('div', { class: 'muted', style: 'font-size:13px' }, `Its folder is a link. The file is ${plain(x.leads_to)}.`) : null,
        h('div', { class: 'rl-new' }, plain(x.detail)),
        h('div', { class: 'muted', style: 'font-size:13px' }, `This file ${plain(x.which)}.`),
        x.why_not && !x.restored ? h('div', { class: 'muted', style: 'font-size:13px' }, `Cannot be put back: ${plain(x.why_not)}.`) : null),
      button(x, i)))),
    d.more ? h('p', { class: 'muted', style: 'font-size:13px;margin:10px 0 0' }, `And up to ${Number(d.more).toLocaleString()} more such files, in the list of changes.`) : null,
    h('p', { class: 'muted', style: 'font-size:13px;margin:12px 0 0' }, note));
}

AW.runlater = {
  // A sandbox: from the comparison with the checkpoint (GET …/changes, `runs_later`).
  sandboxCard: (data, button) => listCard(data && data.runs_later, x => x.display || x.path, button,
    'AgentWarden knows a fixed list of such files (git hooks and settings, install scripts, workflows, editor tasks, AI tools\' settings and skills). Other files can be run by something too.'),
  // A Guard session: from the copies Guard mode keeps (GET …/runs-later).
  sessionCard: (data, folder, button) => {
    const at = String(folder || '').replace(/[\\/]+$/, '');
    const name = x => {
      const p = String(x.path || '');
      return at && p.toLowerCase().startsWith(at.toLowerCase()) && /[\\/]/.test(p.charAt(at.length)) ? p.slice(at.length + 1) : p;
    };
    return listCard(data, name, button,
      'From the changes the AI tool announced, and a fixed list of such files. A program or command that writes one without naming it (npm pkg set, git config), or that builds its name while it runs, is not on this list, and neither is what a connected tool wrote.');
  },
};
})();
