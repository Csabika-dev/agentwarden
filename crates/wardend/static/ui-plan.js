// AgentWarden dashboard: automatic permissions per task. One line with the permission plan
// of a Guard session's latest task, from the `plan` field of GET /api/guard/sessions.
// Extends the dashboard only through window.AW. The line is made by the daemon from fixed
// words (never from the request itself); it is still only ever added as text.
(() => {
  'use strict';
  const AW = window.AW;
  if (!AW) return;
  const { h } = AW;

  const SOURCE = {
    fixed: 'worked out from the request sent to the tool',
    local_ai: 'worked out from the request sent to the tool and narrowed by the local AI',
    you: 'worked out from the request sent to the tool, with what you allowed or asked for since',
  };
  const NEED = {
    changes_files: 'edits in this project', changes_files_elsewhere: 'changes in other folders', deletes_files: 'deleting files', installs_packages: 'installing packages',
    visits_websites: 'new websites', sends_data: 'uploading or publishing', uses_connected_services: 'changes in connected services',
  };
  const text = v => (typeof v === 'string' ? v : '');

  AW.plan = {
    /** The plan of a session's latest task in one line, or null when there is none yet. */
    line(s) {
      const p = s && s.plan;
      const line = p && text(p.line);
      if (!line) return null;
      const proposed = (Array.isArray(p.proposed) ? p.proposed : []).map(n => NEED[n]).filter(Boolean);
      const tip = [
        `Task ${Number(p.task) || 1} of this session: ${text(p.kind_words) || 'this task'}, ${SOURCE[p.source] || SOURCE.fixed}.`,
        'Steps AgentWarden recognises as outside the plan are asked about first (refused in the Strict profile), even where your profile would allow it. It recognises the tool\'s own file edits, common shell edits and uploads such as git push; a change made out of sight, for example inside a script, is not counted. The plan never allows what your profile does not.',
        proposed.length ? `The local AI thinks this task may also need ${proposed.join(', ')}: AgentWarden asks when it comes up.` : '',
        'A new request starts a new plan; a reply that goes on with the task keeps it, and adds what it names ("you can also delete files").',
      ].filter(Boolean).join(' ');
      return h('div', { class: 'gd-sub gd-plan', title: tip }, line);
    },
  };
})();
