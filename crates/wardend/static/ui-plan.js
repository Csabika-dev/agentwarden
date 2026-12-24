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
  // What passes outside a plan (crates/wardend/src/taskplan.rs): said wherever the plan is explained.
  const SMALL = 'When the task changes files, two small things pass, except in Strict: deleting a few single files that AgentWarden saved first, and adding a well-known package.';

  AW.plan = {
    /** What a session's latest task may do without a question, in one line; null when there is no plan yet. */
    line(s) {
      const p = s && s.plan;
      const line = p && text(p.line);
      if (!line) return null;
      const proposed = (Array.isArray(p.proposed) ? p.proposed : []).map(n => NEED[n]).filter(Boolean);
      const tip = [
        `Task ${Number(p.task) || 1} of this session: ${text(p.kind_words) || 'this task'}, ${SOURCE[p.source] || SOURCE.fixed}.`,
        `AgentWarden asks before actions outside this plan (Strict blocks them), even if your level allows them. ${SMALL} It recognises the tool\'s own file edits, common shell edits and uploads such as git push; a change made out of sight, for example inside a script, is not counted. The plan never allows what your level does not.`,
        proposed.length ? `The local AI thinks this task may also need ${proposed.join(', ')}: AgentWarden asks when it comes up.` : '',
        'A new request starts a new plan; a reply that goes on with the task keeps it, and adds what it names ("you can also delete files").',
      ].filter(Boolean).join(' ');
      // The first sentence says what is allowed. What is asked about first is the usual list: it is
      // on the session's page, and here in the tip.
      const [allowed, ...rest] = line.split(/(?<=\.) /);
      return h('div', { class: 'gd-sub gd-plan', title: [...rest, tip].join(' ') }, allowed);
    },
    /** The whole plan, for the session's page. */
    whole(s) {
      const line = s && s.plan && text(s.plan.line);
      return line ? h('div', {}, line, h('div', { class: 'gd-sub' }, `AgentWarden asks before actions outside this plan (Strict blocks them), even if your level allows them. ${SMALL} A new request starts a new plan.`)) : null;
    },
  };
})();
