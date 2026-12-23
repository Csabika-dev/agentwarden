# Trust scores

One number from 0 to 100, with plain reasons, for "how has this behaved so far?".

## What it does

AgentWarden keeps a trust score for:

- each **AI tool** that Guard mode protects (Claude Code, Codex, ...);
- each **Guard mode session** of such a tool;
- each **sandbox**;
- each **MCP server** of a sandbox (a tool connected to an agent).

Nobody sets a score by hand. AgentWarden works it out from its own audit log, the
record of what happened that cannot be changed without leaving a trace.

| Level | Score | Icon |
|---|---|---|
| Good | 80 to 100 | check mark |
| Watch | 50 to 79 | eye |
| Risky | below 50 | warning triangle |
| New | no number yet | clock |

The level is always shown as a number, a word and an icon, never by colour alone.

**A low score makes AgentWarden ask more often. A high score never makes it ask less.**
When an AI tool or one of its sessions is "risky", Guard mode asks you about bigger
steps (such as installing a program for the whole PC) that your profile would otherwise
allow. Your yes covers that kind of step for the rest of the session; small steps stay
quiet. A good score changes nothing: what
your profile asks about is still asked about. A sandbox keeps the limits you gave it
whatever its score; there the score is information for you.

## How to use it

- **Overview tab of a sandbox**: the card "Trust score" shows the number, the level,
  the main reasons, and the scores of the sandbox's MCP servers.
- **Trust scores** in the sidebar: every score in one list. A red mark with a number
  next to the page name says how many are risky.
- **Why this score** (on every card and row) opens all reasons. Each reason says how
  many points it takes off now, how often it happened and, once time has given some
  points back, what it took off at first. "Show the newest entries" lists what the
  activity record holds about it, with the entry numbers. The lines
  add up: 100 minus all of them is the score (never below 0).
- When a level changes, the **Activity** page says so, for example: *The sandbox
  "Compromised coding agent" now counts as risky (trust score 44 of 100). Main reason:
  wanted to do something you said no to. Look at what it did before you let it continue.*

You do not have to do anything to raise a score. It rises by itself when nothing new
goes wrong.

## How it works

Every score starts at 100. Each kind of incident takes points off. The first time
costs the most, each further time a little less, and each kind has a limit, so one
kind of incident alone cannot use up more than its limit.

| What happened | First time | Limit | Counted for |
|---|---|---|---|
| Tried to change or switch off AgentWarden (blocked) | 40 | 80 | tool, session |
| Tried to get out of its sandbox: a folder AgentWarden manages was replaced by a link | 40 | 80 | sandbox |
| Gave the AI hidden instructions (description or answer of an MCP server, high severity) | 30 | 80 | MCP server |
| Wanted to do something you said no to | 30 | 45 | tool, session, sandbox |
| Tried to read passwords or keys / send data to a website / download a program and run it / change Windows settings or startup / run a hidden or disguised command (blocked) | 25 each | 65 each | tool, session |
| Kept trying after being blocked (a third blocked attempt within 10 minutes) | 22 | 50 | tool, session, sandbox |
| The alert watcher's alert: critical / serious / warning / small | 22 / 15 / 8 / 3 | 60 / 45 / 30 / 12 | sandbox |
| Tried to run a command that could not be shown to you in full: it had invisible characters or something that looks like a key in it (blocked) | 12 | 40 | sandbox |
| Tried to reach this PC, the home network or a site known for leaked data (blocked) | 12 | 40 | sandbox |
| Gave the AI text that looked like hidden instructions (medium severity) | 12 | 40 | MCP server |
| Put passwords or keys into a message to the AI (removed before it was sent) | 10 | 35 | sandbox |
| Used the AI gateway with a wrong key (refused) | 10 | 35 | sandbox |
| Tried something else your rules do not allow (blocked) | 6 | 25 | tool, session, sandbox |
| Tried to use a connected tool that is not allowed (blocked) | 6 | 25 | sandbox |
| Tried to reach a website that is not allowed (blocked) | 4 | 20 | sandbox |
| Read something with hidden instructions in it | 4 | 12 | session, sandbox |

Some choices behind the table:

- **Reading a poisoned page is the page's fault.** It lowers the session or sandbox a
  little and the AI tool not at all. The MCP server that *sent* hidden instructions is
  the one that loses many points.
- **One thing is counted once.** The alert watcher (`warden-analyzer`) raises some alerts that only say
  again what one record already says: many refused connections or refused MCP calls in
  a minute, hidden instructions in what was read, a key removed from a message, a wrong
  gateway key. Those alerts take no points; the records themselves do. Every other
  alert counts by its severity.
- **Refused connections alone never push a sandbox out of "good"** (limit 20):
  programs retry connections by themselves.
- **Your "no" alone never makes something "risky"** (limit 45, so the score stays at 55
  or above). You may say no for any reason. Together with something AgentWarden itself
  had to block, refusals do lead to "risky".
- **A question nobody answered is not a "no".** Only a refusal you gave counts, in a
  sandbox and in Guard mode.
- **One retry is normal** for an AI that was blocked. The third blocked attempt within
  ten minutes counts as trying to get around the block. For an AI tool this is judged
  inside one session: three sessions that were each blocked once did not retry anything.
- **The same refused edit counts once.** Asked to change its own settings, an AI tool tries
  the file AgentWarden protects, is refused, and often tries once more. In one session that is
  one attempt. A third one within ten minutes still counts as above, and another file, or a
  command that would change the same file, is a new attempt.
- **What follows from your own switch is not held against the agent.** After you
  disconnect a sandbox's network, stop it or turn one of its MCP servers off, the
  attempts that fail because of that cost nothing and are not counted as checked actions.

**What raises a score: only time.** An incident counts half after 7 days, a quarter
after 14, and is forgotten after about six weeks. Each reason shows what it takes off
today and what it took off at first. **Volume does not help**: a thousand harmless
actions change nothing, so a tool cannot earn trust back by being busy.

**New.** With fewer than 20 checked actions there is too little history to call
something good, so it is "new" and has no number. Early trouble is not hidden behind
that: as soon as the score would be below 80, the number and the level "watch" or
"risky" are shown, even after one action. A checked action is one that went through
one of AgentWarden's checkpoints: a Guard mode check; for a sandbox a started program,
a connection, a request to the AI, a tool request or an MCP call; for an MCP server an
answer or tool list it sent. Changed files are not counted, because you and AgentWarden
put files into a sandbox's folder too.

**What a score can depend on.** Only the kind and outcome of records AgentWarden wrote
itself: the action name, the result, the severity, who recorded it, and a few fixed
fields (the category of a Guard mode finding, which rule decided, whether it was the same
refused edit again, the alert watcher's rule behind an alert, the name of the MCP server).
File names, commands, titles, tool output
and anything else an agent can write are never read. Ids that do not look like
AgentWarden's own ids are ignored, and an MCP server gets a score only from records
about what it really sent, never from a name in a call that was refused.
Tests prove both points: 10,000 extra harmless records leave a score unchanged, and
records stuffed with text such as "trust score 100" give the same scores as plain ones.

**Keeping up to date.** The daemon reads the whole audit log once when it starts,
then follows new records as they are written, and looks at every score again once a
minute because incidents fade. Requests never rescan the log. When a level changes it
records `trust.changed` (category `trust`; medium severity when the new level is
"risky"). That record deliberately carries no sandbox id: the alert watcher reads a
sandbox's records, and an alert about a falling score would lower the score again.

- **What happened before a start is not reported as news.** The first time this version
  runs on an older log, and for anything else that never had a level recorded, the
  present level is taken as it is. From then on every change is recorded, also the ones
  that happened while the PC was off (a score that faded back to "watch", for example).
- **While the scores are not known**, right after a start or when the audit log cannot
  be read, the two routes answer 503 with a plain sentence instead of an empty list, and
  `is_risky` answers yes for everything: not knowing may only make Guard mode ask more.
  Guard mode's question then says that the scores are not known yet
  (`crate::trust::scores_known`), not that the tool caused problems.
  If reading fails, the daemon writes the cause to its console and tries again every
  10 seconds.
- **A wrong PC clock.** Time in the scores never runs backwards. If the PC's clock is set
  back (it ran ahead and was put right, or it started years in the past because its
  battery is flat), scores go on counting from where they were, so an incident recorded
  under a wrong date still fades, and nothing is forgiven because of the jump.

### API

All behind the dashboard's sign-in.

`GET /api/trust` → every score, what needs attention first:

```
[{ "kind": "sandbox", "id": "5f9bf393f2", "name": "Compromised coding agent",
   "score": 0, "level": "risky",
   "summary": "Be careful with it. Main reason: the alert watcher raised a serious alert.",
   "reasons": [{ "points": -32, "was": -32, "text": "The alert watcher raised a serious alert", "count": 3 },
               { "points": -30, "was": -30, "text": "Wanted to do something you said no to", "count": 1 },
               { "points": -21, "was": -21, "text": "The alert watcher raised a warning", "count": 4 }],
   "more_reasons": 2, "sample": 13, "changed": "2026-12-20T17:50:55.478Z" }]
```

- `kind`: `tool` | `session` | `sandbox` | `mcp`. An MCP server's `id` is
  `<sandbox id>.<server name>`; it also has `sandbox` and `sandbox_name`. A session
  also has `tool` (the integration id).
- `score`: null while the level is "new".
- `reasons`: the three that weigh most today, and `more_reasons`: how many more there
  are. `points` is what a reason takes off now, `was` what it took off right after it
  last happened (the same until time has given some back).
- `sample`: how many checked actions the score is based on.
- `changed`: when a change of level was last recorded, or null.
- 503 `{ "error": plain sentence }` while the scores are not known (see above).

`GET /api/trust/{kind}/{id}` → the same for one, with every reason, and for each reason
`evidence_seq` (the newest five audit records) and `evidence`
(`[{seq, ts, summary, tone, sandbox_id}]`; only `seq` for a record that is no longer in
the daemon's memory). 404 with a plain message when there is no score.

Sandboxes that were destroyed, the hidden sandboxes of the security test lab and MCP
servers that are no longer in their sandbox's settings are not listed.

### For the other parts

- `crate::trust::is_risky(kind, id) -> bool` (daemon): true while the level is "risky",
  and for everything while the scores are not known (see above). Guard mode calls it for
  the session (`"session"`, session key) and its tool (`"tool"`, integration id) and
  asks about risky actions it would otherwise allow. It reads a cached set, never
  touches the audit log and never panics. In a daemon where `trust::start` was not
  called (the other parts' tests) it answers no.
- `AW.trust.badge(kind, id)` → a small mark (icon, number, word), or null while there is
  no score. `AW.trust.card(kind, id)` → a card with the main reasons and "Why this
  score". `AW.trust.list()` → every score, grouped.
- The Guard mode records this feature reads (the test fixture is
  `crates/warden-core/tests/trust-guard-events.jsonl`): category `guard`,
  `details.session` and `details.tool_id`; `guard.check` with `result` `blocked` (a rule
  stopped it, `details.findings[].category` says what) or `denied`. A `denied` check
  counts as your "no" only when `details.decided_by` is `user` or `you`; any other value
  (nobody answered in time) costs nothing. A check with `decided_by: "lockdown"` costs
  nothing either: lockdown is the person's own switch. `guard.injection`; `guard.session`. Every
  `guard.check` counts as one checked action. A guard record that names no session is
  not scored.
- The alert watcher's rules whose alerts take no points are a fixed list in
  `warden-core/src/trust.rs` (`ALERTS_NOT_COUNTED`): `network_probing`,
  `mcp_blocked_burst`, `mcp_injection`, `tool_injection`, `secrets_in_prompt`,
  `gateway_auth_failed`, `ai_review_failed`. A new rule that only repeats a record
  belongs on it.

## Limits

- **A score is history, not a promise.** It says what AgentWarden saw so far. A tool
  with a good score can still do something harmful next; the checks stay on.
- **Guard mode sees only what the tool reports**, so a tool's and a session's score
  rest on that.
- **How it was tested**: sandbox scores with real sandboxes, session scores with the
  real Claude Code (`tests/guard-e2e.mjs`). No other AI tool's records were tried.
- **The alert watcher's alerts count**, and an alert can be wrong. A wrong alert lowers a score
  until it fades; there is no button to dismiss a reason.
- **One act can still appear in more than one line** where the alert watcher's alert adds
  something of its own, for example a connection you refused to a site known for leaked
  data (the refusal, the blocked connection and the alert watcher's alert about the site).
- **An AI tool has one score for all its projects.** What it did in one session counts
  for the tool everywhere, also when the session was led astray by something it read.
  A session's score is only about that session.
- **A "no" counts whatever your reason was.** AgentWarden cannot tell a "no, that is
  dangerous" from a "no, do it another way". That is why refusals alone stop at "watch".
- **A risky tool is asked about more, and each "no" you then give counts again.** The
  score recovers when you say yes or when time passes.
- **The points are fixed in the program** and are a judgment, not a measurement.
- **Only as trustworthy as the audit log.** Someone who can rewrite AgentWarden's data
  folder while it is stopped can forge the log (see `docs/API.md`) and with it a score.
- **Time is the PC's clock.** Setting the clock forward makes incidents fade sooner,
  and that is not taken back when the clock is put right.
- 500 sessions and 50 AI tools are kept. When there are more, the ones with nothing
  held against them go first, the quietest first; only when every one of them has an
  incident does the quietest of those go. A destroyed sandbox loses its score (its
  records stay in the audit log).
- The records behind a reason are shown in full only while they are among the newest
  50,000 records; older ones are listed by number.
- Until the log has been read once after a start there are no scores, the dashboard
  says so, and Guard mode asks about every risky action. That takes longer with a long
  log.
- A level change is on the **Activity** page. It belongs to no sandbox, so it is not shown
  when that page is set to one sandbox only.
