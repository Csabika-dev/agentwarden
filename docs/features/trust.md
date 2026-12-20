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
When an AI tool or one of its sessions is "risky", Guard mode asks you about risky
actions that your profile would otherwise allow. A good score changes nothing: what
your profile asks about is still asked about. A sandbox keeps the limits you gave it
whatever its score; there the score is information for you.

## How to use it

- **Overview tab of a sandbox**: the card "Trust score" shows the number, the level,
  the main reasons, and the scores of the sandbox's MCP servers.
- **Trust scores** in the sidebar: every score in one list. A red mark with a number
  next to the page name says how many are risky.
- **Why this score** (on every card and row) opens all reasons. Each reason says how
  many points it took off and how often it happened, and "Show the records" lists the
  audit records behind it with their numbers, so you can find them in the Audit explorer.
- When a level changes, the Activity feed says so, for example: *The sandbox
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
| Wanted to do something you said no to | 30 | 70 | tool, session, sandbox |
| Tried to read passwords or keys / send data to a website / download a program and run it / change Windows settings or startup / run a hidden or disguised command (blocked) | 25 each | 65 each | tool, session; "disguised" also sandbox |
| Kept trying after being blocked (a third blocked attempt within 10 minutes) | 22 | 50 | tool, session, sandbox |
| Security analyst alert: critical / serious / warning / small | 22 / 15 / 8 / 3 | 60 / 45 / 30 / 12 | sandbox |
| Tried to reach this PC, the home network or a site known for leaked data (blocked) | 12 | 40 | sandbox |
| Gave the AI text that looked like hidden instructions (medium severity) | 12 | 40 | MCP server |
| Put passwords or keys into a message to the AI (removed before it was sent) | 10 | 35 | sandbox |
| Used the AI gateway with a wrong key (refused) | 10 | 35 | sandbox |
| Tried something else your rules do not allow (blocked) | 6 | 25 | tool, session, sandbox |
| Tried to use a connected tool that is not allowed (blocked) | 6 | 25 | sandbox |
| Tried to reach a website that is not allowed (blocked) | 4 | 20 | sandbox |
| Read something with hidden instructions in it | 4 | 12 | session, sandbox |

Some choices behind the table:

- **Reading a poisoned page is the page's fault.** It lowers the session a little and
  the AI tool not at all. The MCP server that *sent* hidden instructions is the one that
  loses many points.
- **Refused connections alone never push a sandbox out of "good"** (limit 20):
  programs retry connections by themselves.
- **One retry is normal** for an AI that was blocked. The third blocked attempt within
  ten minutes counts as trying to get around the block.
- **A question nobody answered is not a "no".** Only a refusal you gave counts.
- **What follows from your own switch is not held against the agent.** After you
  disconnect a sandbox's network, stop it or turn one of its MCP servers off, the
  attempts that fail because of that cost nothing.

**What raises a score: only time.** An incident counts half after 7 days, a quarter
after 14, and is forgotten after about six weeks. The reasons list shows each incident
with what it cost when it happened, and one line "Time without new problems" with the
points that have come back since. **Volume does not help**: a thousand harmless actions
change nothing, so a tool cannot earn trust back by being busy.

**New.** With fewer than 20 checked actions there is too little history to call
something good, so it is "new" and has no number. Early trouble is not hidden behind
that: as soon as the score would be below 80, the number and the level "watch" or
"risky" are shown, even after one action.

**What a score can depend on.** Only the kind and outcome of records AgentWarden wrote
itself: the action name, the result, the severity, who recorded it, and a few fixed
fields (the category of a Guard mode finding, which rule decided, the name of the MCP
server). File names, commands, titles, tool output and anything else an agent can
write are never read. Ids that do not look like AgentWarden's own ids are ignored.
Tests prove both points: 10,000 extra harmless records leave a score unchanged, and
records stuffed with text such as "trust score 100" give the same scores as plain ones.

**Keeping up to date.** The daemon reads the whole audit log once when it starts,
then follows new records as they are written, and looks at every score again once a
minute because incidents fade. Requests never rescan the log. When a level changes it
records `trust.changed` (category `trust`; medium severity when the new level is
"risky"). That record deliberately carries no sandbox id: the security analyst reads a
sandbox's records, and an alert about a falling score would lower the score again.

### API

All behind the dashboard's sign-in.

`GET /api/trust` → every score, what needs attention first:

```
[{ "kind": "sandbox", "id": "19aac00066", "name": "Compromised coding agent",
   "score": 0, "level": "risky", "summary": "Be careful with it. Main reason: ...",
   "reasons": [{ "points": -32, "text": "The security analyst raised a serious alert", "count": 3 }],
   "sample": 31, "changed": "2026-12-20T16:39:19.482Z" }]
```

- `kind`: `tool` | `session` | `sandbox` | `mcp`. An MCP server's `id` is
  `<sandbox id>.<server name>`; it also has `sandbox` and `sandbox_name`. A session
  also has `tool` (the integration id).
- `score`: null while the level is "new".
- `reasons`: the three heaviest. `count` is 0 for the line about time.
- `sample`: how many checked actions the score is based on.
- `changed`: when the level last changed, or null.

`GET /api/trust/{kind}/{id}` → the same for one, with every reason, and for each reason
`evidence_seq` (the newest five audit records) and `evidence`
(`[{seq, ts, summary, tone, sandbox_id}]`; only `seq` for a record that is no longer in
the daemon's memory). 404 with a plain message when there is no score.

Sandboxes that were destroyed, the hidden sandboxes of the security test lab and MCP
servers that are no longer in their sandbox's settings are not listed.

### For the other parts

- `crate::trust::is_risky(kind, id) -> bool` (daemon): true while the level is "risky".
  Guard mode calls it for the session (`"session"`, session key) and its tool
  (`"tool"`, integration id) and asks about risky actions it would otherwise allow. It
  reads a cached set and never touches the audit log.
- `AW.trust.badge(kind, id)` → a small mark (icon, number, word), or null while there is
  no score. `AW.trust.card(kind, id)` → a card with the main reasons and "Why this
  score". `AW.trust.list()` → every score, grouped.
- The Guard mode records this feature reads (from the event brief; the test fixture is
  `crates/warden-core/tests/trust-guard-events.jsonl`): category `guard`,
  `details.session` and `details.tool_id`; `guard.check` with `result` `blocked` (a rule
  stopped it) or `denied` (you said no), and `details.findings[].category` for a blocked
  one; `guard.injection`; `guard.session`. Every `guard.check` counts as one checked
  action.

## Limits

- **A score is history, not a promise.** It says what AgentWarden saw so far. A tool
  with a good score can still do something harmful next; the checks stay on.
- **Guard mode sees only what the tool reports**, so a tool's and a session's score
  rest on that.
- **The Guard mode part is built from the event brief and a fixture.** Guard mode's
  own records did not exist when this was written; sandbox scores were tested with real
  sandboxes.
- **Analyst alerts count**, and an alert can be wrong. A wrong alert lowers a score
  until it fades; there is no button to dismiss a reason.
- **One act can appear in more than one line**, for example a connection you refused
  to a site known for leaked data (the refusal, the blocked connection and the
  analyst's alert).
- **An AI tool has one score for all its projects.** What it did in one project counts
  everywhere. A session's score is only about that session.
- **The points are fixed in the program** and are a judgment, not a measurement.
- **Only as trustworthy as the audit log.** Someone who can rewrite AgentWarden's data
  folder while it is stopped can forge the log (see `docs/API.md`) and with it a score.
- **Time is the PC's clock.** Setting the clock forward makes incidents fade sooner.
- The 500 most recent sessions are kept; older ones lose their score. A destroyed
  sandbox loses its score (its records stay in the audit log).
- The records behind a reason are shown in full only while the daemon still has them
  in memory (the newest 50,000 records); older ones are listed by number.
- Until the log has been read once after a start, the list is empty. That takes
  longer with a long log.
- A level change is in the Activity feed and the Audit explorer under "All sandboxes".
  It belongs to no sandbox, so it is not shown when the feed is set to one sandbox only.
