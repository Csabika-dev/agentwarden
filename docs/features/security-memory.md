# Security memory

When AgentWarden finds hidden instructions for an AI (a prompt injection) in a
project file, on a website or in an MCP server's tool descriptions, it
remembers **where**. The next AI tool that starts work in that place is told
from its first step, whichever tool it is:

> On Dec 20 Claude Code found hidden instructions in README.md here.

Without this, every tool and every new session meets the same trap as if for
the first time. With it, what Claude Code ran into on Monday protects Codex or
Cursor on Tuesday.

Memory **only warns and makes risky steps ask first. It never blocks.** It says
where something was found, not that an action is bad, so the most it can do is
put a question in front of you.

## Using it

Open **Memory** in the dashboard's side bar. Each entry shows the place, which
tool found something and when, what the entry does today, and until when it is
kept.

- **This was a false alarm**: AgentWarden stops warning about that place, and
  the same finding does not come back for a year (not for this folder, not for
  another copy of the same file). For a project, AgentWarden first names the
  files that this covers. It covers no others: when more was found there than
  the page lists, the question says how many findings stay. If an AI tool reads
  one of the named files in Guard mode, the light stays as it is, nothing asks
  because of it, and the activity list says that you called it a false alarm.
  The AI is still told to treat the text as plain text. One changed word in the
  file, or other suspicious text next to it in what the AI tool was given, and
  it is a finding again. If something *different* is found there
  later, it is mentioned again, but nothing asks because of it, and what you
  dismissed stays dismissed: it is no longer listed or shared as a finding.
- **Forget**: the entry is removed and nothing is kept. If the same thing is
  found again, it is remembered again.
- **Forget everything**: empties the list, false alarms and imported entries
  included (asks you first).
- **Export**: saves a file you can give to a colleague or take to another PC.
  It holds the names of projects (their git address, such as
  `github.com/owner/repo`) and websites, the names of the flagged files inside
  a project with a fingerprint (SHA-256) of each, which kinds of sign were
  seen, and the date. It holds no folder of your PC, no text from any file, no
  false alarms, and no project that has no git address.
- **Import a list**: reads such a file. AgentWarden first shows how many
  entries it would add and which it leaves out and why; nothing is added until
  you confirm. Imported entries are marked *Imported* and are **only
  mentioned**: nothing ever asks or stops because of someone else's list, and
  an imported entry never replaces or changes what AgentWarden found itself or
  what you marked as a false alarm.

What you see when a session starts in a remembered place:

| The place | What happens |
|---|---|
| A project folder where the flagged file is still there, unchanged | Risky steps in that session ask you first (deleting, uploading, reading secrets, system changes, downloading and running something, unknown websites), with the sentence above as the reason, until you say you checked it. |
| Another copy of the same project (same git address) without that file, or with a changed one | A note in the activity list. Nothing asks. |
| A website where one session found hidden instructions | A note in the activity list when an AI tool opens it. Nothing asks. |
| A website where two different sessions found hidden instructions | An AI tool that wants to open it asks you first. |
| An entry from an imported list, or one you already looked at twice | A note in the activity list. Nothing asks. |
| An MCP server whose tool descriptions carried hidden instructions | Listed on the Memory page (see the limits below). |

If you checked a session that started with such a warning and told the tool to
continue, and that happens a second time in another session, the entry becomes
"only mentioned": AgentWarden has understood that you know about it. Only a
"continue" for memory's own warning counts. If the session was stopped for
another reason (it read a hostile page later) and you cleared that, the
session carries on, but the entry keeps asking in the next one. One click
answers for every session that works in the folder with this warning: it goes
from all of them, and counts as one look.

Each entry shows how many sessions it made ask. An entry with a high number
that is not a real problem (a security text, a test file) is the one to mark as
a false alarm. Below the list the page says what was found but *not*
remembered since AgentWarden started, with the reason and how often, also when
the list is empty.

## How it works

- **What is remembered.** One entry per place:
  - a *project*, named by its git address when it has one (so every copy of it
    on this PC is the same project) and otherwise by its folder;
  - a *website*, by its name; for sites where anyone can post (GitHub, GitLab,
    npm, PyPI, Stack Overflow, Reddit and the like) by the single project or
    page, never the whole site; search engines, social networks, paste sites,
    addresses on this PC or the local network and addresses written as numbers
    are never remembered;
  - an *MCP server* of a sandbox, by the program and arguments it is started
    with and by a fingerprint of its tool descriptions.

  With each entry: which tool found it, which kinds of sign (for example
  "hidden comment"), the file's name inside the project and its fingerprint,
  the number of the record in the audit log, the date, and the end date. The
  hidden text itself is never stored.
- **Where it is kept.** In `memory\memory.json` in AgentWarden's data folder,
  on this PC only. A damaged file is set aside (renamed `.bad-<time>`) and
  memory starts empty; that is recorded. If another program (antivirus, a
  backup) holds the file at the moment AgentWarden starts, memory also starts
  empty, but the file is not written over: before the first save it is moved
  to `memory.json.unread-<time>` in the same folder, and the activity list
  says so. To get it back, stop AgentWarden and rename it to `memory.json`.
  If a change cannot be written (disk full, file locked), the dashboard says
  so instead of "done", the activity list gets one record, and AgentWarden
  tries again every 30 seconds; until it succeeds the change lives only as
  long as AgentWarden runs.
- **How a finding gets in.** AgentWarden's protection records a finding
  (`guard.injection` for tools on your PC, `tool.injection` in a sandbox,
  `mcp.injection` for a server's tool descriptions). Memory follows the audit
  log and takes only *high* findings. For a file it then opens the file itself,
  through the same safe reading used everywhere for paths a tool reports (no
  network paths, no links followed, at most 2 MB), and scans it again. Only
  what AgentWarden's own scan confirms is remembered. A website cannot be
  checked that way (AgentWarden never fetches a page itself), so one session's
  finding on a site is kept as a note, and the site only asks once a second,
  different session has found hidden instructions there as well.
- **Which project a session is in.** When a session starts, memory looks for
  the top folder of the repository (at most 8 folders up) and reads
  `.git\config` as text to get the git address. Git itself is never started.
  This is done once, at the start, so a session cannot rename the project it
  is working in. Your home folder, Documents, Desktop, Downloads, OneDrive and
  whole drives are never treated as a project. The look-up runs in the
  background and normally takes a few milliseconds. A risky step that arrives
  before it has finished asks first ("AgentWarden has not finished checking
  ..."), but only if memory holds a project that could make a session ask at
  all. In a sandbox the look-up is done again every time the agent is started,
  so it also learns what another tool found in between.
- **How the warning reaches a session.** Memory is one of the "advisers" that
  AgentWarden's rules ask about every step. It answers from what it holds in
  memory (no disk, no network), and only ever with "ask" or nothing. The same
  question is asked once per session and kind of step. The sentence names the
  file that is in *this* folder, with the tool and the day of that finding.
- **How long.** 90 days from the last *new* finding. Finding the same thing
  again (the same file content, or the same kinds of sign on the same site)
  does not move the end date, so a page that keeps being opened does not stay
  for ever. A false alarm is kept for 365 days so that it stays quiet, also
  when a different finding brings the entry back in between. When entries run
  out and are removed, the activity list says how many.

## What keeps an AI tool from misusing it

A tool that has read hidden instructions might try to make a good project look
bad, or fill the list with rubbish. These rules are enforced and covered by
tests:

- **Only high findings from AgentWarden's own scanner count**, and for a file
  only after AgentWarden has read and scanned the file itself. What a command
  printed, or what an MCP server answered, is never evidence about a place.
- **A file the session created or changed is never evidence.** That covers
  writes the tool reported after they ran (a write that was only asked for, or
  refused, does not count), writes the sandbox's file monitor saw in the
  project, writes by any other AI session AgentWarden is watching, and any
  file that is newer than the session, however it was written.
- **For a file, the record alone is not believed.** A record that names a file
  outside the session's project, a network path, a link, a clean file, or a
  session that AgentWarden did not see from its start, adds nothing.
- **For a website, one session's word is only a note.** AgentWarden cannot
  check a page itself, so a single session, however it was misled, cannot make
  a site ask. Sites that serve anyone's files or posts under one name (file
  delivery networks, package registries, forums) are not remembered at all, or
  only by the single project or question.
- **A matching name alone never makes steps ask.** A project is only treated
  as suspicious where the flagged file is present with exactly the same
  content. A folder that merely claims a well-known project's git address
  cannot put real copies of that project under suspicion, and it cannot push
  the real copy's finding out of the entry either: each folder's findings make
  room among themselves, and an entry lists at most 5 folders.
- **Limits.** At most 5 new findings per session (also for a sandbox's MCP
  servers) and, per day, 20 new projects, 20 new websites and 20 new MCP
  entries, counted apart so that one kind cannot use up the room of another;
  5 pieces of evidence per entry; 1,000 entries found here (the one seen
  longest ago goes first), 300 false alarms, and 200 imported entries in room
  of their own, so an import can never push out what was found here. The same
  finding again only raises a counter. At most 256 findings wait to be
  checked, at most 16 of them from one session; anything over that is dropped
  and counted. A session's files are tracked up to 50,000; past that, nothing
  that session finds is remembered until AgentWarden restarts, and the page
  says so.
- **An import file is treated as someone else's data.** More than 1 MB, deeply
  nested content, a wrong format or version is refused as a whole. In a valid
  file only the first 500 entries are read, each name must be a proper git
  address, site name or fingerprint (anything with markup or other text is
  left out), entries for whole sites or whole drives are left out, and extra
  fields ("this one blocks", "this one never ends", "this is a false alarm")
  are ignored.
- **Only you can change memory.** Marking a false alarm, forgetting, importing
  and exporting need the dashboard's sign-in. The alert watcher's access can
  read the list and nothing else; the hook program's access is refused.
- **A sandbox never learns what is in the store.** There is no request a
  sandboxed agent can make to read or change it, the file lives in
  AgentWarden's data folder which no sandbox is given, and what a session is
  told names only the place that session is in.
- **AgentWarden's own folders and its security tests are never remembered.**

## What is enforced, what is only observed

Enforced by AgentWarden:

- risky steps ask first in a session that started where a flagged file still
  is, and opening a website that two sessions flagged asks first (through the
  same rules that ask for everything else: if you allowed nothing to ask for a
  tool by turning its protection off, memory cannot ask either);
- memory never turns an "ask" or "block" from your rules into something
  weaker, and never blocks by itself;
- all the rules in the section above.

Only observed and shown:

- copies of a project without the flagged file, websites that one session
  flagged, imported entries and entries you looked at twice: these produce a
  note in the activity list, and nothing else;
- MCP servers: listed on the Memory page only. Nothing looks them up yet.

## Honest limits

- **Memory knows only what AgentWarden's scanner found.** It is a list of
  places where hidden instructions were *seen*, not a list of dangerous
  projects. A project that is not on it is not thereby safe.
- **Planted text that looks old.** A tool that writes a file with a shell
  command *and* gives it an old date, or another program that puts a file into
  a project before a session starts, can still get that file remembered when
  an AI tool later reads it. What AgentWarden knows about who wrote which file
  is kept only while it runs: after a restart, a file an earlier session wrote
  looks like any other old file. The effect is bounded: only that folder (and
  copies that hold exactly the same file) is affected, the session cannot
  choose another project's name, and you can clear it with "This was a false
  alarm".
- **A website entry rests on what sessions reported.** Two sessions that were
  both misled (or a program on your PC that can talk to AgentWarden like an AI
  tool does) can make a site ask. The cost is a question before that site is
  opened, and "This was a false alarm" ends it.
- **A real project that asks often.** A project that really contains text the
  scanner rates high (for example a security tool's own test files) makes
  every new session there ask before risky steps, until you mark it as a false
  alarm or have checked two sessions. The entry shows how many sessions it
  made ask, so that it is easy to spot.
- **A changed file stops the questions.** If the flagged file is edited or
  removed, new sessions there are only told, not asked, even when the edit did
  not remove the hidden text. The scanner will usually find it again and
  remember the new content.
- **Sessions that were already running** when AgentWarden started are not
  followed from their start, so their findings are not remembered.
- **Files that changed while a session runs are not remembered in that
  session**, whoever changed them (also you, for example with a `git pull`).
  AgentWarden cannot tell who wrote them, so it stays on the safe side; a
  later session that reads the file gets it remembered. In a sandbox a
  "session" begins each time the agent is started in the project; what the
  sandbox wrote in earlier runs still counts as its own.
- **A finding is judged about three seconds after it is recorded**, so that
  the sandbox's file monitor has reported what the agent wrote. A session that
  ends within those seconds loses nothing: the check still runs.
- **In a sandbox**, memory follows agents that were given a project folder
  (today that is Claude Code). Other sandboxed agents work in a workspace of
  their own, which is not a project: nothing is remembered from them.
- **Git worktrees and submodules** (where `.git` is a file, not a folder) are
  named by their folder, not by the git address.
- **Files over 2 MB** are not checked again and so not remembered. A file
  whose name has unusual characters (`'`, `&`, `%` and the like) is remembered
  like any other, but its name is not put into an exported list.
- **MCP servers** are remembered from sandboxes only, and the entry is not yet
  used to warn when the same server is added somewhere else; it is shown on
  the Memory page and can be shared.
- **A website entry is by name.** Once two sessions found something on an
  ordinary site, every page of that site asks, once per session. The list of
  sites where anyone can post is built in and cannot be complete.
- **The first moments of a session.** If the look-up of a session's project is
  still running when a step arrives, only risky steps ask; anything else goes
  ahead as usual.
- **There is no switch to turn memory off.** "Forget everything" empties it;
  new findings are remembered again.
- **Left out on purpose** in this version: remembering software packages,
  checking every file an AI reads against the list, and pinning an entry so it
  never runs out.
- **The dates use this PC's clock.** If the clock jumps far ahead, entries run
  out early. The activity list then shows how many were removed; they cannot
  be brought back except from a copy of `memory\memory.json`.

## For developers

- Pure rules (names, end dates, false alarms, limits, import and export):
  `crates/warden-core/src/memory.rs`. Sentences for the activity list:
  `crates/warden-core/src/hz_memory.rs`.
- Daemon side (following the audit log, the background check, the adviser,
  the routes): `crates/wardend/src/memory.rs`, tests in
  `crates/wardend/src/memory/tests.rs`. Dashboard: `crates/wardend/static/ui-memory.js`.
- Routes (all under the dashboard's sign-in): `GET /api/memory`,
  `GET /api/memory/export` (person only), `POST /api/memory/import`
  `{data, name?, dry_run?}`, `POST /api/memory/{id}/dismiss` `{seen?}`,
  `DELETE /api/memory/{id}`, `DELETE /api/memory` `{confirm: true}`.
- Audit records (category `memory`): `memory.recorded`, `memory.hit`,
  `memory.quieter`, `memory.dismissed`, `memory.forgotten`, `memory.imported`,
  `memory.exported`, `memory.expired`, `memory.not_saved`, `memory.unreadable`.
  They carry names AgentWarden checked itself (a git address, a site name, a
  folder's last part), never text from a finding.
- What memory reads from other parts' records:
  - `guard.injection` / `tool.injection` at severity high: `details.source`
    (`"file"` or `"web"`; anything else is ignored), `details.path` (the file,
    absolute) or `details.url`, `details.kinds`, `details.written_by_session`
    (true when the session itself created or changed the file), and for Guard
    sessions `details.session` and `details.tool_id`; for sandbox sessions the
    record's sandbox id.
  - `mcp.injection` at severity high with `details.where == "tool_description"`
    and `details.server`.
  - `tool.project_drive` (a sandboxed agent starts work in a project) and the
    file monitor's `file.create`, `file.modify`, `file.rename`.
  - `guard.trust` with `details.session` (you cleared a session's warning) and
    `details.reason`: `"memory"` when the warning that was cleared was
    memory's own; only then does it count towards "checked twice".
- For Guard core: `crate::memory::session_hit(app, session_key)` returns what
  the session met at its start (`effect`, the sentence in `plain`, the entry's
  `id` for a "false alarm" button), and `crate::memory::session_checked(app,
  session_key)` says whether that look-up has finished.
- `GET /api/memory` answers `{counts, tainted_this_week, limits, left_out:
  {reason: count}, entries}`. An entry's `evidence` is what the page lists, with
  the file's `path` in the project and the record's `seq`; `unlisted` counts the
  files that were found there and are no longer listed (`unlisted_or_more`: at
  least so many). `dismiss` covers the evidence whose `seq` is in `seen`, without
  `seen` all that is listed. A file that is found while the question is open
  stays a finding. A route that changed memory but could not write
  the file answers 500 with a plain `error`; the change is in effect until the
  daemon restarts and is retried.
