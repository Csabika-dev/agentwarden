# Emergency lockdown

Lockdown is the emergency stop. One click, and

- every sandbox is **frozen** (suspended, not killed, so unsaved work survives) and its network
  and AI access are cut; the MCP servers of a sandbox are stopped;
- every question that was waiting for you in AgentWarden is answered **"no"**. A question that is already
  open **in an AI tool**, for example in Claude Code, stays there: answer it with **No** yourself;
- every AI tool that AgentWarden protects in Guard mode is **told to stop**: anything that is not
  plain reading of files or searching in them is refused when the tool asks;
- nothing new can be started, resumed or loosened in the dashboard.

It stays that way until **you** end it, also across a restart of AgentWarden. Nothing is deleted.

Use it when something looks wrong and you want everything to hold still while you look.

## How to use it

**Start.** Click **Lockdown: stop new actions** on the Protection page or in the tray icon's menu.
There is no "are you sure": it destroys nothing, and a second is too long in an
emergency. A red banner appears above every page but Protection: there the light says since when
lockdown is on and what it does, names every sandbox that could not be paused, says what to do with a
question that is open in an AI tool, and has the button
**End lockdown**; what still works and what lockdown cannot stop is one click away. If no AI tool
outside a sandbox is protected by AgentWarden, it says that lockdown stops sandboxes only.

**While it is on** you can still look at everything (audit log, files, changes, alerts), stop a
sandbox for good, undo what a protected AI tool changed (Undo on the Protection page puts files
back and saves the present version first; undoing an Undo, which would bring back the AI tool's
version, waits until lockdown ends), and remove AgentWarden's protection from an AI tool. Everything else in the
dashboard answers "Lockdown is on, so this is switched off. End lockdown first." and points to
the banner.

**End.** Click **End lockdown** in the banner or on the Protection page (or in the tray menu) and
confirm. Protected AI tools may work again at once. **Sandboxes stay paused.** Look at what each
one did, then resume it or stop it. The Protection page offers **Resume them** for the sandboxes
the lockdown froze; it lists them by name and asks first.

**If you cannot reach the dashboard.** Lockdown never locks you out of your own PC:

1. Delete the file `lockdown.json` in AgentWarden's data folder. From this moment AI tools outside
   a sandbox are no longer refused when AgentWarden is not running. The folder is
   `%LOCALAPPDATA%\AgentWarden` on Windows, `~/.local/share/agentwarden/data` on Linux and
   `~/Library/Application Support/AgentWarden/data` on a Mac. If you start AgentWarden with
   `AgentWarden.ps1`, it is `warden-data` next to that file, and if you chose a folder, that one.
2. Stop AgentWarden if it is still running (quit it from the tray icon, or end `wardend.exe`
   in Task Manager), and start it again.

Lockdown is then off. AgentWarden notices that the file went missing, records it, and shows a
banner "Lockdown is OFF", because you should know if it was not you who removed the file. Click
**I ended it myself** and the banner stays away in that browser.

**If the banner says the lockdown file could not be deleted.** Another program had
`lockdown.json` open when you ended lockdown. Lockdown is off, and a restart of AgentWarden will
not bring it back. But while the file is there, protected AI tools are refused whenever
AgentWarden is not running. Click **Try again**, or delete the file yourself.

## How it works

Starting does the fast and important things first:

1. **The switch.** A flag in memory is set. From this moment every gate below refuses. Then
   `<data>\lockdown.json` is written (`{"v":1,"on":true,"id":…,"since":…,"by":…}`), so that the
   state survives a restart and the hook program can read it when the daemon is down.
2. **Sandboxes.** Each sandbox is frozen on a thread of its own, so one that hangs holds up no
   other. If Windows cannot freeze one, it is stopped instead. The answer comes after at most
   **2 seconds** and says for every sandbox whether it is frozen, stopped, was not running, or
   was not dealt with in time (then stop it yourself; its network and AI access are cut anyway).
   Network and AI access are cut by the flag alone: the proxy and the AI gateway refuse every
   request of a sandbox while lockdown is on. No setting of the sandbox is changed, so nothing
   has to be put back afterwards.
   **MCP servers** of a sandbox run next to the agent, not inside it, so freezing the agent
   does not reach them. They are stopped, and none is started while lockdown is on. A tool call
   one of them was working on is lost. After you resume the agent, it has to connect to its MCP
   servers again (many agents do that only when they are started again).
   An agent that is **just being started or resumed** in the moment you click is caught as
   well: the start stops it again, the resume freezes it again, and both answer with an error.
3. **Questions.** Every network question and agent question that waits in AgentWarden, and every
   question it asks for a protected AI tool, is answered "no" (`questions_denied` in the record is how many),
   and no new one is shown.
4. **The record.** `lockdown.started` is written to the audit log with the numbers and the log's
   current head, and the log is anchored. This runs on its own thread: a slow log or a slow
   Windows Event Log cannot delay steps 1 to 3.

While lockdown is on:

- **Guard mode** refuses every action of a protected AI tool except reading files and searching
  in them, where the normal rules would allow that anyway. An action AgentWarden does not
  recognise is refused. The tool's model is told: lockdown is on, do not try another way, stop
  and tell the person. (`crate::advise` adviser "lockdown", floor Block.) This holds during a
  Guard mode pause too, and when the daemon cannot be reached: the hook program then reads the
  lockdown file itself. The yeses a person gave in Guard sessions are taken back, open Guard
  questions are answered "no", and a Guard mode pause ends (`guard.resumed` with `by:
  "lockdown"`); ending lockdown does not start it again. A yes to a question that was open in the
  tool itself is recorded with `asked_before_lockdown: true` and holds for that one step only. An action whose files were still being
  copied when lockdown started is refused too. What the fixed rules block anyway is recorded as
  their block (`decided_by: "rule"`), so it still counts against the tool. A refusal by lockdown does not lower the tool's trust score and
  is not listed as "blocked" in the incident report (the summary says how many were refused).
- **Every decision a sandbox asks for is "no"**: the agent's own tool calls (its hook) and the
  calls of its MCP tools, also in a sandbox that a security test started.
- **The dashboard** can only do what makes things safer. Allowed: every `GET`,
  `POST /api/lockdown/start`, `POST /api/lockdown/end`, `POST /api/dashboard/link` (signs a browser in), pausing or stopping a sandbox, answering
  a question (the sandbox is cut off, so the answer is "no" whatever is clicked), marking alerts
  as seen, undoing a Guard mode session's changes (`POST /api/guard/sessions/{key}/restore`;
  a change already put back is skipped with "lockdown is on", since undoing it would bring
  back what the AI tool wrote),
  and removing protection from a tool. Everything else gets HTTP 423. The hook program
  and the alert watcher keep working; the alert watcher can still only pause or stop.
- **No sandbox can be started or resumed**, also not by a schedule or another part of the daemon.

Ending waits until `lockdown.started` is in the audit log, removes the file, lifts the flag, and
then writes `lockdown.ended` (how long it lasted, how many sandboxes are still paused, how many
actions and requests were refused, and whether the file could not be deleted). It resumes
nothing.

At startup the file decides: **only a file that can be read and says `"on": true` means ON.**
AgentWarden never rewrites the file on its own and has no watcher that puts it back.

| At startup | Result | Reported as |
|---|---|---|
| File says on, and lockdown was on when AgentWarden stopped | Lockdown is still on | `lockdown.kept` |
| File says on, but AgentWarden's records show no lockdown (somebody put the file there, or the audit log was replaced) | Lockdown is on. The banner says that the file was found | `lockdown.kept` with `found: true` |
| File says on, but it is the file of a lockdown you ended (it could not be deleted then) | OFF. The file is deleted | nothing new: `lockdown.ended` already says `file_left` |
| Another program holds the file | AgentWarden tries again for 2 seconds. Then as for a damaged file | `lockdown.lost` with Windows' error number in `os_error` |
| File is damaged or empty | OFF. The file is kept as `lockdown.json.bad-<time>` | `lockdown.lost` (cause `damaged`), `health.file_damaged`, banner |
| File is gone but lockdown was on when AgentWarden stopped | OFF | `lockdown.lost` (cause `missing`), banner |
| File says off but lockdown was on when AgentWarden stopped | OFF | `lockdown.lost` (cause `changed`), banner |

Records (category `lockdown`, all severity high, so they also go to the Windows Event Log):
`lockdown.started` (critical if a sandbox was not dealt with), `lockdown.ended`, `lockdown.kept`,
`lockdown.lost`. What a sandbox tries during lockdown is recorded like every refusal
(`network.blocked`, `api.blocked`, with the reason "lockdown is on"). Refused requests of the
dashboard and refused actions of protected AI tools are only counted; the counts are in
`lockdown.ended`.

### For the tray icon and other clients

All three routes need the signed-in person's token; the two `POST`s also need the header
`X-Warden: 1`. The alert watcher's token and the hook program's token get 403. Neither a hook nor
anything inside a sandbox can start or end lockdown.

| Route | Body | Answer |
|---|---|---|
| `GET /api/lockdown` | | the state (below) |
| `POST /api/lockdown/start` | `{"by":"tray"}` from the tray, nothing or `{"by":"dashboard"}` otherwise | the state, after at most 2 s. Calling it again while on is harmless: it freezes whatever is not frozen |
| `POST /api/lockdown/end` | the same, or `{"by":"setup"}` from `Setup.ps1` (it ends a lockdown before it updates or removes AgentWarden) | the state. Calling it while off is harmless: it tries again to delete a file that was left |

The body is only a label for the record. Neither route ever fails because of its body: nothing,
an empty body with a JSON content type, or text that is not JSON all count as "dashboard". A start
that says `"setup"` counts as "dashboard" too: setup only ends a lockdown.

```json
{ "on": true, "id": "k3v9x0a1bq", "since": "2026-12-20T14:02:11Z", "by": "tray",
  "promise_ms": 2000, "frozen_ms": 2, "frozen_us": 1400,
  "steps": [ { "name": "file", "ok": true, "ms": 1, "note": "" },
             { "name": "questions", "ok": true, "ms": 2, "note": "1 waiting question was answered \"no\"." },
             { "name": "sandbox", "sandbox": "ab12cd34ef", "outcome": "frozen", "ok": true, "ms": 2, "note": "" } ],
  "sandboxes": [ { "id": "ab12cd34ef", "name": "Research helper", "status": "paused" } ],
  "still_paused": [], "refused": { "actions": 0, "requests": 0 }, "record": 412,
  "found": false, "lost": null, "file_left": false }
```

`outcome` is one of `frozen`, `stopped`, `idle`, `failed`, `no_answer`. `frozen_ms` is null while
a sandbox is not dealt with. `still_paused` lists the sandboxes this lockdown froze that are
still paused and were not resumed since, also after it ended. `since` and `by` are null when
the file does not say. `found` is true for a lockdown that comes from a file AgentWarden's
records do not explain. `lost` is `{cause, at, seq}` (and `os_error`) after a start that found
the lockdown gone, until the next lockdown starts. `file_left` is true while the file of an
ended lockdown could not be deleted.

For the tray menu: show "Lockdown: stop new actions" when `on` is false and "End lockdown" when it
is true; send `{"by":"tray"}`. The tray does this, and shows a padlock icon while lockdown is on.
`Setup.ps1 -Uninstall` deletes `lockdown.json` from a data folder it keeps.

For the hook program: `warden_core::lockdown::is_on(data_folder)` says whether lockdown is on from
the file alone, and `warden_core::lockdown::allows(&kind, fixed_rule)` says whether an action may
pass. `FOR_MODEL` and `FOR_USER` are the two sentences to answer with. `Search` means searching
files on this PC; a tool's web search must be passed as `Web`, which is refused.

In the dashboard, `window.AW.lockdown` has `start()`, `end()` (asks first), `on()` (true, false, or null
while not known), `since()`, `tools()` (how many AI tools are protected, from the same look as the
light; null while not known) and, for the Protection page, `control()` (the row "In an emergency"),
`meaning()` and `more()` (what the light says) and `notice()` (sandboxes that are still paused after a
lockdown). `ui-lockdown.js` puts the banner above every other page itself.

### Wired into Guard mode

- The daemon's answer to `POST /guard/hook` comes from `crate::advise::advise`, and a lockdown
  refusal gives the model `FOR_MODEL` and the person `FOR_USER` (`decided_by: "lockdown"`).
- The hook program calls `is_on` and `allows` when it cannot reach the daemon (each tool is
  refused in its own format, with `FOR_MODEL`).
- `GET /api/guard/state` has `protected` (an array of tool ids) and `lockdown`. While
  `protected` is empty the dashboard says "No AI tool is protected yet, so lockdown stops sandboxes
  only." A tool whose check stopped working is not in `protected` but in `attention`: STOP ALL names it and says
  that its window has to be closed by hand.
- Tested with the real Claude Code in `tests/guard-e2e.mjs` (section 13), also with the daemon
  stopped.

The check before a release: with lockdown on, `POST /guard/hook` with a `PreToolUse` event for
a `Bash` command must answer with a refusal whose text contains `FOR_MODEL`.

## What is enforced, and what is only asked for

**Enforced by Windows and by AgentWarden itself, for sandboxes:**

- A frozen sandbox runs no code. Windows suspends every thread of every program in it.
- Its network and AI access are cut inside AgentWarden. A sandbox has no other way out.
- It cannot answer its own questions, and it cannot end the lockdown: the switch is reachable
  only with your sign-in.

**Asked for, for AI tools in Guard mode:**

- Guard mode works because the tool asks AgentWarden before each action. During lockdown the
  answer is "no". A tool that does not ask, or ignores the answer, is not stopped by this.

**Only observed:** nothing. Lockdown adds no monitoring; it refuses and records.

## Measured

On the build PC (debug build, busy machine), `tests/lockdown-e2e.mjs`, 5 rounds each, with a
scripted agent in each sandbox that writes a heartbeat about every 16 ms, calls the AI gateway
twice a second and has a network question waiting:

| | Request to "every sandbox frozen" (daemon's clock) | Whole request as the caller sees it |
|---|---|---|
| 1 sandbox | 0.6 to 2.3 ms, median 0.7 ms | 16 to 20 ms, median 19 ms |
| 3 sandboxes | 1.5 to 1.8 ms, median 1.7 ms | 7 to 18 ms, median 8 ms |

In every round of this run the last heartbeat of every agent was written before the request was
sent, and none followed. An earlier run of the same test on the same day had one slow round
with one sandbox: 16 ms until it was frozen, 47 ms for the whole request, and the last heartbeat
28 ms after the request was sent. The whole request takes longer than the freeze because it
also waits for the file and for the "no" answers to be recorded. The promise in the product is
2 seconds, because a PC under heavy load, or a sandbox with very many programs, can take longer.

The same test also presses lockdown 0, 4, 12, 24 and 40 ms after a sandbox was told to start
(no agent ran afterwards in any of them), and during a tool call of a sandbox's MCP server (the
server wrote nothing more, and a new connection started no server).

## Honest limits

- **A command that is already running continues.** If a protected AI tool started a long command
  before you pressed the button, AgentWarden cannot stop it. Close the tool, or end the command
  yourself.
- **A question that is already open in an AI tool stays open.** Claude Code shows AgentWarden's questions, and
  its own, on its own screen. AgentWarden checked that step before lockdown began and cannot close the
  question. Answer it there with No: after a yes Claude Code runs the step without asking AgentWarden
  again (tried with the real Claude Code 2.1.337). A yes to one of AgentWarden's questions is recorded,
  with the note that it was asked before lockdown began.
- **A tool that ignores AgentWarden's checks is not stopped.** Guard mode is cooperation, not a
  wall. AI tools without AgentWarden's protection, projects whose own settings switch Claude Code's
  checks off, and AI tools that run in the cloud are not stopped either. STOP ALL and *What it cannot
  stop* name the tools and projects that AgentWarden knows of.
  Lockdown does not close or stop the AI tools' own programs.
- **The file is not a lock.** Any program that runs as you can delete `lockdown.json` or stop
  AgentWarden. AgentWarden reports a lockdown that went missing at its next start, not before.
  While the daemon is running, the flag in memory holds even if the file is deleted.
  Any such program can also create the file. That starts a lockdown at AgentWarden's next
  start (and stops protected AI tools while AgentWarden is not running). It is shown as "a
  lockdown file was found" and you end it as usual.
- **MCP servers are stopped, not frozen.** What a server kept in memory is gone, and a tool
  call it was working on is not finished. A program that an MCP server started outside its
  own job (none of AgentWarden's sandboxed servers can) would not be reached.
- **If AgentWarden is ended in the same moment as a lockdown** (between deleting the file and
  writing the record), its next start reports a lockdown that went missing although you ended
  it. Click "I ended it myself".
- **"I ended it myself" is remembered in the browser**, not in AgentWarden: another browser
  shows the notice again until the next lockdown.
- **Freezing lasts only while AgentWarden runs.** If AgentWarden stops, Windows ends the agents
  in sandboxes (as always). After the restart lockdown is still on and no agent can be started,
  but the frozen state of the programs is gone.
- **An AI request that was already on its way** to the provider is not called back. The frozen
  agent cannot read the answer until it is resumed; the cost is counted as usual.
- **A sandbox that hangs** for more than 2 seconds while freezing is reported as "not frozen
  yet", not waited for. Its network and AI access are cut anyway; stop it yourself.
- **Deleting a sandbox or restoring a snapshot** is switched off during lockdown. End lockdown
  first.
- **Not built** (cut for this version): a global keyboard shortcut, a copy of the evidence
  outside the data folder, a start by the alert watcher, and one audit record per refused
  action.
