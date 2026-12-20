# Emergency lockdown

Lockdown is the emergency stop. One click, and

- every sandbox is **frozen** (suspended, not killed, so unsaved work survives) and its network
  and AI access are cut;
- every question that was waiting for you is answered **"no"**;
- every AI tool that AgentWarden protects in Guard mode is **told to stop**: anything that is not
  plain reading or searching is refused when the tool asks;
- nothing new can be started, resumed or loosened in the dashboard.

It stays that way until **you** end it, also across a restart of AgentWarden. Nothing is deleted.

Use it when something looks wrong and you want everything to hold still while you look.

## How to use it

**Start.** Click **Lockdown: stop everything** on the Protection page, or choose it in the tray
icon's menu. There is no "are you sure": it destroys nothing, and a second is too long in an
emergency. A red banner appears above every page and says what was frozen. If a sandbox could not
be frozen, the banner names it.

**While it is on** you can still look at everything (audit log, files, changes, alerts), stop a
sandbox for good, and remove AgentWarden's protection from an AI tool. Everything else in the
dashboard answers "Lockdown is on, so this is switched off. End lockdown first, then try again."

**End.** Click **End lockdown** in the banner or on the Protection page (or in the tray menu) and
confirm. Protected AI tools may work again at once. **Sandboxes stay paused.** Look at what each
one did, then resume it or stop it. The Protection page offers **Resume them** for the sandboxes
the lockdown froze; it lists them by name and asks first.

**If you cannot reach the dashboard.** Lockdown never locks you out of your own PC:

1. Stop AgentWarden (end `wardend.exe`, for example in Task Manager).
2. Delete the file `lockdown.json` in AgentWarden's data folder (the folder `warden-data` next
   to `AgentWarden.ps1`, unless you chose another one).
3. Start AgentWarden again.

Lockdown is then off. AgentWarden notices that the file went missing, says so in a banner and
records it, because you should know if it was not you who removed it.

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
3. **Questions.** Every waiting network question and agent question is answered "no", and no new
   one is shown.
4. **The record.** `lockdown.started` is written to the audit log with the numbers and the log's
   current head, and the log is anchored. This runs on its own thread: a slow log or a slow
   Windows Event Log cannot delay steps 1 to 3.

While lockdown is on:

- **Guard mode** refuses every action of a protected AI tool except reading and searching that
  the normal rules would allow anyway. An action AgentWarden does not recognise is refused. The
  tool's model is told: lockdown is on, do not try another way, stop and tell the person.
  (`crate::advise` adviser "lockdown", floor Block.)
- **The dashboard** can only do what makes things safer. Allowed: every `GET`,
  `POST /api/lockdown/start`, `POST /api/lockdown/end`, pausing or stopping a sandbox, answering
  a question (the sandbox is cut off, so the answer is "no" whatever is clicked), marking alerts
  as seen, and removing protection from a tool. Everything else gets HTTP 423. The hook program
  and the security analyst keep working; the analyst can still only pause or stop.
- **No sandbox can be started or resumed**, also not by a schedule or another part of the daemon.

Ending removes the file first, then lifts the flag, then writes `lockdown.ended` (how long it
lasted, how many sandboxes are still paused, how many actions and requests were refused). It
resumes nothing.

At startup the file decides: **only a file that can be read and says `"on": true` means ON.**
AgentWarden never rewrites the file on its own and has no watcher that puts it back.

| At startup | Result | Reported as |
|---|---|---|
| File says on | Lockdown is still on | `lockdown.kept` |
| File is damaged, empty or not readable | OFF. The file is kept as `lockdown.json.bad-<time>` | `lockdown.lost` (cause `damaged`), `health.file_damaged`, banner |
| File is gone but lockdown was on when AgentWarden stopped | OFF | `lockdown.lost` (cause `missing`), banner |
| File says off but lockdown was on when AgentWarden stopped | OFF | `lockdown.lost` (cause `changed`), banner |

Records (category `lockdown`, all severity high, so they also go to the Windows Event Log):
`lockdown.started` (critical if a sandbox was not dealt with), `lockdown.ended`, `lockdown.kept`,
`lockdown.lost`. A refused action is not recorded one by one; the count is in `lockdown.ended`.

### For the tray icon and other clients

All three routes need the signed-in person's token; the two `POST`s also need the header
`X-Warden: 1`. The analyst's token and the hook program's token get 403. Neither a hook nor
anything inside a sandbox can start or end lockdown.

| Route | Body | Answer |
|---|---|---|
| `GET /api/lockdown` | | the state (below) |
| `POST /api/lockdown/start` | `{"by":"tray"}` from the tray, nothing or `{"by":"dashboard"}` otherwise | the state, after at most 2 s. Calling it again while on is harmless: it freezes whatever is not frozen |
| `POST /api/lockdown/end` | the same | the state |

```json
{ "on": true, "id": "k3v9x0a1bq", "since": "2026-12-20T14:02:11Z", "by": "tray",
  "promise_ms": 2000, "frozen_ms": 2, "frozen_us": 1400,
  "steps": [ { "name": "file", "ok": true, "ms": 1, "note": "" },
             { "name": "questions", "ok": true, "ms": 2, "note": "1 waiting question was answered \"no\"." },
             { "name": "sandbox", "sandbox": "ab12cd34ef", "outcome": "frozen", "ok": true, "ms": 2, "note": "" } ],
  "sandboxes": [ { "id": "ab12cd34ef", "name": "Research helper", "status": "paused" } ],
  "still_paused": [], "refused": { "actions": 0, "requests": 0 }, "record": 412, "lost": null }
```

`outcome` is one of `frozen`, `stopped`, `idle`, `failed`, `no_answer`. `frozen_ms` is null while
a sandbox is not dealt with. `still_paused` lists the sandboxes this lockdown froze that are
still paused, also after it ended. `lost` is `{cause, at, seq}` after a start that found the
lockdown gone, until the next lockdown starts.

For the tray menu: show "Lockdown: stop everything" when `on` is false and "End lockdown" when it
is true; send `{"by":"tray"}`.

For the hook program: `warden_core::lockdown::is_on(data_folder)` says whether lockdown is on from
the file alone, and `warden_core::lockdown::allows(&kind, fixed_rule)` says whether an action may
pass. `FOR_MODEL` and `FOR_USER` are the two sentences to answer with.

In the dashboard: `window.AW.lockdown.control()` returns the switch and
`window.AW.lockdown.banner()` the notice (null when there is nothing to say).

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
| 1 sandbox | 0.9 to 2.6 ms, median 0.9 ms | 6 to 31 ms, median 7 ms |
| 3 sandboxes | 1.3 to 1.7 ms, median 1.4 ms | 22 to 51 ms, median 26 ms |

In every round the last heartbeat of every agent was at most 1 ms after the moment the request
was sent, and none followed. The whole request takes longer than the freeze because it also
waits for the file and for the "no" answers to be recorded. The promise in the product is 2 seconds, because a PC under heavy
load, or a sandbox with very many programs, can take longer.

## Honest limits

- **A command that is already running continues.** If a protected AI tool started a long command
  before you pressed the button, AgentWarden cannot stop it. Close the tool, or end the command
  yourself.
- **A tool that ignores AgentWarden's checks is not stopped.** Guard mode is cooperation, not a
  wall. So are AI tools without AgentWarden's protection, and AI tools that run in the cloud.
  Lockdown does not close or stop the AI tools' own programs.
- **The file is not a lock.** Any program that runs as you can delete `lockdown.json` or stop
  AgentWarden. AgentWarden reports a lockdown that went missing at its next start, not before.
  While the daemon is running, the flag in memory holds even if the file is deleted.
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
  outside the data folder, a start by the security analyst, and one audit record per refused
  action.
