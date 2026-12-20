# Roadmap design: lockdown

Designed read-only against the code on 2026-12-20, then checked by a security reviewer, a reality check and a failure review. **Where a finding below differs from the design, the finding wins.**

## Findings from the checks (apply these)

- **[critical, failures]** The person can be locked out with no recovery path if the daemon will not start or the dashboard is unreachable. A damaged `lockdown.json` counts as ON. The 2-second watcher rewrites the file when someone deletes it. `End` works only through the API with the user token. The middleware also refuses integrations unprotect and guard config changes with 423. After a power loss or crash, the person can reboot into a PC where every AI tool refuses all shell and write actions. The tool's message tells the model to 'tell the person', but not how to end lockdown.
  **Change:** Add a documented offline end path that does not depend on the daemon or the dashboard. For example `warden-guard.exe lockdown end`, run by the person in a terminal. It writes an `end` record and removes the file with `warden_core::lockdown`, and the daemon honours that. The watcher must recognise it, so it does not fight the person. Put the exact command in `for_user` text and on the tray menu: 'Lockdown is on. To end it open AgentWarden, or run ...'. Let the daemon start in a 'lockdown, repair' mode when the file is damaged and say so in the banner. Add the recovery steps to the runbook and show them on the tray.

- **[high, security]** decide() allows every ActionKind::Other and every Read without findings. 'Other' is the catch-all for tool names the dialect does not know (subagent launch, notebook edit, skill, new tools, plugins). During lockdown any write-capable or spawn-capable tool that falls into Other still runs, and the banner says 'cannot change anything'.
  **Change:** Invert it: allow only an explicit list of known harmless tool names per dialect (todo or plan tools, read-only reads). Refuse Other and unknown names. Make the hook take the stricter of the daemon's reply and the local decision, so an Allow from a buggy or stub daemon route can never override the lockdown file.

- **[high, reality]** Conflict with the brief (G item 3): the hook program 'must never make the person's AI tool unusable when AgentWarden is gone, damaged or removed'. The design makes a lockdown.json that cannot be parsed count as ON, refuses unparsable payloads and denies on any internal error, and the only way to end lockdown is POST /api/lockdown/end on a running daemon. If the daemon cannot start, was uninstalled or crashes, every protected tool refuses commands and edits with no way out the person can find. Anyone who can write the file can also start lockdown.
  **Change:** Keep fail-closed only while the file parses and says on. An unreadable file: the hook asks the daemon; with no daemon it falls back to when_off and the tray shows 'lockdown file damaged'. The refusal text names the way out ('open AgentWarden, or start it from the Start menu'). When the daemon is unreachable the tray offers 'End lockdown' with a confirmation and removes the file. Setup.ps1 -Uninstall deletes it before removing hooks.

- **[high, reality]** The 423 gate in the middleware refuses every non-GET request outside its allow list. The list omits POST /guard/hook (so the daemon no longer answers or records hook calls during lockdown, and lockdown.refused can never be counted), POST /api/alerts and POST /api/analyzer/heartbeat (the analyzer goes 'offline' and its alerts are lost exactly during an incident), and the new routes of the other designs.
  **Change:** Allow list by rule, not by route name: requests with the guard token or the analyzer token pass; for the user token allow /api/lockdown/*, terminate, pause, destroy, approvals (forced deny), /api/audit/*, /api/guard/seen, restore. Add a router test for /guard/hook and /api/alerts during lockdown.

- **[high, failures]** Tier 0 calls `audit.anchor_now` (a write to the Windows Event Log) and the audit append synchronously before any sandbox is frozen. If the audit lock or the Event Log call stalls, the emergency stop is delayed exactly when speed matters. The tier plan assumes tier 0 is a few ms. Tier 1 per-sandbox threads are capped at 2 s, but nothing caps tier 0.
  **Change:** Tier 0 is only the flag and `lockdown.json`. Move the audit record and the anchor to a separate thread started at the same time as tier 1, and write `lockdown.started` there. Put a timeout on the anchor, and a `lockdown.step` event named `anchor` with its ms. Add the per-step durations to `GET /api/lockdown.steps` and to the log. Alert the person if any step is above 2 s.

- **[medium, security]** Starting from the analyzer is allowed ('Cred::Analyzer', 'analyzer' in by). The analyzer acts on hostile event text through a model. A planted file can cause alert storms that trigger lockdown repeatedly (denial of service, alert fatigue). The reason string (≤200 chars) from the analyzer is model-influenced text that goes to the banner and the Windows Event Log. lockdown.refused details include tool and session strings chosen by the caller.
  **Change:** Cut analyzer start (it is already on the cut list) or allow it only for a fixed High or Critical rule alert, with rate limiting. Replace analyzer-supplied reason text with a fixed template. Clip and strip control characters from every string stored in refused roll-ups and reasons.

- **[medium, reality]** Network builds 'stop the program and its children' and asks G for hook_pid; lockdown asks G to store 'the hook's parent PID and creation time' for the same purpose and at the same time recommends not building a process stop. Behaviour's soft feature 'site' (new site for this project) repeats G's UnknownSite / trusted_sites, network's blocked and suspicious lists, and L's Expectation.sites. The tray's 'stop all sandboxes', the dashboard's STOP ALL (index.html:2353-2364) and Lockdown would be three emergency buttons.
  **Change:** Network owns process attribution (netwatch::attach); lockdown asks G for nothing about PIDs and would reuse netwatch's roots if a stop is ever built. Cut network's Stop this round (see network finding). Behaviour drops the 'site' feature. Lockdown replaces STOP ALL and the tray's stop-all entry; terminate-all stays as the second step inside lockdown.

- **[medium, reality]** Tier 1 sets network.connected=false and gateway.enabled=false on every sandbox and saves them (sandbox.rs:467-469), including sandboxes that were not running. After 'End lockdown' every sandbox is silently reconfigured: network cut and AI access off until the person finds both switches on each one. The design calls this 'avoids saving and restoring previous settings', but it destroys them.
  **Change:** No per-sandbox setting is changed. Add lockdown::is_on() to the three existing gates: approvals::sandbox_live (approvals.rs:43), asks::closed_reason (asks.rs:70) and the gateway's enabled check (gateway.rs:945); signal each sandbox's connection watch channel once to close open connections without saving. Freeze stays as designed.

- **[medium, reality]** Two statements promise more than Guard mode can do: the banner text 'AI tools with AgentWarden hooks cannot change anything' (a running command continues, a tool may skip its hook, a same-user program is free), and 'one click, undoing it is cheap' (frozen agents die if the daemon restarts, every sandbox must be resumed by hand, Guard tools stop mid-task). The offline refusal also needs each tool's reply format without the daemon; the Dialect trait lives in the wardend binary (guard/mod.rs:73) and wardend has no library target, so warden-guard.exe cannot link it unless G shares that code.
  **Change:** Banner: 'Sandboxes are frozen and cut off. Protected AI tools are told to stop: new commands and file changes are refused when the tool asks. A command that is already running continues.' Tray confirm text states that paused sandboxes need a manual resume. Offline refusal: exit 2 with the reason on stderr where the tool's fact sheet says exit 2 blocks (Claude Code PreToolUse); for other events and tools use G's shared dialect code or list the tool under 'not refused while AgentWarden is not running'. Cut as the design lists: hotkey, evidence copy, revoke_folders, analyzer-triggered start.

- **[medium, failures]** An accidental or false trigger (tray click, hotkey, analyzer-triggered start) kills the person's flow. Frozen sandboxes lose their state if the daemon restarts. A person with several sandboxes must resume each by hand, and Ending changes nothing visible. A person who never opens the dashboard sees only tools refusing and will not know why.
  **Change:** Cut analyzer-triggered start for this round (already listed as cut-first), because a false positive locks the person out. When lockdown starts, show a tray toast that says what happened and how to end it. Make the guard reply text `for_user` carry the same sentence. Add 'Resume all sandboxes I paused' as one explicit button after End, which lists exactly what it will resume. Add a daily line in the dashboard if lockdown has been on for more than 8 hours: 'Lockdown has been on since ...'.

- **[medium, failures]** The hook program decides locally when the daemon is down: it reads the file and answers deny for any Shell, Write, Delete, Web, Search, Mcp. A hook program that cannot parse a tool's payload also denies. If a tool update changes the payload format during lockdown, the tool is unusable until lockdown ends, with nothing in the audit log because the daemon is not reached.
  **Change:** The hook writes a small local counter file (`lockdown.refusals`, count and last time, atomic) when it refuses without the daemon. The daemon folds it into the `lockdown.refused` roll-up on the next contact. Show 'N actions were refused while the daemon was off' on the banner.

- **[low, security]** The hook treats an absent <data>\lockdown.json as 'continue as today'. The watcher restores a deleted file only every 2 s, so a same-user program that deletes it opens a window of up to 2 s, and permanently if the daemon is down. This is stated for the daemon-down case but not the 2 s window.
  **Change:** Have the hook also ask the daemon's is_on state (300 ms limit, which is already the plan) and take the stricter answer. Reduce the watch interval, or watch the file by directory change. Say plainly in the docs that the file is not a tamper-proof control.

- **[low, reality]** Exists claims: all confirmed (sandbox.rs pause :413, terminate :455, set_connected :467, revoke :475, load_all sets 'stopped' :184-197; windows.rs pause :925, fail-closed terminate :947-959, KILL_ON_JOB_CLOSE :1209; asks.rs closed_reason :70, cancel_for :184; approvals.rs sandbox_live :43, cancel_for :285; api.rs inline pause / terminate comment and the token confinement at :168; audit.rs anchor_now :443, verify :737, verify_file :768; state.rs write_atomic :220; mcp/host.rs stop_sessions :1013; index.html stopAll :2353-2364). RegisterHotKey re-checked on Microsoft Learn today and matches the design: usually fails if the combination is taken, Windows-key combinations reserved, F12 reserved, no privilege requirement stated, nothing about the lock screen. Details the design should know: sandbox::pause returns an error for a sandbox with no running agent; set_connected saves the change and records it as done by 'user'.
  **Change:** Tier 1 treats 'no running agent' as ok (nothing to freeze), and passes the actor into the recorded events instead of the fixed 'user'.

## What exists today

- Pause as a Job Object freeze: sandbox::pause crates/wardend/src/sandbox.rs:413 calls RunningAgent::pause; WinAgent::pause crates/warden-platform/src/windows.rs:925 freezes the whole job atomically (set_job_frozen), falls back to per-process NtSuspendProcess plus verification, and if that fails terminates the job (fail closed, windows.rs:947-959; recorded at sandbox.rs:397-411). The freeze cannot be undone from inside the sandbox (comment windows.rs:930).
- Terminate: sandbox::terminate sandbox.rs:455 (TerminateJobObject, windows.rs:999) also cancels open asks. The job has KILL_ON_JOB_CLOSE (windows.rs:1209), so a daemon crash or exit kills every sandboxed agent, and load_all sets restored sandboxes to 'stopped' (sandbox.rs:184-197). A frozen sandbox does not survive a daemon restart.
- Network and AI cut: sandbox::set_connected sandbox.rs:467 sets network.connected=false, saves, and sends on the watch channel that closes open proxy/gateway connections. The gateway refuses when connected is false or gateway.enabled is false (gateway.rs:910, 945). approvals::sandbox_live approvals.rs:43 and asks::closed_reason asks.rs:70 deny asks and answers once the network is cut.
- Full revoke: sandbox::revoke sandbox.rs:475 (cancels asks, stops MCP servers via mcp::host::release, removes folder ACL grants, disconnects, disables gateway). Slow because of ACL work; its own note says handles already open stay valid (sandbox.rs:520).
- Pending approvals are denied per sandbox by cancel_for: approvals.rs:285 (network, in App.approvals) and asks.rs:184 (generic asks, global store asks.rs:62). There is no cancel-all. 'Always allow' answers become persistent rules in sandbox.json (approvals.rs:220-232), not temporary grants.
- Pause/resume/terminate routes run inline, deliberately not on the blocking pool, because they are the emergency path (api.rs:340-358). STOP ALL AGENTS is only a dashboard loop that POSTs /terminate for each sandbox (index.html:2353-2364): it needs the page open and does not touch Guard mode, asks or audit sealing.
- Audit: hash-chained log with head() audit.rs:641, anchor_now() audit.rs:443 that copies the head to the Windows Event Log through OsLogNotifier (state.rs:452-461, a place outside the data folder), verify() audit.rs:737, verify_file() audit.rs:768, export route api.rs:474. Events of severity High or more are also written to the OS log (state.rs:334-340).
- Authentication: per-run tokens user/analyzer/guard in <data>/secrets (state.rs:174-214). Middleware api.rs:137-175 checks Host, Origin, X-Warden and Sec-Fetch-Site, and confines the guard token to /guard/hook (api.rs:168). The analyzer token passes the middleware for every /api route (api.rs:111-113); actor 'analyzer' is honoured only with that token (api.rs:127-134). Sandboxes cannot be granted the data folder (sandbox.rs:55-58).
- Atomic file write helper write_atomic state.rs:220; single-instance lock state.rs:247; startup order main.rs:93-146 (lock, audit open, tokens, load_all, spawn loops).
- Guard stubs: wardend/src/guard/mod.rs (home(), Dialect trait, HookReply {stdout, stderr, exit} at :66, stub /guard/hook at :117 and /api/guard/state at :113); warden-core/src/guard.rs (Rule, Category, Action/ActionKind, GuardConfig.when_off at :143, stub assess at :183). Claude Code facts: deny holds in every permission mode; exit 2 with stderr also blocks; PermissionRequest ignores exit 2 (docs/dev/tool-facts/claude.md:217-219, 270, 274). Brief: hook honours when_off with the same assess when the daemon is unreachable (EVENT-BRIEF.md:101-105).
- Nothing named lockdown exists anywhere (searched crates, docs, demo, tests, README); README.md:96 lists the existing emergency controls.

## Gaps

- No single action: nothing freezes all sandboxes, cuts all of them, denies all open asks and seals the audit state together. STOP ALL is client-side and kills instead of suspending.
- No global state that survives a restart or crash and stops new work: after a restart sandboxes can be started, resumed or reconnected, and the middleware lets any user-token call do so.
- No cancel-all for asks or approvals, and no list of temporary grants to revoke (guard pause and guard session memory exist only in the brief, part G).
- No hook behaviour for lockdown: warden-guard (part G) only knows when_off; the daemon hook route is a stub.
- No rule that only the dashboard or tray with the user credential may end it (the analyzer token currently passes every route).
- No seal: no record tying a chain head to the lockdown moment, no verified copy outside the data folder, no result list showing which steps worked.
- No tray, Protection page or shortcut entry (parts T and U are built without it).
- No statement in the UI of what lockdown does not stop in Guard mode.

## Design

## Lockdown (emergency kill switch)

### What it promises, said plainly

Sandbox level (an enforced wall): every running sandbox is frozen as a unit, its network and AI access are cut and open connections closed, and no new request is answered. Guard mode level (cooperative): a protected tool's hook refuses anything that changes something, runs a command, reaches the network or calls another tool, until the person ends lockdown. That depends on the tool still calling its hook. Lockdown cannot stop a tool that ignores or has lost its hooks, a command that is already running, a tool that never had hooks (cloud tools), or the tool's own calls to its AI provider. It does not close, kill or save the AI tools' windows.

### Owned files

- NEW `crates/warden-core/src/lockdown.rs`: pure and light I/O, shared by the daemon and `warden-guard`. `LockFile`, `read(data) -> Lock`, `write(data, ..)` (atomic), `decide(action, assessment) -> Verdict`.
- NEW `crates/warden-core/src/hz_lockdown.rs`: plain sentences and tone for `lockdown.*` events, registered in `lib.rs` and called from `humanize.rs` like `hz_guard`.
- NEW `crates/wardend/src/lockdown.rs`: state, `start`, `end`, tamper watcher, seal, routes.
- NEW `crates/wardend/static/ui-lockdown.js`: `window.AW.lockdown`.
- Small edits elsewhere (listed below).

### State: where it lives and why it survives

- `<data>\lockdown.json`, written with `state::write_atomic` (state.rs:220): `{"v":1,"on":true,"id":"[a-z0-9]{10}","since":rfc3339,"by":"dashboard|tray|hotkey|analyzer","reason":"<=200 chars plain text","seal":{"seq":N,"head":"hash"}|null}`.
- It is tiny so the hook reads it in well under 1 ms. It is not under `secrets\`.
- The daemon keeps the same state in a static `AtomicBool` plus a `Mutex<LockCtl>`; `is_on()` is an atomic load, cheap enough for every hot path.
- At startup `lockdown::init(app)` runs after `sandbox::load_all` and before the router serves requests. It reads the file and sets the flag, so a crash or restart never opens a gap. A file that exists but does not parse counts as ON (fail closed); the dashboard says "lockdown file damaged: ending lockdown replaces it".
- A watcher task checks every 2 s: if the daemon thinks lockdown is on and the file is missing or says off, it rewrites the file and records `lockdown.tampered` (High). While off, nothing happens.
- Daemon-only extras go in `<data>\lockdown.config.json` (`{"copy_to": null|"D:\\Evidence"}`), never in the file the hook reads.
- Who can start: the dashboard, the tray, the hotkey, the analyzer (stricter-only), and anyone who can write the file (the tray does this itself when the daemon is down).
- Who can end: only `POST /api/lockdown/end` with `Cred::User`. Refused for `Cred::Analyzer`, for `X-Warden-Actor: analyzer`, and for `Cred::Guard` (the middleware already confines it to `/guard/hook`, api.rs:168). The hook program and the sandbox channels (proxy and gateway pipes) have no route to it.

### Fixed order of actions (fast and important first; slow never blocks fast)

Tier 0, in the request thread, a few ms, nothing awaits anything slow:
1. Take the `LockCtl` mutex (start is idempotent). Set the flag.
2. Write `lockdown.json`. From now every hook call is refused, even with the daemon hung.
3. `app.record(lockdown.started, Critical)` with the chain head, then `audit.anchor_now("lockdown")` (audit.rs:443), which puts the head in the Windows Event Log, outside the data folder.

Tier 1, one dedicated `std::thread` per sandbox (not the blocking pool, as api.rs:340 explains), each joined with a 2 s cap so one stuck sandbox cannot hold up the others:
4. `sandbox::pause(app, sb, "lockdown", "lockdown")` (sandbox.rs:413): Job freeze, or the fail-closed terminate if the freeze fails.
5. `set_connected(false)` and `gateway.enabled=false`, saved (cuts open connections and the AI path, gateway.rs:910, 945).

Tier 2, request thread, under 1 s:
6. `asks::cancel_all` and `approvals::cancel_all` (new; loop over the stores), reason "lockdown".
7. `guard::lockdown_enter(app)` (part G): clears pause, session answers and "always allow" memory, cancels guard asks.
8. `mcp::host::stop_sessions` per sandbox (host.rs:1013): stops MCP server processes without the ACL work of `revoke`.

The POST answers here, normally under 1 s, with a `steps` list. A failed step shows `ok:false` with a plain reason and is never hidden.

Tier 3, background task, never delays the answer:
9. `audit.verify()` on a blocking thread (audit.rs:737).
10. Write `<data>\lockdown-seal-<id>.json`: `{id, ts, seq, head_hash, chain_ok, records, anchored:true}`.
11. If `copy_to` is set: copy `audit.jsonl`, its checkpoint file and the seal into a new `agentwarden-evidence-<id>\` folder. Never overwrite; refuse a link or a folder inside the data folder; then `verify_file` (audit.rs:768) on the copy. An unavailable drive gives `lockdown.copy_failed` and a note on the banner.
12. Record `lockdown.sealed` with the results; update `lockdown.json.seal`.

Telling the person: the tray toast (part T) fires from its own click or key before any reply; `lockdown.started` is Critical so it also goes to the Event Log (state.rs:334); the dashboard shows a red banner on every page; the guard light becomes red with "Lockdown is on since 14:03".

### Suspend versus stop, and unsaved work

- Default is suspend (freeze). Memory, open files and half-finished steps stay as they were, so the person can look and decide, and nothing more runs.
- Honest limit: a freeze lives only as long as the daemon. If wardend crashes or is closed, the job is closed and Windows kills the agents (windows.rs:1209; sandbox.rs:192 sets "stopped"). Files already written to the workspace stay; what was only in memory is lost.
- Lockdown takes no snapshot (slow). The existing Changes view shows what the agent changed.
- "Stop them for good" is a separate button, `POST /api/lockdown/terminate-all` (runs `sandbox::terminate` on each), offered after lockdown, never automatic, with a dialog saying what is lost.
- Ending lockdown does NOT resume or reconnect anything. It lifts the global gate only. Sandboxes stay paused and disconnected; the person resumes them one by one with the existing buttons after reviewing. This avoids saving and restoring previous settings, where bugs would live.

### Revoking temporary permissions

- Cleared at start: pending approvals and asks (denied); guard pause; guard session answers and "always allow" memory (part G `lockdown_enter`).
- Overridden, not deleted: a sandbox's remembered network rules (sandbox.json). They are the person's persistent choices, and with network and AI cut they have no effect. `closed_reason` and `sandbox_live` also return "lockdown" while on, so a late click on an old card is denied and remembers nothing.
- Optional, off by default: `revoke_folders:true` runs `sandbox::revoke` (sandbox.rs:475) per sandbox in tier 3, which removes folder grants; the person must re-create them afterwards.

### Routes (behind the dashboard sign-in and the X-Warden check)

- `GET /api/lockdown` answers `{on, id, since, by, reason, seal: null|{seq, head, chain_ok, copied_to: null|path, at}, steps: [{name, ok, ms, note}], sandboxes: [{id, name, status, connected}], refused: {count, last_ts}, config: {copy_to}, damaged: bool}`.
- `POST /api/lockdown/start` takes `{reason?: string, revoke_folders?: bool}`, answers like GET. `Cred::User` and `Cred::Analyzer`. Idempotent: a second call re-runs tiers 1 and 2 for anything not yet frozen.
- `POST /api/lockdown/end` takes `{}`. `Cred::User` only. Clears the flag, deletes `lockdown.json`, records `lockdown.ended` (High) with the head, answers like GET.
- `POST /api/lockdown/terminate-all` takes `{}`; works only while on.
- `PUT /api/lockdown/config` takes `{copy_to: string|null}`, validated, `Cred::User` only.
- Locked-mode gate in the middleware (api.rs:137, after the credential is known): while `is_on()`, a non-GET request gets `423 Locked {error:"lockdown is on"}` unless it matches an allow list: `/api/lockdown/*`, `POST /api/sandboxes/{id}/terminate`, `/pause`, `DELETE /api/sandboxes/{id}`, `POST /api/approvals/{id}` (answers are forced to deny), `/api/audit/*`, `POST /api/guard/seen`, `POST /api/guard/sessions/{key}/restore`. Everything else is refused: start, resume, loopback, network reconnect, policy, create, integrations protect/unprotect, guard config and pause/resume, update install. GET stays open so the person can look.

### Events (category `lockdown`)

`lockdown.started` (Critical; details `{id, by, reason, head:{seq,hash}}`), `lockdown.step` (Info, High when failed), `lockdown.sealed` (High), `lockdown.copy_failed` (High), `lockdown.refused` (Medium; a roll-up at most once per 60 s with `{count, by_session, tools}`, so a looping agent cannot flood the log), `lockdown.tampered` (High), `lockdown.ended` (High). The usual `sandbox.pause` and `network.disconnect` events also appear.

### Guard mode and the hook

- Pure decision (warden-core): `lockdown::decide(action, assessment) -> Verdict{allow, reason}`. Allowed: `ActionKind::Read` whose `assess` is Allow with no findings (no secrets, nothing about AgentWarden itself), and `ActionKind::Other` (planning, to-do). Refused: Shell (even `git status`), Write, Delete, Web, Search (cannot tell web from local), Mcp, and a Read with any finding. Events that are not tool actions (SessionStart/End, the user's Prompt, After) pass with no output; the user's own words are never blocked.
- Reply: the dialect's block with a fixed `for_model` text: "AgentWarden lockdown is on: the person pressed the emergency stop. Do not try another way; stop and tell the person." The person's `reason` is never included.
- Reads stay allowed so the tool can still explain what it was doing. Honest cost: what it reads still goes to its AI provider as usual.
- Hook program order (`warden-guard`, part G): (1) read `<data>\lockdown.json` first; absent means continue as today; present and on or unreadable means lockdown applies. (2) Try the daemon with a 300 ms total limit so the refusal is recorded and answered in the tool's dialect. (3) If the daemon is down, slow or answers badly, decide locally with the same offline `assess` plus `lockdown::decide` and print the block in the tool's format (Claude Code: the `hookSpecificOutput` deny JSON, or exit 2 with stderr). (4) If the payload cannot be parsed in lockdown, refuse (unlike `when_off`, which allows). (5) Any internal error in lockdown prints a deny.
- Claude Code PermissionRequest ignores exit 2 (tool-facts claude.md:274), so that event answers with the JSON deny.
- Daemon route: `guard::hook` calls `lockdown::is_on()` first and applies `decide` before pause and profile.
- Contract addition: `/api/guard/state` gains `"lockdown": null | {since, reason, by}`; `light` is "red" with a reason saying so.

### Tray (T), Protection page (U), shortcut

- Tray menu item "Lockdown: stop everything": one click, no confirmation (speed; undoing it is cheap). Calls `POST /api/lockdown/start` with `by:"tray"` using the user token from `<data>\secrets\api.token`, which the tray already reads. If the daemon is unreachable the tray writes `lockdown.json` itself with `warden_core::lockdown::write` so the hooks refuse now, then starts the daemon, which loads it.
- While on: red icon with its own shape (bar across a circle); the menu says "Lockdown is on, open AgentWarden to end it". The tray never ends it; it opens the Protection page (a menu click is too easy to hit for the step that releases the gate). The tray takes `lockdown` from `/api/guard/state`, no extra polling.
- Part U's page shows `AW.lockdown.button()` (visible "Lockdown" button, one click starts) and `AW.lockdown.banner()`; `ui-lockdown.js` also mounts the banner over every page itself. `window.AW.lockdown = { button(), banner(), state() }`.
- Banner: "Lockdown is on since 14:03. AI sandboxes are paused and cut off. AI tools with AgentWarden hooks cannot change anything." Then the sandbox list with status, "Audit log sealed at record N, chain OK" and where the copy went, the limits text, and buttons "End lockdown" (confirm dialog: nothing resumes by itself), "Stop sandboxes for good", "Choose evidence folder".
- Hotkey: recommend building it last and cutting it first. In the tray, off by default. `RegisterHotKey(NULL, id, MOD_CONTROL|MOD_ALT|MOD_SHIFT|MOD_NOREPEAT, 'L')` on the tray's message thread. Checked on Microsoft Learn, Dec 20: no administrator requirement is stated; it fails if the combination is already registered; Windows-key combinations are reserved for the system; F12 is reserved for debuggers. Not checked: delivery on the lock screen and in some full-screen games. The tray must show "shortcut not available" if registration fails and never pretend. It works only while the tray runs. An accidental press only costs a pause (the safe direction). Pressing it again does not end lockdown.

### Outside the sandbox: what lockdown cannot do

- Cannot stop: a tool that ignores or lost its hooks; a command a tool already started (a build, a script, a background server); anything a tool does inside its own process without a hook; files the person @-mentions in Claude Code; hosted web search; other programs on the PC.
- Cannot see at all: cloud AI tools and their actions.
- Only observed: whether a protected tool still calls its hook; refusals are recorded, a tool that goes quiet is visible only as no calls.
- Stopping the AI tools' own processes: recommend NOT building it this round and never inside lockdown. It would kill editors with unsaved work, and without a reliable process identity it risks the wrong target (the brief forbids killing by name). If built later it must be a separate, explicit step: the hook records its parent PID plus process creation time per session, the dashboard lists exactly those processes with tool name and folder, and the person confirms each. Until then the banner says "To stop a tool that is already running a command, close it yourself."

### Edits in other parts (each small; name them in the report)

- main.rs: `mod lockdown;`, `lockdown::init(&app)` after `sandbox::load_all`, spawn the watcher.
- api.rs: the locked-mode gate in the middleware and `.merge(crate::lockdown::routes())`.
- asks.rs: `closed_reason` returns "lockdown is on" first; new `cancel_all(app, reason)`.
- approvals.rs: `sandbox_live` also requires `!lockdown::is_on()`; new `cancel_all`.
- sandbox.rs: `start` and `resume` return an error while locked (second line of defence for internal callers).
- The loader of `ui-*.js`: one script entry as for the other ui files.

### Data on disk and limits

`lockdown.json` is tiny and deleted when lockdown ends. `lockdown-seal-<id>.json` is about 300 bytes per lockdown and is kept. `lockdown.config.json` is one line. The evidence copy is the size of the audit log, put where the person chose; never automatic, never to the cloud unless the person points to a folder that syncs.

### Build sequence

1. warden-core `lockdown.rs`: file format, read/write, `decide`, with table tests.
2. wardend `lockdown.rs`: state, `init`, tier 0 to 2, `end`, routes, the middleware gate, `cancel_all`.
3. Tier 3: seal and optional copy; `hz_lockdown.rs`.
4. `ui-lockdown.js` banner and button.
5. Part G wiring and part T and U wiring, tested against the contract.
6. Last: hotkey.

### Risks and open questions

- Whether the Protection page (part U) can mount the banner globally or needs the script entry in `index.html`; the design mounts it itself.
- Whether part G's hook binary can parse every tool's payload offline; if not, lockdown refuses all of that tool's calls (intended).
- Default allowance of reads is a judgement; a stricter person might want none. It is one function to change.

## Needs from other parts

- Part G: `guard::lockdown_enter(app: &AppRef)` that clears pause, session answers and remembered 'always allow', and cancels guard asks; `guard::hook` must call `crate::lockdown::is_on()` first and apply `warden_core::lockdown::decide`; `/api/guard/state` must add `lockdown` and a red light with a reason.
- Part G: warden-guard.exe reads `<data>\lockdown.json` first and follows the order in the design (daemon with 300 ms limit, then local offline decision, unparsable payload refused); a function that builds a block reply per tool without the daemon, placed in warden-core so wardend and warden-guard share it.
- Part G: keep `closed_reason` compatible with the added lockdown check in the guard-session edit of asks.rs.
- Part G: store the hook's parent PID and creation time per session, only if the later 'stop the tool' option is built.
- Part T: tray menu entry that calls POST /api/lockdown/start with the user token, with a local fallback that calls `warden_core::lockdown::write` when the daemon is down; red icon with its own shape while `lockdown` is set; toast on press; optional hotkey behind a trait so tests never register a real one.
- Part U: show `AW.lockdown.button()` and `AW.lockdown.banner()` on the Protection page, and treat `lockdown` in `/api/guard/state` as red.
- Part S (trust) and R (incident report): ignore refusals with `decided_by:lockdown` when scoring, because the person caused them; R should show lockdown.started and lockdown.ended in the timeline.
- Part A (update): refuse to install while lockdown is on (add it to the idle test).

## Honest limits

- Guard mode lockdown is cooperative: a tool that ignores or lost its hooks, or a program running as the user, is not stopped. A same-user program can read the tokens and the lockdown file and clear it. Ending is limited to the user credential on the API, but the credential file is readable by same-user processes; self_protect only blocks tools that go through the hook. The tamper watcher restores the file and records it, it does not prevent it.
- If wardend is killed and lockdown.json is removed before the next start, lockdown is lost. The Event Log anchor still shows a start without an end, but nothing reads it automatically.
- A freeze lasts only while the daemon runs: a crash or restart kills the sandboxed agents (KILL_ON_JOB_CLOSE).
- Handles a frozen sandbox already holds stay valid; folder access is withdrawn only by the optional revoke, and Windows checks access at open time.
- Lockdown does not stop what an already running command in a Guard-mode tool is doing, and cannot see cloud tools.
- Reads of non-secret files stay allowed in Guard mode, and their content still goes to the tool's AI provider.
- Hotkey: works only while the tray runs and the combination is free; behaviour on the lock screen and in full-screen games is not verified.
- The evidence copy is only as safe as the folder the person picks; a removable drive can be unplugged.
- Not verified here: that part G's hook has an offline path that parses every tool's payload; where it cannot, lockdown refuses and the tool may be unusable until lockdown ends (intended for lockdown only).

## Test plan

- warden-core `lockdown::decide` table: allowed are a Read with no findings and Other; refused are Shell (including `git status` and `ls`), Write, Delete, Web, Search, Mcp, and a Read of `.env` or `.ssh`. The test fails if Shell is ever allowed.
- `LockFile` round trip in a temp folder; garbage or truncated JSON reads as ON; a missing file reads as off. The data path is always passed in, nothing writes elsewhere.
- wardend with the existing testutil app and the fake RunningAgent (sandbox.rs:1461): `start` freezes every fake agent, sets connected=false and gateway.enabled=false, denies pending asks and network approvals, writes lockdown.json, records lockdown.started before the sandbox events, and stores the head in the file.
- One fake agent whose pause blocks for 5 s: the other agents are frozen and the POST returns within the 2 s cap with `ok:false` for the slow one.
- Idempotence: a second start ends in the same state without duplicate started events.
- Router tests in the style of api.rs:799-834: `end` with the analyzer token returns 403, with the analyzer actor 403, with the guard token 403, with the user token 200. During lockdown start/resume/loopback/network/policy/create/guard config/integrations protect return 423; terminate, pause and audit export still work; GET works.
- A late approval click after lockdown allows nothing and remembers no rule (same shape as the existing test at asks.rs:269-281).
- Restart: write lockdown.json, build a new App, run `init`: flag on, sandboxes 'stopped', start refused. A damaged file still means ON.
- Tamper: delete lockdown.json while on, run the watcher once: file restored and `lockdown.tampered` recorded; edit to on:false: same.
- Seal: `verify_file` passes on the evidence copy; a copy_to inside the data folder or a link is refused; an unavailable folder gives `lockdown.copy_failed` and lockdown still works. The seal head equals the head in lockdown.started.
- Refusal roll-up: 1000 hook calls in a loop produce a handful of events, not 1000.
- Hook program (part G's binary, with WARDEN_HOME and the data dir in a temp folder, no daemon): lockdown.json on and a Bash payload gives the deny reply or exit 2 within the time limit; an unparsable payload is refused; a Read of a normal file passes; file off or missing with the daemon down follows `when_off`. The test must prove the program really ran, not that a path was printed.
- Hotkey code sits behind a trait; the test uses a fake registrar and covers 'combination taken' showing the unavailable state. No real RegisterHotKey, registry, autostart or kill-by-name in any test.

## Cut first if time runs short

- The global keyboard shortcut (tray hotkey).
- The evidence copy outside the data folder (the seal plus the Event Log anchor already give a record).
- The revoke_folders option and the terminate-all button (the existing per-sandbox Terminate and Revoke stay).
- Per-session detail in the lockdown.refused roll-up (keep only the count).
- hz_lockdown.rs sentences beyond started, sealed and ended.
- Analyzer-triggered start.
