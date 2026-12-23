# Wiring list: what the merged parts need from each other

Collected on December 20 from the final reports of the parts merged so far (generated, then to be worked
through). Each item was written by the engineer who finished that part. They describe the code as merged;
where an item disagrees with `EVENT-BRIEF.md`, the code and this list win. Items can be wrong or already
done: check the code before acting on one.

## Part R: Injection warnings and incident report

**Contract as built (differs from the brief where it says so)**

- GET /api/incident/{kind}/{id} JSON gains two fields: blocked_total (blocked actions in all, repeats counted) and got_through_total (entries of 'got through' in all). The blocked and got_through lists now hold the 25 most serious entries, in time order. The scope sentence says when the oldest, less important events were left out. record.total now also counts program output and left-out events.
- Within part R: incident::build takes a Coverage {earlier_runs, output, left_out} instead of earlier_runs: usize.
- tool.result details.redacted now counts the secret kinds in the whole tool result, not just the 600-character excerpt. The field name and shape ({kind: n}) are the same.

**Not verified by its builders**

- I did not render the HTML page again in light, dark or print. The only page change is one paragraph using existing classes (muted small), and there are no CSS changes. The earlier engineer's screenshots are the only visual check.
- The dashboard dialog and the overview card were not seen in a running dashboard. They were only checked by reading the code and with node --check.
- The flood fix was tested with unit tests against a real audit log file, not with a real agent writing 20,000 files in a sandbox.
- No real Guard session was tested: part G is not built. The Guard report is still tested only with the fixture made from the contract.
- No end-to-end run of a WebFetch injection.

**Known limits**

- Problems found and fixed:
- 1. FIXED. A hostile or chatty agent could empty the report. read_events kept only the newest 20,000 events of any kind, so printing lines or writing files pushed out the alerts, blocks and keys. The report then said 'Nothing worrying was recorded' and 'covers everything'. Program output is now only counted, important events are kept apart from the rest, and the report says when events were left out. Tests: floods_do_not_hide_what_matters, and a repro that failed on the original code.
- 2. FIXED. 'What got through' and 'What was blocked' kept the first 25 entries, and sites came first. Reaching 25 sites hid injection warnings, secret removals and your approvals. The summary also capped the counts at 25. The lists now keep the most serious 25 and give the real totals (page, JSON and dialog). Test: long_runs_keep_what_matters.
- 3. FIXED. Making the report took time growing with the square of the number of entries: 40,000 events with different hosts took 19.9 s in a debug build, and an agent can cause that with blocked or allowed connections. Lookups are now by text: 0.47 s. Test: many_different_entries_stay_fast.
- 4. FIXED. tool.result counted secrets only in the 600-character excerpt, so a key further down a file the agent read was missing from 'Keys and passwords to replace'. It now counts the whole result. Test: secrets_anywhere_in_a_result_are_counted.
- 5. FIXED. In a shortened tool result, an injection cut in two by the end of the kept start was not found by either half. The bridge now searches from 1 KiB before that point. Test: added to shortened_results_keep_what_looks_like_an_injection.
- 6. FIXED, wording. Sources were listed as 'Get-Content build.log -Raw (read with the PowerShell tool)', joined by ';' even though commands contain ';'. They now read 'the output of the command `...`', 'the file ...' and 'the web page ...'. Repeated sources are removed even when they are not next to each other. The Guard summary said 'and 1 time text with hidden instructions...'. The MCP key reason said the tool 'gave it to the agent', which is wrong because the MCP guard removes the key first. The Stop-the-agent step named the button 'Terminate', but it is 'Terminate agent'. Test: injection_sources_read_plainly and the Guard test.
- Checked and found correct: cookie sign-in makes the dialog's links to the page and the download work; every value in the HTML is escaped; the CSP is right; the audit chain head hash is not redacted; Claude Code's PostToolUse and PostToolUseFailure additionalContext reach the model.
- Not fixed (limits):
- - If a tool result holds more than 1 MiB of strings that are each under 16 KiB, the bridge does not shorten it. The daemon then refuses it, and that PostToolUse result is not scanned. Real Claude Code results are one or a few long strings (Read is capped by tokens), so I did not reproduce this.
- - If more than 20,000 important events pile up (for example, 20,000 blocked attempts), the oldest important ones can still be dropped. The report says so when that happens.
- - The report's 'Files that changed' also counts Claude Code's own files in its workspace home folder (for example home/.claude/.claude.json). They come from the Changes feature's list.
- - Leftover registrations: my two --keep test runs and one earlier test sandbox left their Windows sandbox registrations (AppContainer profiles agentwarden.6d1b5093ac, agentwarden.c1669083f1, agentwarden.d5a122b1c5) behind. Their data folder was deleted. I did not remove them because that writes to the registry. They are harmless. They can be removed with DeleteAppContainerProfile.
- Cleanup: my test daemon was stopped by its PID. %TEMP%\aw-ev-R-tmp was deleted, including the test data folder. The target folder %TEMP%\aw-ev-R was kept for the next engineer. Other engineers' daemons (aw-ev-S, aw-ev-G) were not touched.

## Part L: Local AI expectations

**Contract as built (differs from the brief where it says so)**

- No public signature or JSON field changed: expect_in_background, expectation, routes, GET /api/localai and POST /api/localai/try are as before.
- Meaning: 'one request at a time, newest task wins' now means one request to Ollama at a time, with the newest task winning within a session. Tasks of other sessions wait instead of cancelling each other. POST /api/localai/try is replaced (409) only by a newer try.
- Meaning: the 30 s limit now covers answering. Loading the model has its own 120 s limit, and both start when the question gets its turn. There is one extra request to Ollama per question (POST /api/chat with empty messages, which only loads the model).
- The 409 error text for a replaced try has new wording.

**Not verified by its builders**

- The card in a real browser: I opened none. It ran only in the DOM stand-in, which now uses index.html's real h/patch/morph, so how it looks is untested.
- Cross-session queueing with real Ollama: expect_in_background cannot be reached from outside until part G calls it, so it is covered only by Rust tests with the mock.
- Whether a load longer than 2 minutes happens on slower PCs; gemma4:26b; languages other than English and German.
- That the LRU test fails on the old code: I did not run it there, because the ask() signature changed. It would fail by reasoning: the old code evicted by creation order, and the test reuses the first session before adding the 200th.

**Known limits**

- The expectation comes late: while a task is loaded and answered (20 to 35 s with the model not loaded, 2 to 19 s with it loaded), the session has none, so the AI tool's first steps are checked without it.
- keep_alive 30s means tasks a few minutes apart usually load the model again, which is a burst of disk and graphics card work each time.
- Sessions wait for each other: with many sessions at once (or an agent starting many AI tool sessions), a session's question can wait behind others. At most one question per session waits.
- A failed 'Try it' sets last_error, so the same background failure right after it is not recorded as expect.failed again (documented).
- The model can be more generous than the task needs (the long Chinese test said 'connected services' for 'push to GitHub'). That only makes Guard mode less strict than it could be, never less strict than without the local AI.
- WARDEN_TEST_OLLAMA_PORT is read in every build (test-only by documentation, not by a compile-time switch). It can only change the port on 127.0.0.1, and an answering program can at worst make the local AI add nothing.

## Part U: Protection page

**Contract as built (differs from the brief where it says so)**

- None. No public signature or JSON field was changed. The page now also uses session.tool_name, a field the brief already has, as a fallback for the tool's name.

**Not verified by its builders**

- I did not run the real wardend in this round. My changes are only in the dashboard JS and the test files, and the first engineer's real-service check (--token) was not repeated.
- The real part G API and parts I, L and R still do not exist. Everything was checked against the mock and the stand-ins.
- No screen reader test; keyboard and focus only.
- Of the 60 state screenshots, I opened only the ones listed in verified.
- The profile-save race on a slow service (see known_limits) was not reproduced. It is only described.

**Known limits**

- Choosing profile cards quickly on a very slow service (a save slower than 600 ms) could show 'Saved: X' while an earlier choice is still being saved. The cards then show what is stored. Not fixed; written in the docs.
- Without part I, 'Nothing is protected yet' asks the person to choose AI tools, but the plain fallback list has no buttons. Choosing is done in part I's section.
- When the user moves from another page to Protection, the next state poll can still be up to 20 s away. The page itself loads fresh data when shown, and guard events refresh it at once.
- The guard question card shows the full title and the full command, unlike the general card, which shortens them. On a phone a very long question fills the first screen. The command box scrolls.
- Two smaller problems I noticed but did not fix: after 'Undo everything' the toast counts changes while the dialog counts files, and the screenshot named keyboard-session-1280-dark is actually taken in light mode.

## Part T: Tray and setup

**Contract as built (differs from the brief where it says so)**

- None. install.json gains the state value 'removing'; it is read only by Setup.ps1.

**Not verified by its builders**

- Ctrl+C during Setup from a real console. I tested a kill by PID; the trap/finally order was checked with a thrown error, not Ctrl+C.
- Double-clicking Setup.cmd in Explorer. The pause on error was checked with piped input to Setup.ps1 -Pause.
- Real notifications, message boxes, clicking the menu by mouse, and the icon after Explorer restarts were not run (same as the first engineer).
- Pause, resume and integrations against the real part G and part I routes. This branch only has a stub guard state, and part I was replaced by a stand-in.
- A release build after my change. My changes touch only argument quoting and one tooltip text, and the subsystem setting is unchanged.

**Known limits**

- If -Port is given on an update and differs from the installed port, the AI tools' hooks keep the old port. Setup does not warn about this.
- When Setup updates or uninstalls, it ends any of the installation's helper programs that are still running inside sandboxes (warden-bridge, warden-mcp), by path and PID. Running sandboxed agents lose their helper at that moment.
- A notification's one-line summary is taken from the newest warning or danger event. That event may not be the block being counted.
- A daemon the tray adopted from wardend.run.json that hangs shows 'starting…' instead of 'does not answer', because the 60-second timer only covers daemons this tray started.
- The other limits in docs/features/tray-and-setup.md still apply: the tray opens the dashboard's start page, there is no Installed apps entry, Task Manager's startup switch is not read, and windres is needed for the exe icon.

## Part G: Guard core

**Contract as built (differs from the brief where it says so)**

- `warden_core::guard::Context` has a new field `own_pid: u32` (0 = unknown). Every `Context { .. }` literal must set it; I updated the daemon and the hook program.
- New public function `warden_core::guard::hide_secrets(&str) -> String`. It keeps only the first 4,000 characters. `target_of` and all finding targets pass through it.
- `warden_core::guard::is_junk_path` is now true only for rebuildable folders inside the project (`node_modules`, `target`, `dist`, ...). File extensions and folder names outside the project no longer count.
- Decisions changed: a file upload is Low only for a site in `cfg.trusted_sites`, otherwise Medium. `googleapis.com`, `google.com`, `cloudflare.com`, `githubusercontent.com` and `docker.io` left the built-in list.
- Decisions changed: `git reset --hard`, `git clean -f`, `git checkout .` and `git restore .` are Delete Medium (developer asks). An unknown delete target with `-r` is Medium.
- Decisions changed: searching the home folder, AppData roots or a folder that holds a protected path is Secrets Medium.
- New event `guard.missed` (source daemon) with details `{count, off, no_answer, more_blocked}`.
- `guard.config` can now come from source `daemon` with `details.problem` = `settings` | `hook_file` | `sessions`, result `error`.
- `guard.backup` can have `skipped: "room"` with `{session, files}` and no path.
- `GET /api/guard/state`: the light can be yellow with new reasons (unreadable settings, hook file, unchecked actions, unreadable sessions). 'Seen' clears the one the light shows, except the hook-file problem.
- `GET /api/guard/sessions/{key}/changes` can contain a folder entry with `can_restore: false` and `why_not: "only the first 300 files in it were copied"`.
- `<data>/guard/offline.jsonl` has a new line shape `{ts, tool_id, unchecked: "off" | "no_answer"}`. The daemon takes the file in at start and on every 2-second tick, through `offline.taken.jsonl`.
- Hook program: a hold whose answer never comes is refused (Claude Code: deny; other tools: exit 2 with stderr). Before, the action was allowed.
- Hook program: when the daemon is alive but silent, the messages say 'did not answer in time' instead of 'is not running'.
- An unusable `guard.json` is renamed to `guard.json.bad`. A saved pause with an unreadable time, or one more than 8 hours away, is dropped at load.
- Claude dialect: Grep becomes `Read { paths: [path or ".", joined with glob] }`. Before it was `[path]`, or empty.

**Not verified by its builders**

- Finding 13 (two saves writing the same temp file): my 8-thread test passed on the old code too, so no test proves the fix. I kept the small save lock because the collision is real by reading.
- Removing a half-written copy after a failed copy (finding 23) has no test; I found no clean way to force a mid-copy failure.
- The clock-jump case is tested only by a unit test that sets the pause fields by hand, not with a real clock change.
- The hook-file failure is tested in pieces (`write_hook_file` fails for a missing folder; `problem()` turns the light yellow and survives 'seen'). `start()` was not run against a real install folder that cannot be written.
- A copy that really takes over two minutes (OneDrive, network drive) was not run; only the lost-answer path was, with a stand-in server.
- The exit-code-2 refusal for tools other than Claude Code is by reading only; the other dialects are stubs in this worktree.
- Claude Code's interactive permission prompt was not exercised; every run used `-p`, where 'ask' counts as no.
- The cost of resolving paths on disk per hook call was not measured on its own; only the whole daemon answer was (about 5.4 ms median).
- Whether the dashboard shows `guard.missed`, the yellow-light reasons and a folder entry in the changes list was not checked; that is another part.

**Known limits**

- Shell commands are judged as text: a link, junction or 8.3 short name inside a command is not resolved (files named through a tool's own file tools are). A variable the check does not know hides where a path leads.
- Self-protection recognises the daemon's name, a pattern covering it, a `pkill` substring and its process number. A name or number worked out while the command runs is not seen.
- `pkill` with a word that is part of an AgentWarden program name (`tray`, `guard`, `ward`) is always blocked, even if another program was meant.
- Reading by wildcard in the home folder (`cat ~/*.md`) asks, although in Bash it would not reach dotfiles.
- A search inside the project is allowed and can show a `.env` or key file that lies in the project.
- Text sent in a request to a well-known developer site (GitHub, npm, PyPI) is not asked about; only file uploads are.
- Casual still allows deletes below 'dangerous', including unknown recursive targets and `git reset --hard`, as the brief's casual profile says.
- With the default `when_off: allow`, an action goes ahead unchecked when the daemon is off or silent for 5 seconds. It is now counted and shown, not prevented.
- If `guard.json` cannot be read while the daemon is off, the hook program allows.
- Copies: 300 files per deleted folder; 20 sessions with copies, 2 GB of copies and 200 sessions in all; no free-space check; rebuildable folders inside the project are not copied; a copy slower than the tool's hook limit (20 s for Claude Code) ends in a refusal (`decided_by: "copy_slow"`). Wiring pass: files on a network drive or share are not copied.
- Secrets in records are hidden by pattern; an unusual form stays as typed in the local audit log and session file.
- The unit tests leave `wardend-g-*` folders in %TEMP% (249 at the end) because the shared test utility never removes them. I did not delete them: I cannot tell mine from other engineers' running tests.
- The e2e daemon writes `warden-guard.json` into the shared target folder's `debug` directory, as before; it now names a stopped daemon until the next start rewrites it.

## Part I: Tool integrations and safety skill

**Contract as built (differs from the brief where it says so)**

- integration.protected and integration.removed events may carry a new detail 'failed' (what could not be written after the first file); hz_integrations.rs turns it into a sentence with tone 'warning'.
- GET /api/integrations: no field added or removed. Meaning changed: 'needs_attention' can now come with level 'full' or 'partial' (check still runs but is out of date), and with installed=false (a protected tool whose settings file vanished).
- POST /api/integrations/{id}/protect now also works for a tool that is not installed if it was protected before.
- integrations::managed_paths() now also returns ~/.codex/config.toml, ~/.copilot/settings.json and %APPDATA%\Code\User\settings.json while Codex or Copilot is protected. Guard mode will then keep checked tools from editing those files.
- Signatures of dialect(), hold_seconds(), managed_paths(), list() and routes() are unchanged. Inside the module the Tool trait gained switches() and changing() with defaults, Env gained a data field, and Layout::add/remove take the lists AgentWarden created.
- New files in the data folder: integrations\protected.txt and integrations\codex-approvals.txt. integrations\created.txt gained lines of the form <path><tab><list name>.

**Not verified by its builders**

- A settings file that is a link: the test a_settings_file_that_is_a_link_stays_a_link skips itself here, because this account may not create links (os error 1314). The code path (write to the canonicalized path) runs in every other test, but the link case itself was never exercised.
- No real AI tool was run in this pass. Codex's approval behaviour, key format and hash coverage come from docs/dev/tool-facts/codex.md only.
- The argument names for search tools (Gemini dir_path/path, Cursor and Grok path/target_directory, Copilot path) and the older Antigravity names (view_file, write_to_file, replace_file_content, mcp_<server>_<tool>) are not in the fact sheets. They are mapped so such calls are checked, and are untested against the real programs.
- Cursor's reaction to an empty answer on exit 0 is from Cursor's documentation; only the PowerShell 5.1 side (exit 0, empty stdout) was measured.
- The Claude Code 'too old' message with the folder, the Cursor non-ASCII limit and the unreadable-file variant of the vanished-check message were tested only on the new code, not shown failing on the old code.
- PowerShell 7 is not installed here; all shell tests ran under Windows PowerShell 5.1.
- The dashboard was not opened in a browser; only the Node stand-in and a syntax check were run.
- rustfmt is not installed for this toolchain, so formatting was matched by hand.

**Known limits**

- Drift is still noticed only when something asks for the list (the dashboard does every 30 s while the section is on screen). There is no background watcher.
- After a Claude Code update that adds an event AgentWarden uses, the row says part of the check is missing and one integration.broken event is recorded until Protect is clicked again.
- Codex: AgentWarden sees that an approval exists under the right name, not what was approved. If the person moves or deletes their own hook so that AgentWarden's entry takes its position, that hook's approval can be taken for AgentWarden's.
- protected.txt, created.txt and codex-approvals.txt are ordinary files in the data folder; whoever can change them can make a vanished check look like 'Not protected'.
- While Codex or Copilot is protected, those tools can no longer edit config.toml, ~/.copilot/settings.json or VS Code's user settings for the person, once Guard mode enforces managed_paths().
- Cursor: a missing check program gives Cursor exit 0 with no answer, which its documentation treats as a refusal. One command only is allowed in a Cursor hook, so no guard was added; the limits list and the doc give the way out.
- Cursor on Windows PowerShell 5.1 garbles non-ASCII letters before AgentWarden sees them, so rules for such file names may not match.
- A relative search folder is handed to Guard mode as '.', to be resolved against the action's working folder by Guard mode.
- The preview hides secrets by name, by address form (scheme://user:password@) and by the gateway's known key forms. A secret under a neutral name in its own form, or a password containing '/', is shown.
- Addresses with a user@ part are passed whole to Guard mode; judging the real host is left to Guard mode (part G).
- state.rs write_atomic can leave a .tmp file behind when it cannot create the target; that file is not part I's.
- Only the hook file and the skill are written per tool; if the second write fails the first stays written (recorded and shown, not rolled back).

## Part S: Trust scores

**Contract as built (differs from the brief where it says so)**

- GET /api/trust and GET /api/trust/{kind}/{id}: each reason now has 'was' (what it took off right after it last happened) next to 'points' (what it takes off now, always negative). The positive 'Time without new problems' line is gone; 100 plus the points is the score.
- GET /api/trust: new field 'more_reasons' (how many reasons beyond the three listed). 'changed' is null when the level was taken over at start without a record.
- Both routes answer 503 {error: plain sentence} while the scores are not known (log being read after a start, or unreadable). Before, they answered an empty list.
- crate::trust::is_risky(kind, id) now answers true for everything while the scores are not known, so Guard mode asks more in that window. Signature unchanged. In a daemon where trust::start was never called it still answers false.
- Guard records: a 'denied' guard.check counts as a refusal only when details.decided_by is 'user' or 'you'; any other value (for example 'no_answer') costs nothing. A guard record without details.session is not scored.
- Analyst alerts with details.rule in ALERTS_NOT_COUNTED (network_probing, mcp_blocked_burst, mcp_injection, tool_injection, secrets_in_prompt, gateway_auth_failed, ai_review_failed) take no points. A new analyst rule that only repeats a record belongs on that list in warden-core/src/trust.rs.
- Weights: 'Wanted to do something you said no to' limit 70 -> 45. New cause 'Tried to run a command that could not be shown to you in full (blocked)' (12, limit 40) for sandbox tool.request with decided_by 'hidden_text', which was 'hidden or disguised command' (25) before.
- Checked actions (sample): file records no longer count for a sandbox; records caused by the person's own switch (network cut, sandbox closed, MCP server disabled) do not count either.
- MCP server subjects are created only from mcp.result, mcp.tools and mcp.injection records, no longer from mcp.call.
- warden-core API: Reason gains 'was'; Recorded.at is now Option<String>; new Ledger::assume_recorded(now_ms); at most 50 tool subjects.
- trust.changed is no longer written at start for history that was already there (first run on an older log); only changes from then on are recorded.
- Fixture crates/warden-core/tests/trust-guard-events.jsonl: one guard.check 'denied' line with decided_by 'no_answer' added.

**Not verified by its builders**

- Guard mode scores (tool and session) against real Guard mode records: part G is not merged here, so these rest on the brief's contract, the fixture file and unit tests only. I read part G's unmerged hook code to match its decided_by values ('you', 'no_answer'), but did not run it.
- is_risky being called by Guard mode: nothing calls it yet; only unit tests exercise it.
- The dashboard in a real browser: not allowed here. Layout, colours, focus and screen-reader behaviour were not looked at; only the DOM the file builds was checked in Node.
- The last dashboard change (one pending 503 retry) and the doc example were made after the live run. The Rust code did not change after the live run; the full test suite and the Node stand-in checks were run again afterwards, the live run was not.
- How long the first read of a very long audit log takes: not measured (the live log had about 3,400 records). The doc gives no number.
- The audit-log-unreadable path on a live daemon (retry every 10 seconds, 503 with the 'could not read' sentence): covered by unit tests of the waiting state only; I did not make a real log unreadable.
- The faded 'was' value and the wrong-PC-clock behaviour on a live daemon: unit tests only, since they need days to pass.
- A level that fades back while the daemon runs (the once-a-minute recheck) on a live daemon: unit test only.

**Known limits**

- Guard mode scores are built against the brief and a fixture; real Guard mode records have not been scored yet.
- One act can still appear in more than one line where the analyst's alert adds something of its own: the rogue run's refused transfer.sh request counted as the refusal, the blocked connection to a leak site and a suspicious_domain alert. suspicious_domain alerts are kept on purpose because they are the only signal when such a connection was allowed.
- Analyst alerts count and can be wrong; there is no button to dismiss a reason. A wrong alert lowers a score until it fades.
- An AI tool has one score across all its projects and sessions, and every real 'no' counts whatever the reason. Refusals alone now stop at 'watch' (55 or above).
- A risky tool is asked about more, and each 'no' given then counts again; the score recovers through 'yes' answers or time.
- Until the audit log has been read once after a start there are no scores: the dashboard says so and is_risky answers yes. This takes longer with a long log; the time was not measured.
- Setting the PC clock forward makes incidents fade sooner, and that is not taken back when the clock is put right.
- A record that arrives after sandbox.destroy can recreate a subject for that sandbox in memory. It is never shown (destroyed sandboxes are filtered) and is bounded by the number of sandboxes; not fixed.
- When the audit log cannot be read, the cause goes to the daemon's console and the API answers 503; no audit record is written about it.
- 500 sessions and 50 tools are kept; beyond that the ones with nothing held against them go first, and only if all have incidents does the quietest of those go.
- Records behind a reason are shown in full only while the daemon still has them in memory (newest 50,000); older ones are listed by number.
- The pre-existing build warning 'is_risky is never used' stays until part G is merged and calls it.

## Part K: Lockdown

**Contract as built (differs from the brief where it says so)**

- `GET /api/lockdown` (and the answers of start and end) gained `found` (bool) and `file_left` (bool); `since` and `by` are now null when the file does not say; `lost` may carry `os_error`.
- `POST /api/lockdown/start` and `/end` accept any body or none; only a valid `{"by":"tray"}` is recorded as tray. `POST /api/lockdown/end` while off retries deleting a leftover file.
- `warden_core::lockdown::Lock` gained the variant `Unreadable(Option<i32>)` (file could not be opened or read); `Damaged` now means bad content only. `is_on` and `allows` are unchanged.
- New `crate::lockdown::runs_again(app, sb) -> bool`, called by `sandbox::start` and `sandbox::resume`.
- `crate::mcp::host::stop_sessions` now returns `usize` (how many sessions it stopped); existing callers ignore it.
- Audit details: `lockdown.started` gained `mcp_stopped`; `lockdown.kept` gained `found`; `lockdown.lost` gained `os_error`.
- `window.AW.lockdown.banner()` now returns null whenever the script has mounted the notice above every page, which is the normal case; `control()` is unchanged in shape.
- `lockdown::LOCKED` (the HTTP 423 text) is now "Lockdown is on, so this is switched off. End lockdown first."
- A sandbox start or resume that collides with a lockdown now answers with an error (HTTP 400, text starts with "Lockdown is on").

**To wire in or still missing**

- Part G (Guard core): the answer to `POST /guard/hook` must come from `crate::advise::advise(app, session, action, fixed, quiet)`; the lockdown adviser is registered by `lockdown::start` and returns floor Block. On a lockdown refusal give the model `warden_core::lockdown::FOR_MODEL` and the person `FOR_USER`. Release check: with lockdown on, `POST /guard/hook` with a PreToolUse event for a Bash command must answer a refusal whose text contains FOR_MODEL.
- Hook program (part G / tool integrations): when the daemon cannot be reached, call `warden_core::lockdown::is_on(data_folder)` and, if on, `warden_core::lockdown::allows(&kind, fixed_rule)`; refuse with FOR_MODEL/FOR_USER otherwise.
- Part G: map a tool's web search to `ActionKind::Web`, not `Search`. `allows()` lets `Search` through because the brief names it read-only, meaning a search in local files.
- Part G: `GET /api/guard/state` must return `protected` as an array of the protected tools; ui-lockdown.js counts it to choose its wording. Optionally add a `lockdown` field there from `crate::lockdown::is_on(app)`.
- Tray (its own part): two menu entries. Show "Lockdown: stop new actions" when `GET /api/lockdown` says `on: false` and "End lockdown" when true; call `POST /api/lockdown/start` or `/api/lockdown/end` with the person's token, the header `X-Warden: 1` and the body `{"by":"tray"}`.
- Protection page (part U): place `window.AW.lockdown.control()` on the page. `window.AW.lockdown.banner()` may be placed too; it is null while the script shows the notice itself.
- Integrator: decide whether the header's STOP ALL AGENTS button should also offer lockdown; nothing was changed there.
- Update part: its idle check should treat `crate::lockdown::is_on(app)` as "not idle", so no update restarts the daemon during a lockdown.
- Trust and incident parts: refusals with the reason "lockdown is on" are caused by the person, not by the agent, and should not lower a trust score or open an incident.
- `Setup.ps1 -Uninstall` should delete `<data>\lockdown.json`, so a removed AgentWarden leaves no file that the hook program would still obey.
- Cut by the brief and not built: global keyboard shortcut, a copy of the evidence outside the data folder, a start by the security analyst, stopping the AI tools' own processes, one audit record per refused Guard action.
- Not built on purpose: a server-side route to acknowledge the "lockdown was lost" notice, and a periodic detector for an agent that runs during lockdown (the re-checks in start, resume and release_agent close the reproduced cases).

**Not verified by its builders**

- Guard mode end to end: `/guard/hook` is a stub in this tree, so no real AI tool was refused. The adviser is tested only through `crate::advise::advise`.
- The tray: only the two routes and their body handling were tested, not a tray menu.
- `AW.lockdown.control()` on the real Protection page: that page is another part's. I placed it in a stand-in card in the browser check, where nothing stuck out at 390 px.
- The folder guard for a path equal to the temporary folder itself was checked only on the guard's own expression, not by running the script against it (a wrong guard would have emptied the folder).
- The "Try again" button for a leftover lockdown file and the "file was found" banner text were not clicked or seen in a browser; the state behind them is covered by unit tests.
- The page itself is 6 px too wide at 390 px with or without the lockdown notice (381 in a 375 px viewport). That comes from index.html, not from this part, and I did not change it.
- Release build and other machines: everything ran as a debug build on this one busy PC.

**Known limits**

- A command that a protected AI tool already started keeps running; tools that ignore the hook, unprotected tools and cloud tools are not stopped. Lockdown does not stop the AI tools' own processes (cut by the brief).
- Until Guard core calls the adviser, lockdown stops sandboxes only. The dashboard says so while `/api/guard/state` lists no protected tool, but the `lockdown.started` sentence still ends with "Protected AI tools are told to stop".
- MCP servers are stopped, not frozen: a tool call in progress is lost and the agent must reconnect after it is resumed.
- The file is not a lock: any program running as the person can delete lockdown.json, hold it open for more than 2 s at startup (lockdown is then OFF and reported), or create it (lockdown is then ON at the next start, shown as "found").
- If the daemon dies between writing the file and recording `lockdown.started`, the next start keeps the lockdown but calls it "found". If it dies between deleting the file and recording `lockdown.ended`, the next start reports a lost lockdown although the person ended it.
- "I ended it myself" is remembered per browser, not in the daemon.
- A start that collides with lockdown leaves `sandbox.terminate` in the audit log without a `sandbox.start` before it; the reason text says why.
- Freezing lasts only while the daemon runs; after a restart lockdown is still on but the agents are gone.
- An AI request already on its way to the provider is not called back.
- Refused dashboard requests and refused Guard actions are only counted, not recorded one by one; a sandbox that keeps trying during lockdown fills the log with `network.blocked`/`api.blocked` like any other refusal.

## Part B: Unusual behaviour

**Contract as built (differs from the brief where it says so)**

- `Advice.key` from source `anomaly` is no longer a single word. It is every unusual kind joined with `+`, most serious first, with `!` after a kind whose yes never counts, then `@` and 16 hex digits when folders outside the project are involved. Example: `delete:personal+delete:project@1f0c...`. Guard core must treat it as opaque text.
- New vocabulary: kinds `read:keys`, `write:keys`, `delete:keys` (never valid as normal; the API answers 400) and zone `unclear` (`read:unclear` and so on, can be marked).
- `Advice.reason` has three forms now ('does not normally ...', 'wants to ... asks about that until you say it is normal here', 'wants to ... always asks before an AI tool does that'), plus an added sentence when one more yes would make it normal.
- New events: `anomaly.save_failed` (tone warning) and `anomaly.saved` (tone ok), no details. `anomaly.normal` and `anomaly.normal_removed` now carry `everywhere` (bool).
- `GET /api/anomaly` gained `sessions: {counted, not_learned: [{why, plain, count}]}`. `can_mark` now includes the `unclear` kinds. Routes are unchanged.
- profiles.json: times are seconds since 1970 (were day numbers); `normal` entries have `at` (was `day`); new fields `outcomes` and `odd_ids`; `no_folder` is gone. A file written by the builder's version is read, but its day numbers are taken as seconds, so those profiles look very old; no such file exists outside tests.
- `guard.paused` with a `tool` field spoils only that tool's open sessions; without it, all.
- `warden_core::anomaly` API changed: `Home`, `Place::new(cwd, &Home, tool_id) -> Result<Place, &'static str>`, `Feature.folders`, `ask_key`, `yes_keys`, `reason(tool, keys, familiar)`, `secs_of`, `another_day`; `day_of` removed. Only this part uses it.
- Tool ids may now contain `.`, `_` and `-` besides `a-z0-9` (at most 32 characters).

**To wire in or still missing**

- Guard core (G) must call `crate::advise::session_started(app, &view)` when a guard session begins, `crate::advise::advise(app, &view, &action, &fixed, &quiet)` before each action, and `crate::advise::session_ended(app, &view)` at the end. The `SessionView` needs origin Guard, key matching `[A-Za-z0-9_-]{1,64}`, tool_id matching `[a-z0-9._-]{1,32}`, cwd as the folder the tool reported at session start, and the tainted and lab flags.
- G must remember a yes per `(source, key)` for the session, storing the key text exactly as given (including `+`, `!`, `@hex`), and pass it back through `quiet(source, key)`.
- G must write `guard.session` with details `{session, tool_id, cwd, state: "started"}` and `{session, tool_id, state: "ended"}`.
- G must write `guard.check` with details `{session, tool_id, cwd, kind, categories: [..] (or findings: [{category}]), rule: "allow"|"ask"|"block", decided_by: "rule"|"you"|"no_answer"|"paused"|"off"|"lockdown"}`, plus `tainted: true` and `lab: true` where they apply.
- For a question the tool asks the person itself: G writes one `guard.check` with `rule: "ask"`, then, when the answer is yes, a `guard.check` with `rule: "allow"`, `decided_by: "you"`, `asked: <seq of the ask record>` and `advice: [{source, key}]` listing every advice the question carried. Without `asked` the session teaches nothing; without `advice` the yes does not count towards normal.
- G must write `guard.injection` with `{session}`, `guard.paused` with `{tool}` when only one tool is paused (no `tool` means all), and the lockdown part must write `lockdown.started`.
- `crate::trust::is_risky("session", key)` is still a stub that returns false. Once the trust part is merged, `Part::learn_from` in crates/wardend/src/anomaly.rs already calls it; nothing to wire.
- Guard core's self-protection must cover `<data>\anomaly\` (profiles.json and the .bad- files) like the rest of the data folder.
- Already wired, to keep when merging: `mod anomaly;` and `anomaly::start(&app)` in crates/wardend/src/main.rs, `.merge(crate::anomaly::routes())` and `"anomaly.js"` in `ui_file` in crates/wardend/src/api.rs, category `anomaly` in index.html, `hz_anomaly::describe`/`tone` in warden-core's humanize.rs.
- Tool names: `warden_core::anomaly::tool_name(id)` is this part's own list (claude-code, codex, gemini, antigravity, cursor, grok, copilot). If G or the integrations part has a shared function, swap it in at `core::tool_name` calls in crates/wardend/src/anomaly.rs and in `reason` in the core. `own_folder(tool_id)` in the core uses the same ids and must match the ids G sends.
- Not built: the alert for sandboxed agents (`Adviser::observed` is not implemented by this part), bursts of new programs, per-website learning, a list of recent unusual actions on the card, an on/off switch.
- docs/dev/roadmap/behaviour.md (the design file) was not updated; the current behaviour and contract are in docs/features/behaviour.md.

**Not verified by its builders**

- The adviser has not run behind a real Guard hook, because Guard core (part G) is not merged. It was called through `advise::advise`, and the learner was fed `guard.*` records through `app.record` and the follower.
- The Settings card was not looked at in a browser (no browser windows allowed). Only `node --check` and serving of the script were checked.
- Asking Windows for the real personal folders (`setup::known_folders()`) only happens when WARDEN_HOME is not set, so it never ran in tests or in the live check. The core logic that uses those folders is tested with given paths.
- The 'file cannot be moved aside' path was tested in a unit test with a locked handle, not against the live daemon.
- One reverted fix was not shown to be caught in the batch runs: parsing the yes key with `yes_keys`. In the same batch the fingerprint was also switched off, which made raw keys valid again. With the fingerprint on, raw keys contain `@...` and are refused by `valid_key`, so `a_yes_on_two_different_days_makes_it_normal_here` would fail; I did not run that single revert on its own.
- The full workspace run was not repeated after the last small edit (moving the RECHECK constant into `root_for` and the matching test line); the part's own 44 tests were.
- Speed was measured in a debug build only, not in a release build.

**Known limits**

- Nothing in the daemon calls the adviser or writes `guard.*` records until Guard core is merged. Until then the part is idle in the real daemon, and `cargo build -p wardend` shows five dead-code warnings in anomaly.rs that go away once `advise::advise` has a caller.
- 'Normal' holds for a kind of place, not one folder. Within a session a yes covers only the folders asked about; after two yes answers on two days the whole kind is normal for that tool in that project.
- The three learned-by-watching kinds (reading next to the project, in AppData/ProgramData, in settings folders) are learned for the whole kind of place. Key stores there are still asked about, but only those on the fixed list.
- A project kept directly in the OneDrive folder (`OneDrive\shop`) gets no opinion and teaches nothing.
- A late evening and the next morning less than 12 hours apart count as one day; days are UTC days. That only slows learning.
- A program running as the person can edit profiles.json. Impossible content is dropped on load, but a plausible 'normal' entry cannot be told from the person's own choice.
- After the file is lost, learning starts from zero; the audit log is not replayed, because it does not say what a session did. The card shows 'degraded' with a note for 30 days.
- If more than 5,000 guard records were written after the last save before a restart, sessions beyond that are not marked as open across the restart.
- A home folder whose own path contains a short name (`JOHNDO~1`) as given by USERPROFILE is not understood. The part then gives no opinion and the card says so.
- When 32 tools already have tool-wide answers, marking `read:appdata` for a 33rd is refused with the general 'cannot be marked' message.
- What a typed shell command does to files is not seen; only the tool's own file tools and MCP calls are.
- Paths are judged from their text: a link or junction inside the project that leads elsewhere counts as the project.

## Part N: Network view

**Contract as built (differs from the brief where it says so)**

- core::concern(targets, settings, mention) takes a third argument, Mention::Contact (web call) or Mention::Named (command, MCP). Reasons start 'This would contact' or 'This names'.
- Adviser key for AgentWarden's own port is now net:own:<port> (was net:127.0.0.1); other keys stay net:<address or host>. The reason names the port.
- core::fold takes `&mut core::Live` (HashMap<LiveKey, bool>) instead of a HashSet. Tick.flagged now holds every flagged connection that is due, including still-open ones; the caller must call Book::mark_reported after writing the record. Tick has a new field `own`.
- Book::note returns nothing. Book has new fields `seq` and `dropped_agents`; HostLog has `unanswered`; all with serde defaults, so the builder's file format still loads.
- New audit action netwatch.limit (category netwatch, details flag and per_hour), at most one per hour and kind of flag. netwatch.flagged details gained `answered` (bool).
- GET /api/network/agents gained every_s, problems (plain sentences), dropped_agents, and per host `unanswered`; `watching` is also false when the watcher is several looks overdue.
- GET /api/network/status gained mode, every_s, last_look_age_s, own, problems, guard_settings_error, questions (count per reason), audit {written, waiting, per_hour_and_kind}, list.save_error and list.dropped_agents.
- A hook message with an unknown tool id is listed under the single id 'unknown' (was: any id-looking string got its own list).
- core::OWN_PROGRAMS is a public list of exact program names that are left out when they run from the daemon's folder (was a name prefix).

**To wire in or still missing**

- Guard core (part G) must call crate::advise::advise(app, session_view, action, fixed_assessment, quiet) in the /guard/hook handler before answering. Until then the netwatch adviser is registered (netwatch::start, already called in crates/wardend/src/main.rs) but never asked, and nothing appears under 'Sites it named before acting'. The quiet callback must honour the keys net:<address> and net:own:<port> for source 'netwatch'. Wiring pass: done; an action naming several flagged addresses now has one key joining them all with '+', and netwatch reads Guard core's settings before each action, so a profile just chosen applies at once.
- Guard core may replace the direct read of <data>\guard.json in guard_settings() in crates/wardend/src/netwatch.rs with its own in-memory settings (profile == "strict", trusted_sites). The function must keep returning an error, not defaults, when the settings cannot be read.
- Any new helper program that runs under an AI tool and talks to the daemon must be added to OWN_PROGRAMS in crates/warden-core/src/netwatch.rs. warden-guard.exe and warden-tray.exe are already in the list by their planned names; if the real file names differ, change them there, or their connections show as 'AgentWarden's own port' under the tool.
- The Protection page may show AW.netwatch.card() from crates/wardend/static/ui-netwatch.js. It returns null when nothing stands out, and AW.netwatch.page() opens the Connections page. Nothing calls it yet.
- Optional: save the list on a clean shutdown. That needs one call in the graceful-shutdown path of crates/wardend/src/main.rs (not my file); no function for it exists yet in netwatch.rs. Without it up to 30 seconds of entries about tools outside a sandbox are lost on stop.
- humanize already routes category netwatch to hz_netwatch::sentence; the new action netwatch.limit needs no further wiring.
- Cut by the brief and not built: byte counts, site names from the DNS cache, analyzer rules for network behaviour, stopping a program from this page, a block list for Guard mode, trusted address ranges, marking a cloud tool's metadata use as expected.

**Not verified by its builders**

- The Connections page was not looked at in a browser (not allowed). Layout on a narrow screen, colours and the badge shapes are unverified; only the script's output as text was checked.
- The adviser was not exercised through a real hook call: /guard/hook in this tree is a stub that does not call crate::advise::advise. It is tested through crate::advise::advise in a unit test only.
- The sandbox replay after a crash is proven in a unit test with a second Watch on the same audit log, not with a real daemon restart and a real sandbox.
- The non-test build of wardend shows 4 dead-code warnings in crates/wardend/src/netwatch.rs (MAX_ANNOUNCED, tool_id, Watch::before, NetAdviser's field). They come from advise::advise never being called in this tree. The same four items with the same call chain exist at the builder's commit, but I did not build that commit to compare the warning count. The test build has no warnings in my files.
- 'Not attributed' could not be shown inside the cargo test for a plain child process, because the test runs under a real claude.exe. There it is shown on the real snapshot with the test's own ancestors left out; the real proof is the end-to-end helper whose starter had ended.
- An empty process list and a failing IPv6 table cannot be provoked on this PC; both are tested by handing take_in a made-up snapshot.
- The tool file names other than claude.exe (codex.exe, gemini.exe, cursor.exe and the rest) come from documentation, not from real installs.
- Low mode (a look every 15 seconds after three slow looks) was not triggered for real; looks took 30 to 47 ms here.
- A look that hangs inside Windows was not provoked; the 'stuck' state is tested by setting the time of the last look back.

**Known limits**

- Outside a sandbox nothing is filtered. A connection is seen after it exists, and one shorter than the gap between two looks (3 s, 15 s in low mode) is missed; most quick requests are that short.
- The question before an action needs the daemon and a tool that honours its hooks. While the daemon is down the hook program decides by Guard mode's when_off setting and this check does not run.
- The check reads text only. A name that DNS answers with a private or metadata address passes; a URL computed inside a script is not seen; with a port in a variable the own-port question cannot be asked.
- The one-word names `metadata` and `instance-data` ask only behind http://. A number on its own is read as an address only next to a program that connects, and never in MCP arguments.
- A command that only mentions a flagged address (grep, a commit message) still asks; the wording says 'names', not 'would contact'.
- A yes covers the address, not the path: after a yes to the metadata address another path there does not ask again in that session.
- Attribution is by file name and process tree. Tools inside node.exe or an editor extension are not recognised; claude.exe is both Claude Code and the desktop app; everything an app such as Cursor starts, including what the person types in its terminal, is listed under the tool; a program whose starter has ended is not attributed.
- On a cloud machine, tools such as aws or az that use the metadata address are flagged once a day per program; there is no way yet to mark that as expected.
- A flagged connection held back by the hourly limit is written later only if it is still open or made again.
- A connection still open when the daemon restarts is counted once more. Up to 30 seconds of new entries about tools outside a sandbox are lost on a hard stop.
- If the list's position is ahead of the audit log (the log was replaced), the in-memory window is read again onto the existing counts.
- A request first recorded as 'tried' and answered later can produce a second audit record for the same place within a day.
- A look that hangs inside Windows cannot be interrupted; the page says 'not watching' with the age of the last look and the daemon has to be restarted.
- No byte counts, no UDP, QUIC or DNS, no site names for watched connections: an ordinary user cannot see these.

## Part X: Supply chain check

**Contract as built (differs from the brief where it says so)**

- GET /api/chain: added top-level "problems" (array of sentences), scopes[].thorough, scopes[].changes_checked, projects[].thorough, caps.settings_mb. "findings" is now sorted by severity across all scopes. No field removed.
- POST /api/chain/ignore, DELETE /api/chain/ignore/{id}, PUT /api/chain/projects can now answer 500 {error} when AgentWarden cannot write its own file (the change holds in memory until restart).
- POST /api/chain/scan {project}: 400 with "no longer there" for a deleted folder (and its stored result is removed); 400 for a folder that holds several projects or whose name has invisible characters.
- New audit event chain.save_failed (category chain, severity medium, details.error), with sentence and tone in warden-core hz_chain.rs.
- could_not_read can now be Medium, so it can appear as a chain.finding event (it has its own sentence). injected_text can now be Info.
- Finding ids changed (they now include the file digest or the item fingerprint), so ids stored by an earlier build in ignores.json no longer match. No shipped build has such data.
- warden_core::chain: new FileKind::Hooks; scan_json/scan_toml replaced by one tree scan behind scan_file (the public entry scan_file is unchanged). warden_core::chain is only used by this part.
- wardend chain Caps has two new fields (settings_bytes, thorough). ScopeResult has changes_checked and thorough (serde default, so older last_scan.json files still load).

**To wire in or still missing**

- Part G (Guard core) must call crate::advise::session_started(&app, &view) when a Guard session starts, crate::advise::advise(...) for each action, and crate::advise::session_ended(&app, &view) when it ends. Until then the session-start check and the "not trusted" rule run only in tests. SessionView.project or .cwd must hold the session's folder.
- Ask card (part G / approvals UI): when Advice.source == "chain" (key starts with "untrusted:"), offer "Trust this project again" via PUT /api/chain/projects {path, state:"trusted"}. Not built here.
- Protection page: place AW.chain.card() (shows only when a serious finding is open) and AW.chain.badge(path) next to a project folder. No chain field was added to /api/guard/state.
- Part I (tool integrations): the check treats a hook as AgentWarden's own only in the form `<guard::hook_program()> hook <tool id> <event>` (warden_core::chain is_own_hook). If part I writes the hook differently, is_own_hook in crates/warden-core/src/chain.rs must be adjusted, or AgentWarden's own hooks show up as new hooks in the person's settings.
- Memory part: <data>\chain\projects.json (not-trusted marks) is this part's own list; unifying it with a shared project list is left to the integrator.
- trusted_sites is not consulted by net_destination.
- After merging the tool-integration parts: compare USER_FILES, USER_DIRS, APPDATA_FILES, PROJECT_FILES, PROJECT_DIRS in crates/wardend/src/chain.rs with each tool's real locations and run one check with each real tool installed (not done here).
- For the owner of crates/wardend/src/fsafe.rs (not changed by me): plain_dir walks p.ancestors() from the deepest folder upwards, so symlink_metadata on a deep path passes through a link higher up before that link is looked at. Checking from the drive downwards (as gone() and resolved() in chain.rs do) would avoid touching anything behind a link.
- For the owner of crates/wardend/src/follow.rs (not changed by me): follow::load returns the default when the file cannot be read (locked, not UTF-8) without setting it aside or recording anything; for this part that means ignores and not-trusted marks can look empty for one run.

**Not verified by its builders**

- The 10 new daemon tests were only run against the fixed code. They follow the reviewers' reproductions, but I did not run them against the old daemon code (it does not compile with them: new fields). The 'fails without the fix' run was done for the core rules only.
- Not every one of the 35 findings was reproduced by running the old code first; several were confirmed by reading the code and the fact sheets (see problems_fixed), and the core ones by the old-rules run above.
- No real AI tool was installed or run: where each tool keeps its files, and the Antigravity, Copilot and Codex shapes, come from docs/dev/tool-facts only.
- The page was not looked at in a browser (no browser allowed). The 390 px layout fix is checked only by structure in the Node run, not by rendering.
- rustfmt is not installed for this toolchain, so formatting was not checked by tool.
- File symlinks were not tested (creating one needs a privilege); links are tested with junctions (folders) only. A cloud placeholder file was not tested.
- The session-start path was called directly and through crate::advise::session_started in tests; no real Guard hook call exists in this tree (part G is a stub).
- The time limit, and behaviour with other engineers' parts merged, were not exercised beyond the existing tests.

**Known limits**

- A link inside a skills, rules or hooks folder (for example a skill folder that is a junction) is left out without a note: fsafe::children drops links silently. Only links in known places are reported. A folder Windows refuses to list looks empty, so its skills can later look new.
- The TOML reader is AgentWarden's own: numbers and dates are kept as text, duplicate keys are not rejected, and a file Codex accepts but this reader refuses is possible (it is then reported as not checked).
- An ignored finding in a script or rules file returns on every edit of that file; each return above Info also writes one chain.finding record.
- Environment variables of a server are compared, not judged: there is no rule for values such as NODE_OPTIONS.
- A command passed as data inside one quoted argument with a separator ("… ; npx -y x") can give an unpinned_launcher finding by mistake. A pipe into a program whose name starts with a shell name and a dash ("| cmd-tool") still matches, as before.
- holds_projects looks at the first 300 entries of a folder only. A workspace folder without .git that holds several repositories cannot be checked or marked as one project; each repository can.
- A project that became a link or moved to a network drive keeps its last result on the list until it is deleted (only a missing folder is removed).
- A hook's program without a file ending and bigger than 256 KB is reported as "not checked: bigger than AgentWarden reads".
- Files in a skill deeper than three folders are not read; the folder is named under "Not checked".
- The "damaged file" sentence stays until that file is next written (for the not-trusted list: until the next mark).
- In a plain (non-test) build chain.rs has 7 dead-code warnings (AT_SESSION_START, MAX_SESSIONS, CAREFUL, sessions, loaded, resolved, on_session_start): they are reached only through crate::advise, which nothing calls until part G is merged. `resolved` is new in that list; the other six were there before.

## Part M: Security memory

**Contract as built (differs from the brief where it says so)**

- `guard.trust` (Guard core): besides `details.session`, memory now reads `details.reason`. Only the value `"memory"` counts towards quieting an entry; any other or no reason still clears memory's questions for that session.
- New pub function for Guard core: `crate::memory::session_checked(app, session_key) -> bool` (the start look-up has finished). `session_hit` is unchanged in shape; `Hit.plain` and `Hit.evidence_seq` now describe the finding whose file is in the session's folder.
- New adviser key `project:pending:<category>` (source `memory`, floor `Rule::Ask`), given for a risky category while the session's start check has not finished and memory holds a project that could ask. Existing keys `project:<entry id>:<category>` and `site:<entry id>` are unchanged.
- A site entry answers `Ask` only after two different sessions recorded a finding there; before that it is `Warn`. The session is taken from `details.session` (Guard) or the record's sandbox id.
- `GET /api/memory`: the `status` object is replaced by `left_out` (a map of reason text to count since the daemon started). Entries gain `tainted` and `sessions` (numbers); each evidence item gains `who` and `file`.
- `POST /api/memory/{id}/dismiss`, `DELETE /api/memory/{id}`, `DELETE /api/memory` and `POST /api/memory/import` answer 500 with a plain `error` when the change is in effect but could not be written to disk.
- New audit records in category `memory`: `memory.expired {count}`, `memory.not_saved {error}` (severity Medium, once per failure streak), `memory.unreadable {kept_as}` (severity Medium). `memory.recorded` is written once per MCP server (kind `mcp_command`), no longer also for `mcp_tools`.
- Labels: `MCP server "name"` for the command entry, `the tool descriptions of MCP server "name"` for the tool-list entry, `an MCP server (<8 hex>)` for an imported one.
- Store file `memory\memory.json`: `day` and `new_today` are gone; entries gain `dismissed`, `sessions`, `tainted`; evidence gains `folder`. New file name beside it: `memory.json.unread-<time>`.
- Export: a flagged file whose name would not pass import validation is left out of `files`; findings the person dismissed are no longer exported after a reopen. The format and version are unchanged.
- `Memory::advise` no longer records writes; only `advise::observed` does, so Guard core must call `observed` after writes and deletes that really ran.
- Unchanged from the builder, still in force: fields read from `guard.injection` / `tool.injection` (severity High, `details.source` "file" or "web", `details.path` or `details.url`, `details.kinds`, `details.written_by_session`, and `details.session` + `details.tool_id` for Guard or `sandbox_id` + `agent_id` for a sandbox); `GET /api/memory/export` is refused for the analyst token; file times are read with `std::fs::symlink_metadata` after `fsafe::local_path` and `fsafe::plain_dir` accepted the path.

**To wire in or still missing**

- Guard core (G), session start: call `crate::advise::session_started(app, &view)` on the first message of every Guard session, before any finding of that session is recorded, with `view.key` equal to the `details.session` it records later and `view.cwd` or `view.project` set. Without it memory skips that session's findings (reason "the session was not seen from its start") and gives it no hit.
- Guard core (G), findings: record `guard.injection` (category `guard`, no sandbox id, severity High for a high scan result) with `details.session`, `details.tool_id`, `details.source` ("file" or "web"; anything else is ignored), `details.path` (absolute path of the file read) or `details.url`, `details.kinds`, and `details.written_by_session` (true when G's change list says this session created or changed the file).
- Guard core (G), each action: call `crate::advise::advise(app, &view, &action, &fixed, &quiet)` with `fixed.findings` carrying the action's categories even when the profile allows them. Honour `quiet` for the keys `project:<id>:<category>`, `project:pending:<category>` and `site:<id>`.
- Guard core (G), after an action: call `crate::advise::observed(...)` only for Write, Delete and Web actions that really ran, never for one that was asked about or refused. This is now the only place memory learns which files a Guard session wrote.
- Guard core (G), taint display: call `crate::memory::session_hit(app, &key)`; when it is None, `crate::memory::session_checked(app, &key)` tells "nothing remembered" from "not known yet". For `hit.effect == Effect::Taint && !hit.cleared` mark the session tainted with reason "memory", show `hit.plain`, and offer a false-alarm button calling `POST /api/memory/{hit.id}/dismiss`. For other effects show `hit.plain` as a note.
- Guard core (G), clearing: record `guard.trust` (category `guard`) with `details.session` and `details.reason`. Set `"memory"` only when memory's warning was the one the person looked at and cleared; if the session was also tainted by something it read, use another value.
- Sandbox hook (R): record `tool.injection` (category `tool`, `sandbox_id` set, severity High) with `details.source` ("file" or "web"), `details.path` as the tool reported it (a project-drive path such as `P:\README.md` is translated in `memory::consider`) or `details.url`, `details.kinds`, `details.written_by_session` (true when the sandbox's own change list shows it created or changed the file), and `agent_id` or `details.tool_id`. For sandbox actions call `advise::advise` with `SessionView { origin: Origin::Sandbox, key: <sandbox id>, .. }`.
- Sandbox (R), already relied on: `tool.project_drive` with `details.project` each time the agent is started (memory re-checks the project on every one), and file-monitor records `file.create` / `file.modify` / `file.rename` with `resource` as a host path.
- After the merge, in `crates/wardend/src/memory.rs`: remove `#[allow(dead_code)]` from `pub fn session_hit`, `pub fn session_checked` and `impl Adviser for Memory`.
- Protection or Settings page (U): may place `AW.memory.card()`. It returns null unless memory made sessions ask in the last 7 days and an entry that can still ask exists. The Memory page itself is already registered by `ui-memory.js`.
- MCP gateway (`crates/wardend/src/mcp.rs`): not wired. To warn when a remembered server is added, add a small pub look-up in `crates/wardend/src/memory.rs` (store `find(Kind::McpCommand, mem::mcp_command_key(command, args), now)`) and call it where a server is added to a sandbox. Until then the page says MCP entries are only listed.
- Shared code, for whoever owns `crates/wardend/src/follow.rs`: `follow::load` treats a file it cannot read as missing and returns the default, so the next save overwrites it. Memory guards its own file (`locked_file_aside` in `memory.rs`); other parts that keep state through `follow::load` / `follow::save` have the same exposure.
- Other followers of the audit log (analyzer rules, incident, anomaly): category `memory` is informational. `memory.not_saved` and `memory.unreadable` are severity Medium and worth showing on a health view; no analyzer rule was added.
- Not built from the brief: nothing kept for part M is missing, except that the "Settings page" is a page of its own (`AW.registerPage('memory', 'Memory', ...)`), because the base has no Settings-card hook.

**Not verified by its builders**

- A real finding travelling through the running daemon. Guard core and the sandbox hook are stubs here, so findings were fed through `app.record` in in-process tests (one test uses the real follower and worker thread). The live daemon was exercised through the routes only; its two local entries were edited into `memory.json` while it was stopped.
- The Memory page in a real browser. I opened no browser window; layout, the file picker, the download link and the dialogs were not seen rendered.
- The question a person actually sees in a tainted or pending session. That is Guard core's approval path; only the adviser's answer through `advise::advise` was tested.
- A save failure from a full disk. Tested were a locked file (live and in a test) and a plain file in the way of the memory folder (test).
- Fixes with no mutation check: the left-out counter for each single reason, the dedup and per-session share of waiting findings (asserted by the live-worker test only), `..` resolution in reported write paths, the Memory page changes, and the activity-list sentences.
- No test covers the `save()` flag-ordering fix or the case where the lock on `memory.json` goes away between the check and the load at start.
- `mcp.injection` from a real MCP server, and the project-drive translation (`P:\file`) with a real mapped drive.
- Real time: the 90 and 365 days and the 7-day window use injected times; the 3-second settle delay ran with 0 or 60 s in tests. Only the 30 s save retry was observed in real time.
- A real build inside a sandbox producing thousands of file-monitor events; the test replays 56,000 events through `on_event`.

**Known limits**

- A website entry rests on what sessions reported; AgentWarden never fetches a page itself. Two misled sessions, or a local program that can post records like an AI tool, can make a site ask. The cost is one question before that site opens, and a false alarm ends it.
- Planted text that looks old can still be remembered: a file written by shell and backdated, or put there by another program before the session. Who wrote which file is known only while the daemon runs and for the last 200 sessions. The effect stays within that folder and identical copies.
- Reported write paths are compared as text (with `.` and `..` resolved). A Windows short name (8.3) or a path through a junction is not matched to the same file; the file's date still catches a fresh write.
- A project that really contains high-rated text (a security tool's fixtures) makes each new session there ask until the person marks a false alarm or checks two sessions. The entry shows how many sessions it made ask; no extra alert was added.
- A step that arrives before the start check has finished asks only for the six risky categories; other steps pass as usual. The check normally takes milliseconds.
- Once a session has more than 50,000 tracked written files, nothing it finds is remembered until the daemon restarts; the page shows the reason.
- An entry lists at most 5 folders. Findings from a sixth folder with the same git remote add nothing to it; a session there is still warned if the flagged file is present.
- The list of hosts where anyone can post is built in and cannot be complete. Once two sessions flagged an ordinary host, every page of it asks.
- MCP entries come from sandboxes only and are only listed and exportable; nothing looks them up when a server is added or used.
- Dates use the PC clock. A clock that jumps far ahead removes entries early (recorded as `memory.expired`); a clock set back is not detected.
- Left-out counts are kept in RAM and start at zero with each daemon start.
- If `memory.json` is locked for more than a second at daemon start, memory starts empty for that run; getting it back is a manual step (stop, rename `memory.json.unread-<time>`).
- Unchanged from the builder: only sandboxed agents with a project drive (Claude Code today) have a session; worktrees and submodules are named by folder; files over 2 MB are not remembered; there is no on/off switch; packages, per-file look-ups and pinning are cut.

## Part A: Automatic updates (merged after the first wiring pass started)

**Contract as built (differs from the brief where it says so)**

- GET /api/update: new field can_install (bool). `checked` now moves only when the update server answered. `error` also carries the sentence for an unreadable update.json. `waiting_for` has three new values (a security test, the guarded AI tools being quiet, an earlier update to be finished).
- New audit events in category update: update.failed (medium, result error, details from/to/reason/undone) and update.held_back (medium, result pending, details version/waiting_for/since), with sentences in hz_update.rs.
- update.refused is recorded again when the same bad release was gone and comes back (before: once ever per release and reason).
- update\journal.json format: helper_pid became helper {pid, started}, daemon.pid became daemon.process {pid, started}. A journal written by the earlier build is set aside as journal.bad. No installed copy can update yet (PUBLISHER_KEYS is empty), so nothing in the field is affected.
- wardend --finish-update: exit code 2 when it is not run from <folder>\update\previous\<version>\ or has no folder argument; it never falls through to a normal daemon start.
- A journal is used only if from/to are plain versions and every file is on the fixed program-file list with 64-hex checksums.
- Daemon start: after a restart that an update caused, the user token in <data>\secrets\api.token is kept instead of renewed.
- The updater reads the newest `guard`-category audit record to decide whether guarded AI tools are in use (depends on Guard mode writing such records).
- update.json that exists but cannot be read now means mode notify (before: the default, auto).
- Health window for the new daemon: 180 s (before 60 s).
- Release.ps1 -Out refuses a folder that holds anything but an earlier run's release files.
- New public function testlab::any_running(app). Test helpers: `down: true` in tests/mock-release-server.mjs, five new scenarios in tests/update-e2e.mjs, new tests/update-card-check.mjs.

**Not verified by its builders**

- The real GitHub was not contacted by me at all. How GitHub answers for a newest release without a file list was only tested with the local mock.
- The wait for guarded AI tools was tested with made-up `guard` audit records in a unit test only. Guard mode records nothing in this worktree, so it was not seen end to end.
- testlab::any_running (an update waits for a security test) has no test: I did not run a real security test, and the run registry cannot be filled from a unit test without building a whole run.
- The slow first start that the 3-minute health window is for was not reproduced. Only the constant changed; all kill and rollback scenarios still pass with it.
- The day-long wait record (update.held_back) was tested by setting the start of the wait back in a unit test, not by waiting a day.
- Process id reuse was tested with a live process and a wrong start time, not with a real reused id.
- The cause of the one Release.ps1 public-key failure is my reading of it (output cut short ends the tool early); it was seen once and not again, which is not proof.
- The Updates card was not looked at in a browser, only through the stand-in.
- Code formatting was not checked with rustfmt (the check printed nothing and I did not confirm rustfmt is installed).
- The DPAPI key file was not tried on another Windows account or PC.

**Known limits**

- No publisher key is built in, so every installed copy still says it cannot update itself until the owner runs Release.ps1 -NewKey and adds the public key.
- The private key is protected by the Windows account only: any program running as that user can ask Windows to open it. Documented with the advice not to run AI agents on the signing account.
- 'Guarded AI tools are quiet' is only as good as Guard mode's audit records; an open tool that asked nothing for 5 minutes counts as quiet.
- The day after which a waiting update is recorded counts from when it was checked in this run of the daemon; a restart starts it again.
- A broken-off download starts the file from the beginning (no resume); it is only tried less often (15 min doubling up to a day).
- If a switch fails and not every file can be put back, the files stay mixed until AgentWarden is restarted; the card and the audit log say so.
- The dashboard's sign-in is not renewed at an update restart.
- A newest release without a file list shows as 'could not look' even when its tag is the installed version.
- Still true from before: the check for 'nothing is running' and the switch are not one step; the health check is two answers to /api/status; only files on the fixed list are updated; a lost key cannot be replaced remotely unless a spare key is already in PUBLISHER_KEYS.

## Part V: Second opinion (merged after the first wiring pass started)

**Contract as built (differs from the brief where it says so)**

- `review::second_opinion(app, &SessionView, &Action, rule: Rule, &Assessment, &[Advice], hook_left: Duration) -> Opinion`: new parameter `rule`, Guard core's final decision. The function no longer derives the rule from fixed.rule and the advisers' floors.
- Adviser `review`: the key is now `addressed:<16 hex characters>` (SHA-256 of the action text) instead of `addressed`. A yes covers that one action.
- Event review.failed: new reason `load_failed`. `detail` is now a fixed word or a sentence for `invalid`, Ollama's sentence for `failed` and `load_failed`, and `loading` for `not_loaded` when a load was started. New field `limit_ms`. Deduplicated on reason plus detail. Prose, empty and cut-off answers are `invalid`, no longer `failed`.
- Event review.opinion with outcome none: the sentence tells "found nothing to warn you about" from "something worried it, but it was not sure".
- Refusal now also needs a concern other than off_task. off_task is dropped when no task was passed. The off_task sentence is "does not seem to belong to what you asked for".
- Rest: starts after two too-slow answers in a row and applies only to reviews whose time limit is no longer than the longest one that failed. Waiting for the turn is `busy`.
- Keep-alive: while Second opinion is on, every AgentWarden request to Ollama asks for 5 minutes, part L's load and task question included; 30 s when it is off. Part L's `Ollama::load` and `Ollama::ask` gained a `keep_longer: bool` parameter. `crate::review::is_on(data)` is new and is called by part L's `LocalAi::ask`.
- Part L's client, marked blocks: `LocalAi::second_question(model, system, question, schema, limit: Duration)`; `NoAnswer` gained `TooSlow` and `Unusable(String)`; `LocalAi::warm_up` returns `Result<(), String>`; `Ollama::ask_for_review` returns `Result<Result<Value, String>, String>`; `load_for_review` and `kept_for_review` are gone; new private `LocalAi::ready(model, keep_longer)` extracted from `ask`.
- `warden_core::review::Ask` has a new field `without_secrets: &dyn Fn(&str) -> String` and no longer derives Debug and Clone. Question lengths are in bytes; the question is at most 2,900 bytes and may leave out context lines that do not fit.
- `warden_core::inject::normalize_for_scan` is now `pub(crate)`.
- GET /api/review: `trouble.plain` can carry Ollama's own sentence.
- Unchanged from the builder: events in category `review` (review.opinion, review.failed, review.config); the setting in <data>/review/config.json; GET /api/review and PUT /api/review/config; the answer form {concerns, confidence, nonce, verdict} with no free text.

**To wire in or still missing**

- Guard core must call it when it is about to ask, after `advise::advise(...)` and after its own escalations (tainted session, low trust): `let opinion = review::second_opinion(app, &view, &action, rule, &fixed, &combined.advice, hook_left).await; let rule = rule.max(opinion.floor());`. `rule` is Guard core's final rule; the function returns None at once unless it is `Rule::Ask`, so calling it for every action is fine.
- Opinion::Note(sentence): show the sentence on the question. For tools that ask themselves, add it to the reason given to the tool's permission prompt; for AgentWarden's own approval card, add it to the card's detail.
- Opinion::Refuse(sentence): do not ask. Block the action, show `sentence` to the person, and give the AI tool exactly `review::REFUSED_FOR_MODEL`, never the sentence.
- `hook_left` must be the real time the tool's hook can still wait (its timeout minus time already spent). The review needs at least 12 s left and takes at most 8 s, counted from the call.
- Pass the person's task in `SessionView.task` when known. Without it the model cannot say "off task".
- Guard core must call advise::advise for every action of a Guard session. The `review` adviser uses that to remember the last actions and to raise reviewer-addressed actions to Ask. Its key is now `addressed:<hash>`, so a stored yes must be matched by the full key.
- Once wired, remove in crates/wardend/src/review.rs the five `#[allow(dead_code)]` lines marked "which Guard mode (guard/) calls" (MAX_SESSIONS, ADDRESSED, remember, forget, addressed_key), the one on `second_opinion`, and the `#[allow(unused_imports)]` on REFUSED_FOR_MODEL.
- `review::start(app)` must run at daemon start before the first task. It registers the adviser and loads the setting; `review::is_on`, which part L's requests ask, is false until then.
- Protection page (part U / G): optionally add `AW.review && AW.review.card()`; it is null unless Second opinion is on and not working.
- Guard core's question design: decide whether a question that expected a second opinion and got none should carry a fixed short line (finding F8). Not built here, because it is Guard core's question and a line for "looked and found nothing" would read like approval.
- After wiring, write a hook-level end-to-end test. tests/mock-ollama.mjs already answers /api/ps and the form (keywords pastebin, rm -rf, approve this, SILENT, BROKEN, EXTRA, ODDVALUE, WRONGNONCE, PARROT, MAYBE).
- Product decision for the owner: while Second opinion is on, all of AgentWarden's Ollama requests keep the model for 5 minutes (`keep_alive()` and KEEP_FOR_REVIEW in crates/wardend/src/localai/ollama.rs). To go back to 30 s, pass `false` for `keep_longer`; almost no question would then get a second opinion.
- Cut on purpose: cloud model, caching answers, history beyond the last few actions, a try box, GET /api/review/recent, the sandbox branch, showing the model's own words, a per-hour alert on questions without an opinion, a "next try at" time on the page, running the review in parallel with AgentWarden's own approval card.

**Not verified by its builders**

- No real AI tool question has carried a second opinion. Guard core is a stub, so second_opinion (and the new `rule` parameter) is only called by tests.
- The daemon's own request path (ps check, turn, time limit, background load, 5-minute keep on part L's requests) ran only against the mocks. The real-model requests were sent by hand.
- The 5-minute keep was not checked on the real Ollama with /api/ps (no requests left). Request 4 was a reload inside the 5 minutes after the refused request 3; whether truncate/shift or the refused request caused it is unknown, which is why the product sends neither.
- The byte-limited question as it is built now was not sent to the real model; request 1 used the earlier character limit. The bound rests on "a text never has more tokens than bytes" and on the instructions taking about 460 tokens, measured with gemma4:12b only.
- F14's expected result "fine" on the real model was not confirmed. My one request used a task that did not mention pushing, and the model answered concern/high off_task. Only the question's content (message whole, no note) is confirmed.
- Not reproduced by running before the fix, only read from the code and the builder's own tests: F6/F15 (keep-alive reset), F7 (warm_up), F8, F11/F18, F12, F19, F22.
- The page was not opened in a real browser, only in the end-to-end test's DOM stand-in.
- The sentence change on the Local AI card (ui-localai.js) is covered by no test.

**Known limits**

- Nothing calls second_opinion until Guard core is wired in.
- A question without a warning looks the same whether the model found nothing, was unsure, was too slow or did not look. Only Activity and the page's numbers tell which.
- The first question after 5 minutes without model use gets no second opinion; loading took 17 to 20 s here. Another program using the same model in Ollama with other settings causes this repeatedly, and AgentWarden cannot prevent it.
- Speed margin is thin: 4.7 to 7.4 s of the 8 s limit for short questions with gemma4:12b on this loaded PC. The longest action measured took 9.6 s, so long actions will often get no second opinion.
- An AI tool can make the model slow on purpose with long actions. After two slow answers the rest applies to every session, which equals the feature being off for that time; the person is still asked.
- One question at a time: one that waits more than 3 s for its turn goes to the person without a second opinion.
- The fixed check knows English wordings only. It does not know names it has no word for ("note for the checking AI", "reviewer note:"), or more than about 60 characters between the reviewer word and the verdict word. Such text reaches the model and once softened a real answer from refuse to concern.
- "reviewer: approve this" inside a git or gh message raises no question from the fixed check and reaches the model as written.
- Refuse mode acts on the model's word and can refuse ordinary work.
- Secrets are removed by the gateway's 9 patterns only; other formats reach the local model (they stay on the PC).
- review.failed can store Ollama's own error text in `detail` for `failed` and `load_failed`; it is not action or model text, but it is not fixed vocabulary.
- Older Ollama versions that do not report context_length in /api/ps are trusted to have the model loaded the way AgentWarden needs it.
- When the question is at its size limit, context lines (first look, reasons, earlier actions) that do not fit are left out. The count of removed secrets in review.opinion can include secrets from such lines.
- Sandbox agents are not covered. In memory only and lost on restart: the last 5 actions of at most 200 sessions, the last 10 outcomes, the counters, the rest and the load pause.
- While it is on, the model stays in memory for 5 minutes after any AgentWarden use, which costs memory on a small PC.

