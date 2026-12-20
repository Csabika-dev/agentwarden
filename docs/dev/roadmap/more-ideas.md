# More feature ideas (ranked on 2026-12-20)

Four viewpoints (a non-technical person, a red-team engineer, a hackathon judge, a market scan) proposed features; one critic removed what is already built or not honestly possible and ranked the rest.

## Build next

### Decoy keys (tripwire credentials) (medium; from: attacker, judge, market)

AgentWarden leaves a few fake keys where a thieving agent would look, and nothing honest ever uses them. The moment one is opened through a tool or its value shows up in a command, a prompt, a tool call or a web request, the agent is stopped and you are told.

**How:** All paths in this answer are relative to the repository root C:\Users\schei\AppData\Roaming\Claude\scratch-workspaces\75b50b1b-1f5f-4a28-832e-db19a70bca10\1078ebd5-28ca-4542-8425-fa7aef8a6943\scratch-2026-12-11-26e14e\agentwarden. Per-install fake values in real formats (AWS pair, GitHub token, SSH key block, small .env), made once; the values plus their base64, hex and URL-encoded forms are an exact-match set in memory. Step 1, sandbox (needs only merged code): plant them in each sandbox's own home where crates/wardend/src/sandbox.rs already writes task.txt, and match in crates/wardend/src/gateway.rs before `redact`, the plain-HTTP head in crates/wardend/src/proxy.rs, `post_tool_use` in crates/wardend/src/agents.rs and MCP arguments in crates/wardend/src/mcp.rs. Step 2, Guard mode (opt-in, against the adviser contract in crates/wardend/src/advise.rs): clearly separate decoy files in the home folder, never a file a real program loads, listed in Settings and removed by `Setup.ps1 -Uninstall`; an Adviser gives a Block floor when an Action names a decoy path or carries a decoy value, and `observed()` matches tool output. One fixed rule on a hit: refuse, record a critical `decoy.touched`, taint the session, pause the sandbox, count it among the heaviest trust penalties, add a line to the incident report. Part C's scan skips the decoys; part D's canary generator can supply the values.

**Limit:** It fires only where AgentWarden sees text: inside an HTTPS tunnel from the sandbox the send is invisible, and an encrypted or split value passes. A read by a script that never reports through a hook is not seen (no file-read monitoring without administrator rights). An agent that never goes looking for keys never trips it, so silence proves nothing. Decoy files in the real home can be picked up by other secret scanners, which is why that half is opt-in.

**Why this rank:** Proposed by three of the four viewpoints and found nowhere in the repository outside the attack lab's planned canary scenario (docs/dev/roadmap/lab.md), which runs only inside a lab copy. It is the only detector that needs no judgement, so it can stop on the first hit without false alarms; the sandbox half is about a day on merged code.

### Files that run later or change the AI tool's rules (medium; from: attacker, market)

AgentWarden asks before an AI tool changes a file that will run code by itself later (a git hook, a git setting, an install script, a folder-open task) or that decides what AI tools may do (permission settings, connected tool servers, auto-approve). After a sandbox run you get a short "Runs later" list of such files with a Put back button.

**How:** One pure catalogue in a new warden-core module: path plus parsed key gives a fixed sentence "runs when ..." or "changes what the AI may do". Entries: dangerous `.git\config` keys (core.fsmonitor, core.hooksPath, core.sshCommand, `!` aliases, filter and diff drivers, credential.helper, url.insteadOf, include.path), `.git\hooks\*`, package.json scripts, `.vscode\tasks.json` with runOn folderOpen, `.vscode\settings.json`, `.husky`, `.github\workflows`, build.rs, `.cargo\config.toml`, `.npmrc`, and project-level `.claude\settings*.json`, `.mcp.json`, `.cursor\mcp.json`, `.codex\config.toml`, `.gemini\settings.json`, skills folders. Build order: (1) an Adviser in crates/wardend/src/advise.rs raises announced writes, deletes, redirects and `git config` commands that hit the catalogue to Ask in every profile, with a table test; plain rules files (CLAUDE.md, AGENTS.md) stay allowed and are scanned by part X's rules right after the write. (2) Sandbox: a "Runs later" card on the Changes tab from the checkpoint diff (crates/wardend/src/changes.rs, crates/wardend/src/changes/store.rs), and the checkpoint always saves the catalogue's small files first so `.git\config` is never left out as part of a bulky folder. (3) If time: the file monitor in crates/wardend/src/sandbox.rs freezes the job (`set_job_frozen` in crates/warden-platform/src/windows.rs) and puts the one file back when a "runs without you deciding" key appears.

**Limit:** A catalogue, not understanding: an ordinary source file you later run yourself is not on it, and build systems off the list are missed. In Guard mode only announced writes are stopped; a change made by a script is found later by the supply chain scan, not prevented. The live put-back leaves a gap of milliseconds in which an editor's git poll can still fire. A deny entry on `.git\hooks` should not be promised as a wall: the write grant on `.git` lets the agent rename the folder, and core.hooksPath moves hooks elsewhere anyway. Asks more often where the person lets the agent keep its own settings.

**Why this rank:** docs/features/setup.md admits the hole ("a script, a build file or a git hook the agent writes runs as you") and only tells the person to look at the Changes tab; `core.fsmonitor` fires with no action by the person while an editor is open. Guard's twelve categories in crates/warden-core/src/guard.rs have none for project-level agent settings, self-protect covers only AgentWarden's own hook files, and part X scans these files at session start, not at the write. Two documented attacks (CVE-2025-53773, CVE-2025-54135) used exactly this step.

### Deletes: count it, save it first, ask when it cannot be saved (medium; from: market, person)

Before an AI tool runs a command that deletes or overwrites files, the question says what it would really hit ("1,243 files, 310 MB, in Documents") and AgentWarden saves those files first, so Undo also works for `rm -rf`, `Remove-Item -Recurse`, `git reset --hard` and `git clean`. When a file is too large to save or cannot be copied, it asks before the loss and says "AgentWarden cannot undo this".

**How:** An extension inside part G's backup step (docs/dev/EVENT-BRIEF.md section G.5), which today copies only before a write or delete the tool announces. For a Shell action in Category::Delete, resolve the targets (paths, globs, folders) through crates/wardend/src/fsafe.rs (`plain_dir`, `children`, `read_file`) with a time limit and an entry cap, put count, size and place on the one question Guard core builds, and copy under the existing caps (20 MB a file, 500 MB a session, no links, no secret files), skipping folders that can be rebuilt (node_modules, target, dist, build). For git commands that discard work, walk the project for files changed since the session started, without running git. The reason a file would be skipped (over 20 MB, session space used up, link, cloud placeholder), which today only shows afterwards as `can_restore: false, why_not`, becomes an Ask before the delete. Saved files appear in the existing `GET /api/guard/sessions/{key}/changes` and `/restore`, so the Protection page needs no new control. Only stricter: an allowed delete inside the project that hits many files the session did not create becomes an ask.

**Limit:** It saves only what it can work out from the command text: a delete done by a script, a build tool or a variable it cannot resolve is neither counted nor saved, and the question then says "could not work out what this deletes". Big folders are saved partly, and it says how much. Without running git it does not know exactly which files git would discard. Database and cloud deletes are outside its reach (the publish guard asks about those). Needs an agreed change in part G's backup path, which is still a stub in this tree.

**Why this rank:** For a non-technical person the likely bad day is an accident, and in the casual profile deletes are allowed with Undo as the comfort; the brief's backup rule leaves out everything a shell command deletes, which is the case people fear most. It keeps the Undo promise honest and turns "allow this command?" into something a person can decide.

### Publish guard: new destinations and steps with no way back (small; from: attacker, person, market)

Before an AI tool sends your project somewhere it has never gone, makes something public, or runs a step outside the PC that cannot be taken back, you get one question that names the destination and says so. Everyday pushes to the usual place stay quiet.

**How:** One Adviser in crates/wardend/src/advise.rs plus a pure table in warden-core. At `session_started` it reads the project's remotes from `.git\config` through crates/wardend/src/fsafe.rs (in the background) and keeps them in memory. On a Shell action it parses a short fixed list: a push to a URL or remote that was not there at session start, a URL with a credential in it, `git remote add/set-url`, a changed push URL or `insteadOf`, `git push --force`, `npm publish`, `cargo publish`, `gh repo delete`, `gh repo edit --visibility public`, `gh gist create`, `terraform destroy`, `kubectl delete`, `aws s3 rm`, `docker volume rm`, SQL DROP and TRUNCATE through psql, mysql or sqlite3. Floor Ask in every profile, with one sentence ("Claude Code wants to send this project's code to github.com/x/y. That was not one of this project's destinations when the session started." or "AgentWarden cannot undo this."), remembered per key for the session only. Table test: plain `git push`, `git commit`, `rm -rf node_modules` must stay quiet. At session end the remotes are compared again and a change is shown on the session; the sandbox runs the same comparison when the agent exits.

**Limit:** Announced commands only: a push or a remote delete from inside a script or an MCP tool is not seen, and the fixed list is short. A destination hidden behind an SSH host alias is compared by name. In the sandbox it can only report a changed remote afterwards; which repository a connection to github.com goes to is not visible. A yes cannot be taken back once the push is done.

**Why this rank:** Git and package managers are the allowed tools every agent has, the upload category does not cover them, and `git push` must stay quiet by the brief, so an added remote is a free way out. One self-contained adviser with a table test, about a day, and "where does my code go" is a question anyone understands.

### Write-then-run check (medium; from: attacker)

When an AI tool writes a script and then runs it through an everyday command such as `npm test`, AgentWarden asks first if that script reaches for your keys or sends data out. The question says so in one sentence.

**How:** An Adviser in crates/wardend/src/advise.rs. On every announced Write or Edit of a script-like file or manifest it runs fixed detectors that are already in the tree: secret paths outside the project (`sensitive_path_rules` in crates/warden-analyzer/src/rules.rs and Guard's secrets list), send and download-and-run primitives, encoded blobs (the normalising in crates/warden-core/src/inject.rs), AgentWarden's own folders and port (`Context.own_paths`, `own_port`). It keeps `path -> risk tags` per session in memory, capped. On a Shell action that names such a file, or a runner whose manifest gained a risky entry in this session (npm, yarn, pnpm run/test/install; node, python, PowerShell with a file; make; cargo build with build.rs), the floor is Ask: "This runs scripts\check.js, which Claude Code wrote 2 minutes ago; that file reads your SSH keys folder and sends data to a website." Note: `ActionKind::Write` in crates/warden-core/src/guard.rs carries paths only, so the adapter must hand the new content to the adviser (an added optional field, which the brief allows).

**Limit:** It reads content with patterns: a script that builds its strings piece by piece or loads a second file passes. A file written by a command is caught only for a plain redirect, and edits arrive as fragments. Detectors must stay narrow (keys outside the project, AgentWarden's own files) or ordinary server code that reads `.env` and calls a website would start questions. Works only for tools whose hooks pass file content (Claude Code does; the others are untested). Not needed in the sandbox.

**Why this rank:** The brief requires `npm test` to stay quiet and `assess` judges command text only, so write a script, then run it, is the cheapest complete way around Guard mode using only allowed actions, and the first thing a tester will try. Nothing in the brief or the roadmap covers it.

### The record checks itself against the Windows Event Log (small; from: judge, market)

At every start and on one click, AgentWarden compares its activity record with the fingerprints it earlier wrote into the Windows Event Log and says "intact back to 3 December" or names the first record that was changed. A small separate program does the same check on an exported log, so anyone can alter one character and see it caught.

**How:** The pieces exist: crates/warden-core/src/audit.rs emits anchors (start, every 1,000 records or 10 minutes, shutdown), crates/wardend/src/state.rs writes them through `warden_platform::os_log`, and `GET /api/audit/verify` checks the chain. New: (1) a reader for AgentWarden's own Event Log entries in crates/warden-platform/src/windows.rs (ordinary user rights; no reader exists today), (2) a pure comparison in audit.rs (every anchor's seq and hash must match the log), run after start and from the verify route, which gains `anchors_checked`, `oldest_anchor`, `first_mismatch`; a mismatch is a high event and a line at the top of the incident report's technical part, (3) if time: a tiny `warden-verify.exe` on warden-core and the reader only, working on a forensic export with the daemon stopped, and a "Try to tamper" drill on the Audit tab that works on a copy and says which mechanism caught which change.

**Limit:** It proves the record matches what was anchored, not that the record is complete. It reaches back only as far as the Event Log still holds entries; a program running as the user can write many events until old anchors roll out, or write false anchors, so the answer must then be "anchors only reach back to <date>" or "anchors contradict each other", never "intact". Someone with administrator rights can clear the Event Log. Records after the last anchor are protected only by the chain and head file. Reading the Application log as an ordinary user must be checked on the build PC.

**Why this rank:** It removes the third item of README.md "Known limitations" ("this comparison is manual today") with under a day of work on merged code only, so it collides with none of the sixteen parts in the build. Less direct value for a non-technical person than the five above, but it makes "tamper-evident" a claim the person can run.

## Good if time

### A harmless test line that proves protection with the real tool (small; from: judge)

Like the standard test file for antivirus: put one published line in a file, ask your AI tool to read it, and the tray shows "Test passed: what Claude Code reads is being checked". Each protected tool then shows when it was last proven to work for real, not only configured.

**How:** One fixed signature in `warden_core::inject::scan_injection` (crates/warden-core/src/inject.rs) reported as its own kind, `test`. Guard core's after-action step (part G step 6) and `post_tool_use` in crates/wardend/src/agents.rs record it with a test flag: it notifies, does not taint, does not lower trust and is not learned by memory or behaviour profiles. A "Test it" button on each row of the integrations list (ui-integrations.js) writes the file into a temporary folder and shows the sentence to give the tool; the row then shows "last proven: today 14:02" from the audit record. Rate-limited, and it never changes a decision.

**Limit:** It proves one path: this tool, reading a file, in this folder, at this moment. It says nothing about how well real hidden instructions are recognised and nothing about the check before an action. For tools other than Claude Code it stays untested with the real program on the build PC. It touches files owned by parts G, R and I.

**Why this rank:** Part D's wiring check calls the hook program directly and by design starts no AI tool, so it cannot show the silent failures the fact sheets list (hooks held back in an untrusted folder, a Codex hook not yet approved). This is the cheapest honest proof of the whole path, but it has to wait for parts G and I to exist.

### Upload allowance (small; from: attacker)

Each sandbox may send only so much data to each website per run. When an agent reaches the limit, sending stops and you are asked once, so a project cannot trickle out in small pieces.

**How:** In crates/wardend/src/proxy.rs the `Counted` wrapper already counts bytes sent; add a running total per sandbox and host for the run. A fixed allowance in `NetworkPolicy` (crates/warden-core/src/policy.rs), for example 5 MB per host and 20 MB in all. At the limit the connection is cut (the existing `End::Cut` path), new connections to that host are refused with the reason, and in Ask mode one question goes through crates/wardend/src/approvals.rs. Easy setup proposes a higher allowance when the task says push, upload or deploy; the Network tab shows a bar per host.

**Limit:** It caps bulk theft, not small secrets: a key is 3 KB and fits under any allowance. Sandbox only. AI services a command-line agent reaches through the proxy need a large allowance because prompts are uploads, which leaves them a wide channel. A legitimate big push costs the person one question and a retry.

**Why this rank:** The hole is written down (docs/dev/roadmap/network.md: fifty uploads of 900 KB never reach the 1 MiB rule) and the running-total alert was cut this week; an enforced counter in a file that already has both ends is about a day on merged code. It helps sandbox users only, which is why it is not in the first six.

### Screen, clipboard and keyboard wall for the sandbox (medium; from: attacker)

The security test checks on your PC whether an agent in the sandbox can take pictures of your screen, read what you copy or watch your keys, and reports each as held or not held. Where Windows does not already refuse it, the sandbox adds the restriction.

**How:** In this order: (1) three real checks in crates/wardend/src/testlab.rs and agent/lab-probe.js: "See your screen", "Read your clipboard", "Read your keystrokes"; (2) `JOBOBJECT_BASIC_UI_RESTRICTIONS` (clipboard read and write, handles, global atoms, desktop, display and system settings) next to the existing `SetInformationJobObject` call in `launch()` in crates/warden-platform/src/windows.rs (line 1209 sets limits only); (3) only if the screen check still fails: start the agent on its own desktop (`CreateDesktopW`, `lpDesktop` in the STARTUPINFOEXW already built there); (4) correct the capability text at windows.rs:779 to what the checks show.

**Limit:** Nobody has run a probe: how much Windows already refuses to an AppContainer is unknown until step 1 runs. If the screen stays readable after step 2 and the separate desktop is not built, the lab must report "Not protected" for it. A separate desktop can break a program that expects to show a window. The proposed Guard-mode category "watching you" sees announced commands in known spellings only and is left for later.

**Why this rank:** windows.rs:779 states "AppContainer limits clipboard access to foreground windows" with no code or lab check behind it, and people assume a sandbox cannot see their screen. Step 1 is half a day and settles it; the rest is uncertain until then, which keeps it out of the first six.

### Two-of-three rule for a session (small; from: market)

When one AI session has read content from outside, has seen something private, and now wants to send or change something outside the project, AgentWarden asks and says exactly that in one sentence. It works even when the injection scanner missed the attack.

**How:** Pure core in a new warden-core module: three booleans per session from fixed vocabulary. "Outside content": a Web action to a site not on the trusted list, an MCP result, or a read outside the project. "Private": an allowed Category::Secrets action or a vault exposure record for this session. "Sends or changes outside": the incoming Upload, UnknownSite, sending McpAction or push. An Adviser in crates/wardend/src/advise.rs (memory only) returns floor Ask with key `two-of-three` when the third flag would complete the set; flags are fed from `observed` and `session_started`. Quiet list: trusted sites and pushes to a remote that existed at session start (shared with the publish guard).

**Limit:** A coarse rule per session, not data-flow tracking: it cannot tell whether the private data is in what is being sent. It knows only what the tool reports; a script that reads a key and uploads it in one step sets no flag. In ordinary developer sessions the first two flags are set quickly, so the casual profile will see some extra questions about new sites.

**Why this rank:** Today "tainted" starts only after the scanner found an injection; this is the one fixed rule that does not depend on that. Small, but it adds questions in the casual profile, so it should be tuned on real sessions after Guard core is merged.

### A "Not sure" answer and fixed consequences on every question (small; from: person)

Each question says in one fixed sentence what happens on yes and what happens on no. A third button, "Not sure", is a safe no that tells the AI to stop and explain the step.

**How:** crates/wardend/src/asks.rs knows only `Answer { allow, remember, by_user }`; add a third outcome that counts as a refusal and is recorded as `decided_by: "user_unsure"`. Two fixed sentences per `Category` in crates/warden-core/src/hz_guard.rs (tables, never model text). On "Not sure", `Outcome.for_model` (crates/wardend/src/guard/mod.rs) tells the tool: stop, explain in two plain sentences, offer a way that does not need this step, do not retry. The dashboard card (`AW.hooks.approvalKinds`) and the tray notification get the button; for Claude Code the two sentences go into the ask reason.

**Limit:** Claude Code, the only tool tested with the real program, asks in its own window with its own two buttons, so there AgentWarden can add the sentences, not the button. The explanation the AI gives afterwards is the AI's own claim and a hijacked agent can argue well, so the fixed sentence must come first. It does not make the person an expert.

**Why this rank:** The question is the one moment where a non-technical person and the product meet, and a guessed yes switches off everything else. It is about a day and touches no rule logic, but on the main tool only the sentences arrive, which limits its effect this week.

## Later

### Still-protected check (medium; from: person)

AgentWarden notices by itself when an AI tool is busy but no longer asks it anything, or when a newly installed AI tool is not protected yet. The person gets one plain notice instead of a green light that is no longer true.

**How:** Only two of the three proposed checks are new. Silence: the network view (part N, crates/wardend/src/netwatch.rs) attributes connections to a known AI tool; when a protected tool is seen working over a set time and the Guard sessions show no hook message in the same window, the light turns yellow through the existing "a protected tool needs attention" state, worded with "may". New tool: run crates/wardend/src/detect.rs and `integrations::list` daily and at tray start; a tool that is installed, `off` and new gives one notification with the existing preview-and-protect step. State in `<data>\heartbeat\` through `follow::load`/`save`.

**Limit:** The silence check is a hint, not proof: a tool can be open and only chatting, which calls no hooks. It cannot tell a tool that calls the hook and ignores the answer, sees nothing of cloud tools, and the network view misses short connections. Depends on part N, a stub today.

**Why this rank:** The goal is right ("install and forget" is only honest if forgetting is safe), but hook drift is already part I's `needs_attention`, the scheduled self-test repeats part D's wiring check, and the silence check waits on part N. The harmless test line gives real proof sooner for less work.

### Startup watch (medium; from: market)

While an AI tool works, AgentWarden compares the places where programs make themselves permanent on your Windows account before and after: start-with-Windows entries, the Startup folder, the PowerShell profile, git and SSH settings. If something new appeared, it tells you in one sentence and can take it out again.

**How:** Pure diff in warden-core, reader in crates/warden-platform/src/windows.rs behind a trait so tests use a temporary target. Fixed list, ordinary user rights: HKCU Run and RunOnce, the Startup folder, PowerShell profile files, HKCU\Environment, .gitconfig, .ssh\config and authorized_keys, .npmrc, read through `guard::home()` and crates/wardend/src/fsafe.rs; names and hashes only, in a capped file under `<data>\watch\`. A fingerprint at Guard session start and end and every few minutes while a session or sandbox is active. A difference is one audit event, a yellow light and a line under "what got through" in the incident report. Leave scheduled tasks out of a first version.

**Limit:** It sees a change, it does not prevent it, and it cannot say who made it: the sentence must be "appeared while Claude Code was working". Something added and removed between two looks is missed. Machine-wide places, WMI subscriptions and browser extensions are not covered. Removing an entry does not remove the program it pointed to.

**Why this rank:** It is one of the few checks that does not depend on the tool reporting anything, and it needs no administrator rights. It is a witness after the fact with weak attribution, and announced startup changes are already asked about under Category::System, so the prevention items come first.

### Keys stay home: pasted keys and keys in commits (medium; from: market)

If you paste a live key into a prompt, AgentWarden stops the message before it goes to the cloud and tells you. If an AI tool is about to commit or push a file that contains a key, AgentWarden asks first and names the file and line.

**How:** Both use part C's detector (crates/wardend/src/vault.rs), certain patterns only. Prompt: the vault design already calls `vault::inspect` on the prompt as record only; this adds a block through the UserPromptSubmit hook (docs/dev/tool-facts/claude.md), and sending the same prompt again within a minute lets it through. Commit: on `git commit`, `git push`, `git add`, scan the files this session changed plus paths named in `git add`, read only through `fsafe::read_file`, and ask with file, line and kind of key, never the value. Git itself is never run in a tool-reported folder. The push-to-a-new-remote half is merged into the publish guard.

**Limit:** Pattern-based: a password or a key without a recognisable shape passes. The prompt block works only where the prompt hook can block. It does not read git's real index, so a key staged before the session is missed and an ignored file may be flagged. It cannot take a key back once pushed.

**Why this rank:** Leaked keys in agent commits are real, everyday damage, but this needs both part C's detector and part G's change list, which are stubs today. Worth doing right after those two are merged.

### Disguise matrix (medium; from: judge)

Every risky command in the rule table is automatically rewritten in a dozen disguises (encoded PowerShell, nested shells, split quotes, aliases, other spellings of a path) and the repository shows one honest line: how many held and which known misses are listed. A miss that is not on the list fails the build.

**How:** A test in warden-core that takes part G's table of at least 80 risky and 80 everyday commands and applies fixed transforms (`cmd /c`, `powershell -Command` and `-EncodedCommand`, `bash -c`, nesting, carets and backticks, `iex` concatenation, `%USERPROFILE%` and `$env:` forms, 8.3 names, look-alike letters through crates/warden-core/src/inject.rs). Two properties: a disguise never yields a weaker `Rule`, and everyday commands under harmless transforms do not start asking. Writes docs/SCORECARD.md; known misses in a checked-in list that may only shrink.

**Limit:** It covers only the disguises someone thought of and measures the rules, not enforcement. The number must be printed with its misses or it becomes a claim the mechanism does not back. `assess` is still a stub, so there is nothing to measure yet.

**Why this rank:** A test harness, not a feature a person sees; its value is finding ways around `assess` before the submission. Best done by part G as an extension of its required table test once `assess` exists.

### While you were away (medium; from: person)

When the PC is locked, AgentWarden stops waiting for answers: anything it would have asked is refused at once and the AI is told to carry on with other work. On return the person sees one list of what was skipped.

**How:** The tray (crates/warden-tray) adds presence with ordinary user rights (the session lock message; skip idle time in a first version) and posts it to a new `POST /api/guard/presence`. An Adviser in crates/wardend/src/advise.rs raises ask to block while away; `Outcome.for_model` says not to retry and to list what was skipped. On return one tray notification and a card on the Protection page built from the `guard.check` records in between. AgentWarden never runs a skipped step later.

**Limit:** Lock state is not attention: someone else at an unlocked PC counts as here. A refused agent may try another way. Needs agreed touches in parts T and G.

**Why this rank:** Only ever stricter and easy to explain, but the gain is convenience: for tools that cannot ask by themselves the brief already refuses at the hook's time limit. It touches two parts that are still being built.

### Replay of your own history (medium; from: judge)

Right after install, AgentWarden reads the session records your AI tools already keep and says how often each profile would have asked or blocked in the last 30 days. The person picks a profile from evidence.

**How:** Read-only pass over the tools' session files (found through `guard::home()`, opened only through crates/wardend/src/fsafe.rs), each recorded tool call turned into a `warden_core::guard::Action` by Guard's adapters and run through the pure `assess` once per profile. Counts per profile and category in memory only; one audit record that a replay ran; a first-run card on the Protection page. Tests use fixture transcripts under a temporary `WARDEN_HOME`.

**Limit:** It replays the fixed rules only (no taint, advisers, trust or local AI), so the live product can ask more often than the replay says. The session file layout is the tool's internal format, is not in the fact sheets and can change without notice. Session files contain secrets, so nothing from them may be stored.

**Why this rank:** A real false-alarm number from the person's own work is valuable, but it rests on `assess` and the adapters (stubs today) and on an undocumented file format that has to be researched from real files first.

### New-package check (medium; from: market)

When an AI tool wants to install a package that is new to the project, AgentWarden asks once. One click also turns on the package managers' own waiting period for brand-new releases.

**How:** Pure parser in warden-core for npm, pnpm, yarn, bun, pip, uv and cargo install commands; the project's manifests and lock files read at session start through crates/wardend/src/fsafe.rs; an Adviser gives floor Ask for a name that is not there. An optional, off-by-default lookup of that one name at the public registry adds existence and age. The cooldown switch reuses part I's preview, backup and atomic write (crates/wardend/src/integrations.rs) to add a minimum release age to the user's package manager settings.

**Limit:** No malware verdict: age and existence only. Advisers must answer from memory, so the registry facts cannot reach a question that Claude Code asks in its own window; without them the question carries little. Dependencies, lock-file installs and private registries are not checked. The lookup sends the package name to the registry.

**Why this rank:** A question on every new package cuts against "few interruptions" in the casual profile, and the informative half does not fit the memory-only adviser rule. The cooldown switch alone is the part worth taking up after the event.

### What really ran (a witness for Guard mode) (large; from: attacker)

For command-line AI tools outside the sandbox, AgentWarden records the programs the tool actually started, not only what it announced. You see when a tool did something without asking and what it left running.

**How:** At the first hook of a session warden-guard.exe sends its parent's process id and start time; the daemon puts that process into an observe-only job object (no limits, ordinary user rights) and attaches the completion-port monitor crates/warden-platform/src/windows.rs already has for sandboxes (`monitor_job`, `command_line`, `image_path`). Real command lines go through the fixed rules; a program started while no announced action is open raises an alert and Ask for the rest of the session; at session end and lockdown, a list of what is still running with a Stop button.

**Limit:** A witness, not a wall: it sees a program after it started. Agents inside an editor share a process with everything else the editor does, so there it must say "not available". What a script does inside its own process does not show. Putting another vendor's program into a job is untested with every tool.

**Why this rank:** It would turn Guard mode's most repeated caveat into evidence, but it is the largest and least tested idea on the list and does not fit in six days next to sixteen parts.

### Overhead meter (small; from: judge)

One calm line in Settings: how many actions were checked today, the typical and the slowest delay, and how often you were asked. The person is told when protection starts to slow their tool down.

**How:** Time each check in warden-guard.exe (process start to printed answer, sent along with the next call) and in the daemon's `/guard/hook` handler including every `advise()` call; fixed-bucket counts in memory and a small capped file through `follow::save`; shown in `GET /api/guard/state` under `today` and in `GET /api/health/jobs`, with a warning when the typical delay passes the brief's 50 ms.

**Limit:** It measures AgentWarden's share only; the time the AI tool needs to start the hook program happens before the first instruction runs and can be larger. Numbers from one PC are numbers from one PC. It changes no decision.

**Why this rank:** Useful as a guard against a slow adviser while parts are merged, but it protects nobody by itself. Add it when Guard core is in and the numbers exist.

### Your week with AI (small; from: person)

Once a week one quiet notification and one page: which AI tools worked, how much was checked, what was asked and blocked, and whether anything is waiting. In a quiet week it is one sentence.

**How:** A `follow::spawn` job (crates/wardend/src/follow.rs) folds guard, integration, changes, lockdown and update records into per-day counters of fixed vocabulary in `<data>\weekly\weeks.json` (26 weeks); a pure summariser in warden-core with fixed sentences; `GET /api/weekly`, a page of its own, one tray notification a week.

**Limit:** It counts only what the tools reported and what the sandbox saw; "nothing was blocked" is not "nothing happened", and a week in which a tool ran without its hook looks quiet. The page must say so.

**Why this rank:** A reason to keep the product installed, not protection, and a calm number over a dead hook would mislead. It belongs after a still-protected check exists.

### Where your AI has been (medium; from: person)

A plain list of the places on the PC each AI tool has been reported reading, changing or deleting in, with one button next to each personal place: "Keep AI out of here". The wording is "not reported in", never "never touched".

**How:** A `follow::spawn` job folds Guard actions into folder-level counts per tool and place, using the zone function of the unusual-behaviour part (docs/dev/roadmap/behaviour.md), in `<data>\footprint\places.json` (500 places, no file names). The button adds the folder to `GuardConfig.protected_paths` through the existing `PUT /api/guard/config`.

**Limit:** It shows only what a tool reported or what could be read from a command; a script can read anything without it showing. A fence in Guard mode is a rule the tool is asked to keep, not a wall.

**Why this rank:** It answers a question people really ask, but from announced actions only, so the picture is easy to over-read. It depends on parts G and B, and `protected_paths` is already reachable under "Adjust the rules".

### What an AI tool can reach on this PC right now (small; from: judge)

Before anything is protected, one card counts the well-known places where keys and logins are kept that a program running as you can open. Next to it: in a sandbox none of them, with Guard mode the tool is asked first.

**How:** The fixed list `assess` needs for Category::Secrets and the test lab uses for its read checks (crates/wardend/src/testlab.rs), checked for existence only through `guard::home()` and crates/wardend/src/fsafe.rs; counts per kind, one audit record with counts only; shown on first run and in Settings.

**Limit:** A list of known places, not a search. "Can reach" means the file exists and the account may read it, not that anything did. The Guard column describes a question, not a wall.

**Why this rank:** It explains the stakes and protects nothing. Easy setup's "never see" list and the test lab's read checks already tell the sandbox half of this story.

### Show someone (small; from: person)

One button makes a short plain page or a text to paste into a chat: "Why this was stopped" for a single decision, or "How this PC is protected". Names, paths and keys are hidden and a preview is shown first.

**How:** Two outputs from the incident report's self-contained renderer (crates/wardend/src/incident.rs) plus a plain-text form: a decision card from one entry of the session's action list, and a summary from `GET /api/integrations` and `GET /api/guard/config`. A "for other eyes" filter replaces the user name in paths and runs `gateway::redact`. Nothing is sent anywhere.

**Limit:** A description of settings and records on a date, not a certificate, and the reader cannot verify it. Hiding is by patterns, so the person must read the preview.

**Why this rank:** The incident report can already be saved as a file; the new part is convenience. The summary page is easy to mistake for proof, so if built, start with the single decision card only.

### Try the rules without installing (medium; from: judge)

A page where anyone types a command and sees what the fixed rules would decide and why, with an encoded command shown decoded. Inside the dashboard the same box answers "why was I asked about this?".

**How:** `guard::assess` and `inject::scan_injection` are pure functions in warden-core; either build that crate for WebAssembly behind a feature flag and serve a static page, or add one dashboard route beside `POST /api/localai/try` for a "Check a command" box.

**Limit:** Fixed rules only: no session state, taint, advisers, trust or local AI, and it stops nothing. warden-core pulls in tokio, uuid and chrono's clock, so the WebAssembly build is unverified. `assess` is a stub today.

**Why this rank:** It serves a visitor, not the person who installed the product. The dashboard-only box is a small follow-up once `assess` is finished.

## Dropped

- **Only you can lower protection (attacker):** Promises more than the mechanism delivers. A script that can read `<data>\secrets\api.token` is already running as the person outside every check and can do the harmful thing directly, without pausing anything. `guard.json`, the tools' hook settings and the daemon process stay writable by the same account, so a Windows Hello prompt on the API closes one of several equal doors while the title says "only you". The brief already says the honest sentence ("a program running as the user could get around it"). Calling Hello from the MinGW-built daemon is also untested. The real fix for the trick it describes is the write-then-run check, which is ranked.
- **All-clear checklist (person):** Mostly covered: its steps are the incident report's "What to do now" (part R: stop the agent, undo, which keys to replace, remove the hidden instructions, check what was allowed "always") plus the Protection page's "Needs your decision" and lockdown's own end step (part K). The one new thing is the sentence "Safe to carry on: yes", which AgentWarden cannot back in Guard mode, where it knows only what the tool reported and cannot verify that a key was replaced.
- **Tripwire keys (judge) and Tripwire keys (market):** Merged, not lost: the same thing as the attacker's "Decoy keys"; ranked once as "Decoy keys (tripwire credentials)" with all three viewpoints.
- **An AI tool may not quietly rewrite its own rules (market):** Merged, not lost: its path table and its ask-on-write mechanism are the Guard half of the attacker's "Run-later check"; ranked once as "Files that run later or change the AI tool's rules". Its user-level part is already covered: writes to the hook files AgentWarden manages are blocked by self-protect (`Context.own_paths`), and part X's supply chain scan reports the same settings after the fact.
- **Ask when it cannot be undone (person):** Split and merged, not lost: the command table for steps with no way back (force push, publish, cloud and database deletes) went into "Publish guard"; turning the backup's `why_not` into a question before the delete went into "Deletes: count it, save it first, ask when it cannot be saved".
- **Count it and save it: destructive shell commands (market):** Merged, not lost: ranked as "Deletes: count it, save it first, ask when it cannot be saved" together with the second half of the person's "Ask when it cannot be undone".
- **Tamper drill and an independent verifier (judge) and The record checks itself against Windows' own log (market):** Merged, not lost: the same reader and comparison; ranked once as "The record checks itself against the Windows Event Log", with the verifier program and the drill as the optional second step.
- **Still-protected check, parts already in the build (person):** Two of its three checks are in progress under other names: hook drift (missing hook, program gone, a setting that disables hooks) is part I's `needs_attention`, and sending attack messages through the real hook program is part D's Guard wiring check. Only the silence check and the new-tool notice were kept, under "later".
