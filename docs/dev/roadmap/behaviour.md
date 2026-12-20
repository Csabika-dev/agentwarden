# Roadmap design: behaviour

Designed read-only against the code on 2026-12-20, then checked by a security reviewer, a reality check and a failure review. **Where a finding below differs from the design, the finding wins.**

## Findings from the checks (apply these)

- **[high, security]** ok_keys (section 6.4): one 'yes' to an escalation for key K makes taint, anomaly, L and S all skip K for the rest of the session. escalation_key values are coarse, for example 'read:personal', 'delete:any' and 'mcp:github'. In a tainted session (injection already seen), approving one Documents read silences the taint escalation for every later personal read. A fixed rule (taint) is loosened by an answer meant for one action.
  **Change:** Taint is never skipped by ok_keys. ok_keys suppresses only anomaly, L and S. Include the normalised target (path hash or host) in the key for read, write and delete keys. Add a test: after 'yes' in a tainted session, the next different personal-file read still asks.

- **[high, security]** Project root = nearest ancestor of cwd with .git, and zone 'project' is never unusual. A hijacked agent, or a hostile repo, can create C:\Users\x\.git (or a .git at a drive root) so the project becomes the home folder. Documents, dotfolders and AppData then count as 'project' and anomaly never fires. A junction inside the project that points at Documents is also classed 'project' by text normalisation. The design marks junction and short-name behaviour as not checked.
  **Change:** Refuse a project root equal to home, the drive root, any ancestor of home, or any folder containing home subfolders; fall back to cwd. Evaluate personal, dotfolder, appdata and other zones before 'project'. Resolve the final path for existing targets and treat a reparse point or unresolved path as 'other', never 'project'. Add tests for a .git in home and a junction to Documents.

- **[high, reality]** Eight sources can each turn the same allowed action into a question: taint (G), anomaly (own ok_keys, budget of 3), reviewer (own 60 s cache, decided_by review, computes max() itself), memory (own 'once per session and key' store), network floor_rule, local-AI Unexpected (L), trust is_risky (S), supply's untrusted-project taint. Behaviour's order (taint > anomaly > L > S) does not know the reviewer, memory or netwatch. Each keeps its own 'already asked' memory, so the person can be asked again about the same action for a different reason.
  **Change:** G owns the one funnel. Contract in crates/warden-core/src/guard.rs: struct Escalation {source, key, floor: Rule, line}. Fixed rules first; then every escalator; strictest wins; exactly one question with at most three reason lines; decided_by is the first source in a fixed order (lockdown, self_protect, fixed rule, netwatch floor, memory, taint, anomaly, local_ai, trust, review). One Session.ok_keys and one escalation_key(&Action), both in guard.rs, not in anomaly.rs. The reviewer runs last on the merged result. Each part drops its private asked-once store and Category::Remembered and the reuse of Category::Unexpected for anomaly are not needed.

- **[high, reality]** 'The log is the truth, the file a cache' does not hold. AuditLog::query reads an in-memory window of the newest 50,000 records only (crates/warden-core/src/audit.rs:38 RECENT_CAP, :660 'Query over the in-memory window'). Guard mode records one event per checked action, so sessions fall out of the window within days. A refold after a digest mismatch or a broadcast lag then rebuilds a smaller profile, the digest never matches again, and the tests 'replay gives an identical profile' and 'tamper triggers a refold to an identical profile' fail on a real log.
  **Change:** Drop the refold from raw events. Keep profiles.json as the store; write a small anomaly.learned event per committed session that carries the session's fixed-vocabulary feature set, and anomaly.snapshot with the digest. On a mismatch: mark the profile 'learning' again (no asks) and say 'rebuilt' on the card. Never claim tamper recovery.

- **[high, reality]** The learner reads features from guard.check events and therefore needs G to put cwd and the full command text into the audit log. The contract gives only details.session and details.tool_id on events and a shortened target in the session's actions (EVENT-BRIEF.md:68-69, 84). Full commands in a permanent hash-chained log would also hold whatever secrets a command contains.
  **Change:** Compute features in process: anomaly::check() already receives the Action, so it adds the validated feature values to an in-RAM buffer per session. At session end the learner decides clean or not from event kinds and outcomes only, then commits the buffer. No request to G for command text in events.

- **[high, reality]** Marked medium, but it is a pure core, a store with digest events, an audit learner, a judge with single and burst rules, the funnel contract with G, six routes, a sandbox observer with an extracted alert function, a dashboard card and an end-to-end test: more than one long session. With hard features never learned and soft features never asking alone, the learned part that changes a decision is small.
  **Change:** Build: zone function, never_normal list, maturity gate, judge for hard zones + new MCP server + first delete, user_ok, in-RAM session buffer, GET and POST normal / reset routes, card. Cut: sandbox observer and the api.rs alert extraction, the burst rule with program / site / ext_class, digest and refold, prompt_paths, PUT config, counts and health in section 14.

- **[high, failures]** False alarms teach clicking allow. A hard feature such as `read:personal` becomes normal only when the person presses 'Normal here' in the dashboard's recent list. A person who answers 'yes' on the ask card but never opens the dashboard is asked again in every later session, up to 3 times each. This is the pattern that trains habitual allow. The design's own noise target (1 ask per 20 sessions) has no measurement that anyone will look at.
  **Change:** Put the 'Normal here' choice on the ask card itself, shown only for keys allowed to become normal. Answering yes on 2 different days to the same key should offer it once, not auto-apply. Count `anomaly.unusual` asks, yes answers and 'Normal here' presses per profile. If the yes ratio is above 80% over at least 10 asks, show one dashboard line and stop that key from asking for 7 days (stricter things stay with the fixed rules). Alert the on-call/maintainer through a log line `anomaly.noisy`.

- **[high, failures]** Several failure paths silently turn the feature off and nobody is told. When the profile is missing or damaged, the digest differs, the learner lags, or Guard events lack cwd, `check()` returns None. A refold from `audit.query` on a large log can take long or run into log retention that has already dropped old events. The profile then silently falls back to 'learning', and the person gets no extra protection while believing it is on.
  **Change:** Expose `state` and `reason` per profile (`rebuilding`, `learning`, `ready`, `degraded: no cwd in events`) in `GET /api/anomaly` and in the Protection card. Log refold start, duration and the number of events read. Raise the guard light reason (yellow, not red) if any ready profile has been `rebuilding` for more than 10 minutes. Write a runbook: 'anomaly says learning for a project I used for weeks'.

- **[medium, security]** A quiet hijack can teach the 'soft' features. mcp_server and kind=delete are in the single-trigger list but can be learned by observation (3 sessions on 2 days), so a hijacked MCP server or first-ever delete becomes normal and later anomaly asks vanish. The design accepts this only for programs and sites. Also, site is reduced to the last two labels, so evil.github.io or evil.vercel.app learns as github.io or vercel.app.
  **Change:** Treat mcp_server and delete as hard features (user_ok only). Use a public-suffix list for site reduction, or key hosting domains by full host. The optional 'person named the path in the prompt' skip should be cut: the prompt text can include pasted hostile content.

- **[medium, reality]** Network builds 'stop the program and its children' and asks G for hook_pid; lockdown asks G to store 'the hook's parent PID and creation time' for the same purpose and at the same time recommends not building a process stop. Behaviour's soft feature 'site' (new site for this project) repeats G's UnknownSite / trusted_sites, network's blocked and suspicious lists, and L's Expectation.sites. The tray's 'stop all sandboxes', the dashboard's STOP ALL (index.html:2353-2364) and Lockdown would be three emergency buttons.
  **Change:** Network owns process attribution (netwatch::attach); lockdown asks G for nothing about PIDs and would reuse netwatch's roots if a stop is ever built. Cut network's Stop this round (see network finding). Behaviour drops the 'site' feature. Lockdown replaces STOP ALL and the tray's stop-all entry; terminate-all stays as the second step inside lockdown.

- **[medium, reality]** The analyzer is a separate process and ignores every event without a sandbox (crates/warden-analyzer/src/rules.rs:813), so vault's secret_exposed rule and supply's chain_finding rule can never fire for Guard sessions or scans. For sandboxes, vault's secret.seen plus a new rule would raise a second alert next to the existing secrets_in_prompt alert for the same api.redaction (rules.rs:1112). Behaviour wants the daemon to raise alerts through the code behind POST /api/alerts, which is analyzer-only (api.rs:622-641) and labels the source 'analyzer'. Network's analyzer helper Window (rules.rs:511-529) counts events and cannot sum bytes for upload_total.
  **Change:** Analyzer rules stay the only source of sandbox alerts: vault adds fps to the existing alert's text instead of a new rule; behaviour's sandbox observer is cut. Guard-side notices go through G's light and 'last' only (G decides which event actions count as needs-attention). Supply's analyzer rule is deleted. Network's two rules are cut this round or need a new summing window type.

- **[medium, reality]** Two claims exceed the mechanism. (1) check() is described as 'in-memory only, about 50 microseconds, no disk', but the project root needs a walk up to .git and canonicalize, and zone() canonicalises targets. (2) The headline example ('it has never read files outside the project') works only for the Read tool: for a Shell action the design extracts just the program name unless G publishes a command-splitting helper, so `type C:\Users\me\Documents\x` is not seen as read:personal. std canonicalize on Windows also returns \\?\ paths, which the repo strips elsewhere (main.rs:85). Windows path facts (junctions, 8.3 names) remain unchecked against Microsoft's pages, as the design says.
  **Change:** Resolve and cache the project root once per session (SessionView.project from G); classify zones on normalised text only, no disk on the check path, and say that a junction inside the project hides the real folder. Scope the sentence templates to 'opened a file with its file tool' until G exposes paths found in commands; then add Shell.

- **[medium, reality]** The design depends on knowing the person's answer ('ask answered no' makes a session unclean, 'yes' fills ok_keys, 'Normal here' on approval cards). For Claude Code the brief says to use the tool's own question; AgentWarden returns permissionDecision ask and never hears the answer (no answer event in the contract; PermissionRequest fires before the prompt and has no tool_use_id, docs/dev/tool-facts/claude.md:274, 522).
  **Change:** Define it: yes = a PostToolUse or PostToolUseFailure with the same tool_use_id arrives; anything else is 'not known' and is treated as not-yes (no ok_key, session not learned). 'Normal here' is offered only in the dashboard's recent list.

- **[medium, reality]** Too many questions in ordinary work. AppData and dot-folders are 'hard' features that can never be learned, yet common toolchains live there (nvm and pnpm under AppData, Python under AppData\Local\Programs, uv cache, ~\.config, ~\.docker, ~\.bun, ~\.gitconfig); the toolchain list names nine folders. Every ready profile then asks once per session per zone until the person clicks 'normal here', per tool and per project.
  **Change:** Hard (never learned): writes outside the project and anything in personal folders. Soft (learned by 3 clean sessions on 2 days): reads in AppData and dot-folders. A 'normal here' answer for a read zone applies to that tool in all projects.

- **[medium, failures]** A daemon restart mid-session (update, crash, power loss) drops the whole open session from learning. Someone who works in long sessions, or whose daemon restarts often, never reaches 5 clean sessions on 2 days. Profiles are keyed by git root, so many worktrees or clones of one repo create many profiles. The cap of 200 evicts the oldest, so a heavy user's profiles keep resetting to learning.
  **Change:** At daemon start, rebuild the open-session buffers from `audit.query` since the last committed seq. The log is the truth, as the design already says for refolds. Key worktrees by the git common dir where available. Count evictions in a metric and show 'oldest project forgotten' in the card instead of silently evicting.

- **[low, reality]** Exists claims: confirmed for the analyzer rules and line numbers (rules.rs 1-3, 19, 468, 479, 536, 727, 813, 944-956, 1074, 1086), plan_action main.rs:407, client.rs:223, the analyzer-only test in api.rs, agents.rs 1156 / 1182 / 1194 / 1311, asks.rs 26 and 108, audit.rs 385 / 637 / 663, guard.rs types, the stubs in localai.rs and trust.rs. Corrections: Context.own_paths is guard.rs:169; tool.request records decision allow or block only, an 'ask' shows as approval.* events (agents.rs:1181-1186, 1227); the sandbox cannot report file reads at all (README capability table), so sandbox zone and ext_class features exist only for Claude Code hook events.
  **Change:** State in the design that sandbox features come from tool.request (Claude Code only), process.start, mcp.call and network.connect, and that an asked action is read from approval.decided, not from tool.request.

## What exists today

- No anomaly or baseline code exists anywhere in crates/, docs/ or tests/ (searched for anomal, baseline, normal for). The only per-session memory is the analyzer's in-RAM Engine, dropped on sandbox.destroy (crates/warden-analyzer/src/main.rs:332, rules.rs:727 forget); nothing survives between sessions.
- Analyzer fixed rules (the layer anomaly must sit beside, never replace): suspicious commands rules.rs:212-270, sensitive paths rules.rs:418-450 and check_sensitive_path rules.rs:479, outside-scope tracking rules.rs:944-956 and 1008-1011, sandbox_escape_attempt rules.rs:968-987, network_probing rules.rs:1074, large_upload rules.rs:1086, mcp_injection / mcp_blocked_burst rules.rs:1128-1167. Dedupe and per-rule budget rules.rs:830-870, FAMILY_FULL_LIMIT rules.rs:19. Doc comment rules.rs:1-3: AI analysis can enrich the rules but never silence them.
- Sandbox scope knowledge (workspace, grants, project drive letter): Scope rules.rs:536-593; path normaliser norm_path rules.rs:468.
- Automatic response depends on severity only: plan_action main.rs:407 (pause at High, terminate at Critical), so a Medium alert never pauses. Alerts go to POST /api/alerts (client.rs:223; wardend api.rs:202; only the analyzer token may post, api.rs:830-832).
- The sandbox tool-call path already records one audit event per call: tool.request agents.rs:1182 (tool, target, decision, decided_by), tool.result agents.rs:1311, tool.session agents.rs:1156. decide() at agents.rs:1194 gives allow/ask/block; asks go through asks::ask asks.rs:108 (deny on timeout, max 8 open per sandbox asks.rs:26).
- The audit log is hash-chained with a live broadcast and a query: audit.rs:385 (broadcast 4096), audit.rs:637 subscribe(), audit.rs:663 query(&Filter). Event and Draft shapes event.rs:55 and event.rs:83.
- Guard contract types already in warden-core: Category::Unexpected (guard.rs:46, meant for local AI), Action/ActionKind with cwd (guard.rs:61-89), Finding/Assessment (guard.rs:93-107), Context.tainted (guard.rs:174); rule_for and assess are stubs (guard.rs:178-185). Expectation type guard/mod.rs:100; localai::expectation stub localai.rs:14; trust::is_risky stub wardend/src/trust.rs:10; trust types core/src/trust.rs:8-44; Dialect trait guard/mod.rs:73.
- The brief already fixes: guard events with details.session and details.tool_id (EVENT-BRIEF.md:81-84); session actions {ts, tool, kind, target, rule, decided_by, findings, summary, tone} (EVENT-BRIEF.md:68); taint escalation (EVENT-BRIEF.md:114-117); local AI and trust may only make Guard stricter (EVENT-BRIEF.md:119, 198-200).

## Gaps

- No per-tool, per-project memory of what is normal; no learning from the audit log at all.
- assess has no notion of reading outside the project: Category::OutsideProject is defined as changing files outside the project (guard.rs:38-39), so reading Documents or another repo is not a finding in any profile. That is exactly the 'never read files outside it before' example and nothing catches it in Guard mode today.
- The analyzer only knows the current sandbox's last 200 events and a fixed scope; it cannot say 'new for this project'. In a sandbox the wall already settles folders, so the missing part there is only novelty inside the allowed project (new program, MCP server, kind of change).
- No definition of which sessions are safe to learn from (taint, blocks, refusals, pauses, alerts, risky trust).
- No single funnel that stops fixed rules, taint, local AI (L) and trust (S) from each asking about the same action.
- No plain 'unusual because' text and no place where the person can say 'normal here' or reset a profile.
- Guard events are not yet promised to carry the project folder (cwd) or the full command text, which learning needs.

## Design

## Component Design: Behavioural anomaly detection ("Unusual for this tool in this project")

Owned files (all new): `crates/warden-core/src/anomaly.rs` (pure: features, profile, judge, text; no I/O), `crates/warden-core/src/hz_anomaly.rs` (JSON types, same pattern as hz_guard.rs), `crates/wardend/src/anomaly.rs` (store, learner task, routes), `crates/wardend/static/ui-anomaly.js`. Small edits elsewhere: one `mod` line in warden-core/src/lib.rs and wardend/src/main.rs plus `.merge(anomaly::routes())`; one call in part G's check pipeline; one `pub fn` extraction of the alert path in api.rs (code behind POST /api/alerts, api.rs:202) so the daemon can raise an alert itself. Test port 7899.

### 1. Context
A daemon-side module with three parts. (a) A learner that follows the audit broadcast (audit.rs:637) and folds clean sessions into per-(origin, tool, project) profiles. (b) A pure judge `check()` that Guard core calls in the middle of its check pipeline: in-memory only, about 50 microseconds, no disk, no network, so the hook's 50 ms budget is untouched. (c) A sandbox observer that raises a Medium alert. It sits beside the fixed rules, never above them. Failure model: a missing or damaged profile or a lagging learner makes `check()` return None (no extra asking); fixed rules are unaffected. Concurrency: profiles sit in one `Mutex<Arc<Profiles>>` swapped copy-on-write by the single learner task; `check()` only reads.

What is enforced, observed, unseen (say this in the UI and docs):
- Sandbox: the wall (AppContainer, ACLs, no network) is the enforcement. Anomaly there is OBSERVED only: a Medium alert plus learning. It never pauses or blocks by itself (plan_action main.rs:407 acts only at High). Inside a sandbox the folder question is settled by the wall; anomaly adds novelty inside the project (new program, new MCP server, new kind of change).
- Guard mode: anomaly can turn an `allow` into an `ask` through the tool's own hook, so it is cooperative like all of Guard mode. It sees only what the tool reports in its hooks. It cannot see @-mentioned files or anything the tool does not hook. A program running as the user could edit the profile file or skip the hook. Never write 'cannot be bypassed'.

### 2. Data model: what the profile holds (and nothing else)
Key: `origin` ("sandbox" | "guard") + `tool_id` + `project` (normalised project root: Guard = nearest ancestor of cwd with `.git`, else cwd, canonicalised when it exists; sandbox = workspace/grants project; lower-cased with `\` like `norm_path` rules.rs:468). Sandbox and Guard profiles are separate because a sandbox cannot reach what Guard mode can.
Per profile: `first_day`, `last_seen`, `sessions` (clean), `actions` (clean checked actions), `days` (distinct UTC days with a clean session), `committed` (last 64 session keys, so replay never double counts), and per feature value `{value, sessions, days[<=5], last, user_ok}`. Only a fixed vocabulary is stored; never a command, file name or any text an agent wrote:
1. `zone` (pure function of target path, project root and `guard::home()`): `project`, `neighbour` (same parent folder as the project), `toolchain` (.cargo .rustup .npm .nvm .nuget .gradle .m2 .pyenv, temp, and Program Files / Windows for reads), `personal` (Documents, Desktop, Downloads, Pictures, Videos, Music, OneDrive), `dotfolder` (other `~\.name`), `appdata`, `other` (other drive or user). Combined with read/write, for example `read:personal`. `project` and `toolchain` are never unusual.
2. `kind`: shell, read, write, delete, web, mcp (ActionKind, guard.rs:77).
3. `mcp_server`: name validated `[a-z0-9._-]{1,40}`.
4. `program`: first word of each command part, lower-cased, same validation; anything else is dropped.
5. `site`: host reduced to its last two labels, hostname charset only.
6. `ext_class`: fixed classes (source, config, doc, data, script, executable, archive, key_material) from the extension.
Caps: 64 values per feature, 200 profiles (oldest evicted), values unseen for 90 days dropped. About 100-300 KB. Files: `<data>\anomaly\profiles.json`, `<data>\anomaly\settings.json` (`{enabled}`), both atomic tmp+rename (pattern: analyzer save_state main.rs:129). No change to existing schemas.

### 3. How it is learned without being poisoned
The learner reads only records AgentWarden wrote (`guard.check`, `guard.session`, `guard.injection`, `guard.trust`, `guard.paused`, `tool.request`, `tool.session`, `sandbox.exited`, alerts). Features come from normalised values, never free text. Rules, each with a test:
1. Learn only from clean sessions, and only at session end (30 min idle, guard.session end, sandbox.exited/destroy). NOT clean if at any time: `guard.injection`, `tainted` (even if the user later cleared it), any block, any ask answered no or timed out, any pause, any analyzer alert at Medium or higher, an `anomaly.unusual` the user answered no to, or `trust::is_risky('session', key)` at the end. An unclean session is dropped whole.
2. An action counts only if the fixed rules found nothing, or the person said yes. Findings in Secrets, System, Upload, RunDownload, Disguised, SelfProtect are never learned (`never_normal()`), and a path matching a built-in list of key and credential places (.ssh .aws .gnupg .azure .kube, browser profiles, .env, *.pem, *.pfx, wallets: a copy of rules.rs:418-445 in core, tested against the same sample paths) is never learned even if `assess` is wrong or still a stub. Reading SSH keys cannot become normal by learning.
3. Hard features are NOT learned from observation: `read:personal`, `write:personal`, `*:dotfolder`, `*:appdata`, `*:other`, `write:neighbour` become normal only when the person answers 'normal here' (`user_ok`). A hijacked agent cannot teach them however many sessions it runs. Soft or lower-risk features (`read:neighbour`, kinds, MCP servers, programs, sites, ext classes) become 'established' by evidence: at least 3 clean sessions on at least 2 different days.
4. Volume does not buy trust: counts are per session and per day; a feature seen in 1000 actions in one session counts once.
5. The log is the truth, the file a cache: at start the learner checks the snapshot digest against the `anomaly.snapshot` event in the audit log (a changed file does not match); on mismatch or broadcast `Lagged` it refolds from `audit.query` (audit.rs:663). Replay is idempotent (`committed` keys + `last_seq`).
6. `<data>\anomaly\` is added to Guard's `own_paths` (guard.rs:168): touching it is `self_protect`, blocked.
7. Paused Guard sessions are never learned from (checks were off).

### 4. How long until a profile counts
`ready` only when ALL hold: at least 5 clean sessions, at least 100 clean checked actions, clean sessions on at least 2 different days. Before that it is `learning`: it records, never asks, never alerts; the Protection page says 'Still getting to know Claude Code in this project (3 of 5 sessions)'. A new project therefore never nags in its first days; only the fixed rules apply. No tool-wide fallback profile (cut on purpose: it would nag a new project about things the tool did elsewhere).

### 5. What 'unusual' means in exact terms
`judge(profile, features_of_action, session_view, now)` returns Some(Unusual) only if the profile is `ready`, anomaly is enabled, the session is not paused, and ONE of:
- (single) a hard feature (3.3) with `user_ok` false; or an `mcp_server` that is not established; or `kind=delete` when the profile has never seen a delete.
- (burst) within 10 minutes in one session, at least 3 distinct soft values (program, site, ext_class) that are not established, at least one being a program or a site. One new program or site alone is NOT unusual.
Never unusual: only `project`/`toolchain` zones; the session used its budget of 3 anomaly asks; the person already said yes to the same `escalation_key` in this session; (optional, cut-able) the person's own prompt named that exact absolute path (G keeps `Session.prompt_paths`; skips only anomaly's extra ask, never a fixed rule, never from model text).
Result: `{key, features, text, evidence}` with `key = escalation_key(action)` (for example `read:personal`, `mcp:github`, `delete:any`).
Text from fixed templates with validated fields only: 'This is unusual for Claude Code in this project: it has never read files outside it before (this one is in your Documents folder). In its last 12 sessions since 21 Dec it stayed inside the project.' Others: never changed files outside the project; never used the connected tool "x" here; never deleted files here; just started 3 things it has not used here before (programs: a, b; site: c). Guard sessions add 'Based on what the tool reported.' Targets shown are escaped and shortened like other Guard text.

### 6. Combining with fixed rules (G), local AI (L) and trust (S): one question
G runs, in order; each step can only keep or raise strictness (Allow < Ask < Block):
1. Fixed rules (`assess` + profile table). If Block: stop; anomaly, L, S are not even evaluated.
2. If Ask from fixed rules: that is the one question. Anomaly/L/S add at most one extra line on the same card ('Also unusual here: ...'), never a second prompt.
3. If Allow: escalators run in this order and the first that fires becomes the one ask: taint (G) > anomaly > local AI expectation (L) > trust risky (S). Anomaly outranks L and S because its sentence is the most concrete and checkable. The others go into `details.also` of the audit record without asking.
4. When the person answers yes to an escalation for key K, G stores K in `Session.ok_keys`; taint, anomaly, L and S all skip K for the rest of the session. K comes from the one shared pure function `anomaly::escalation_key(&Action)`.
5. Anomaly's result is `Finding{category: Unexpected, severity: Medium, what, target}`. `rule_for(Unexpected)` must be Ask in casual, developer and strict. L saying 'normal for this task' can never remove an anomaly ask.
6. L's output never enters a profile. S scores are never a feature; the only link is the clean-session test (`is_risky` at session end), and S sees anomaly only through audit events, so no loop at check time.
Budget: at most 3 anomaly asks per session, 1 per key; afterwards silent (event `anomaly.suppressed`, info). Target: under one anomaly ask per 20 sessions on a ready profile.

### 7. Sandbox sessions
`features_from_event(ev, scope)` maps `tool.request` (agents.rs:1182), `process.start` (program), `mcp.call` (server), `network.connect` (site), `file.*` (ext_class; zone always `project`) to features. Clean sandbox session = no analyzer alert at Medium or higher, no sandbox_escape_attempt, no denied/blocked events, no injection, not terminated. Live observer: on a ready sandbox profile, one Medium alert per feature per sandbox through the shared alert path, rule `unusual_behaviour`, title 'Unusual for this tool in this project', text as in section 5, evidence_seq set. It skips anything the analyzer rules already cover (sensitive paths, suspicious commands, denied/blocked results), so one action never raises two alerts. Optional pre_tool_use escalation to an ask (one line after decide() agents.rs:1194) is the first sandbox piece to cut.

### 8. Routes (behind the dashboard sign-in; mutating calls use the same x-warden header as other routes)
- `GET /api/anomaly` answers `{enabled, profiles:[{id, origin, tool, tool_name, project, state:"learning"|"ready", sessions, actions, days, need:{sessions:5, actions:100, days:2}, since, normal:[plain], user_ok:[{key, plain, ts}]}], recent:[{seq, ts, session, tool, text, decision:"asked"|"allowed"|"denied"|"alerted"|"suppressed", key}]}` (recent: last 50).
- `PUT /api/anomaly/config` body `{enabled: bool}`, answers like GET. Default on.
- `POST /api/anomaly/profiles/{id}/normal` body `{key}` sets `user_ok`; 400 with a plain reason for never-normal keys. `DELETE /api/anomaly/profiles/{id}/normal/{key}` undoes it. `POST /api/anomaly/profiles/{id}/reset` forgets a profile. `{id}` is a short hash `[a-z0-9]{10}`.
- Events, new category `anomaly` (add to the brief's list): `anomaly.unusual` (session, tool_id, profile, key, text, features, decision, also), `anomaly.learned` (counts only), `anomaly.snapshot` (digest, last_seq), `anomaly.normal_added`, `anomaly.normal_removed`, `anomaly.reset`, `anomaly.suppressed`.

### 9. Functions other parts call
- Core, pure: `warden_core::anomaly::{features_of(&Action, project:&Path, home:&Path) -> Features, escalation_key(&Action) -> String, never_normal(&Features, &Assessment) -> bool, judge(&Profile, &Features, &SessionView, now) -> Option<Unusual>}`.
- Daemon: `crate::anomaly::check(app:&AppRef, session_key:&str, tool_id:&str, action:&Action, assessment:&Assessment, ctx:&Context) -> Option<warden_core::guard::Finding>` (G calls after assess when the rule is below Block); `crate::anomaly::routes()`. G needs no call at session end: the learner follows the audit log.

### 10. Dashboard
`window.AW.anomaly = { card(), notice(unusual) }`. `card()` for the Protection page and Settings: per tool and project 'Getting to know it (3 of 5 sessions)' or 'Knows what is normal here since 21 Dec', a short 'treated as normal' line, 'Things you said are normal here' with Remove, on/off switch, 'Forget this project'. `notice()` renders the one-sentence message with the evidence line (shape mark plus words, not colour alone) for approval cards and session lists. Recent unusual items get a 'Normal here' button only for keys allowed to become normal (absent for secrets). Footer: 'Learning only makes AgentWarden ask more, never less. What AgentWarden blocks stays blocked whatever it learns.' Protection page loads it only if present.

### 11. Failure modes
| Failure | Detect | Surface | Recover |
|---|---|---|---|
| Profile file missing, corrupt, or digest differs from `anomaly.snapshot` | check at load | card says 'rebuilt from the log' | refold from audit.query; no anomaly asks meanwhile |
| Broadcast lag (4096 buffer, audit.rs:385) | Lagged error | none | refold from last_seq |
| Daemon restart mid-session | open-session buffers are RAM only | none | that session is not learned from (conservative) |
| Guard events lack cwd or command text | features_of returns nothing | profile stays learning, card says it cannot tell the project | works once G adds the fields |
| Feature flood (agent invents many names) | caps and charset validation | extras dropped; one alert per feature per sandbox | caps hold |
| Disk full or write error | save error | log line | keep in memory, retry next save |

### 12. Authorization
Reading and changing profiles: the signed-in dashboard user only. The agent, the hook program and the analyzer token have no route into it. A sandbox cannot see `<data>`. In Guard mode `<data>\anomaly\` is self_protect. 'Normal here' is refused for never-normal keys.

### 13. Idempotence and concurrency
Replaying the log twice gives the same profile. One learner task writes; `check()` reads a snapshot. Setting 'normal' twice is the same. Only cross-store write is the audit event; the snapshot digest event is written after the file, and a crash between them just causes a refold.

### 14. Observability
Logs at the boundary: profile ready, unusual key and decision, snapshot rebuilt. Counts in GET /api/anomaly: profiles ready/learning, unusual per 100 sessions, yes/no answer ratio (high yes ratio means too noisy), refolds. Health: part of the guard light reason when the learner is behind. Trace: audit seq is the evidence link.

### Build sequence
1. Core: features_of, zone function, never_normal, escalation_key, text templates, table tests (path samples shared with the sensitive-path samples).
2. Core: Profile, fold of a clean session, maturity, judge (single, burst), poisoning tests.
3. Daemon: store (snapshot, digest event, refold), learner on the broadcast, clean-session test.
4. Daemon: check() and the contract with G (call, ok_keys, budget); routes.
5. Sandbox observer and alert (extract the alert fn from api.rs).
6. ui-anomaly.js card and notice.
7. End-to-end on test port 7899 with fixtures and a mock hook.

### Risks and open questions
- Whether G's `guard.check` events carry cwd/project and full command text: assumed yes, requested.
- A quiet hijack inside a clean-looking session can still teach soft features (a program or site) after 3 sessions on 2 days; hard features cannot be taught. Accepted: soft features alone never trigger an ask.
- 'Person named the path in their prompt' is optional because pasted untrusted text could name a path; narrowed to exact absolute paths and skipping only anomaly's extra ask.
- Windows path facts used (case-insensitive paths, drive letters, junctions, 8.3 short names) are NOT checked against Microsoft documentation in this pass; the design resolves with canonicalize when the path exists and otherwise compares normalised text. Marked as not checked.

## Needs from other parts

- Part G: call `anomaly::check(app, session_key, tool_id, &action, &assessment, &ctx) -> Option<Finding>` after `assess` when the rule is below Block, in the fixed order taint > anomaly > L > S, and merge into one ask (extra line only when the fixed rules already ask).
- Part G: `rule_for(cfg, Category::Unexpected)` must be Ask in casual, developer and strict (guard.rs:178 is a stub today).
- Part G: a per-session `ok_keys: HashSet<String>` filled when the person answers yes to an escalation, and skipped by taint, anomaly, L and S, using `anomaly::escalation_key`.
- Part G: guard.session and guard.check events must carry details.cwd (or project), the full normalised target (command text or paths), kind, rule, decided_by, findings, tainted flag changes, pause and end-of-session; a guard.session end event or a last_seen the learner can use.
- Part G: add `<data>\anomaly\` to `Context.own_paths` so it is self_protect.
- Part G (optional): `Session.prompt_paths` (absolute paths in the person's own prompt) for the 'person named it' skip; and a public command-splitting helper `guard::commands(cmd) -> Vec<Vec<String>>` so programs are read the same way assess reads them.
- Part S: `trust::is_risky(kind, id)` for the clean-session test at session end; S must read anomaly only through audit events and must not feed back at check time.
- Part L: `localai::expectation` stays a one-way stricter signal; L must use `anomaly::escalation_key` and the shared ok_keys; L's output is never stored in a profile.
- Part R: the sandbox `tool.injection` event, so an injected sandbox session is marked unclean.
- Brief edit: add event category `anomaly` and the anomaly routes; assign test port 7899.
- api.rs owner: allow a `pub fn` that raises an alert from inside the daemon (same path as POST /api/alerts, api.rs:202).

## Honest limits

- Sandbox: anomaly is observation and a Medium alert only; the wall (Windows AppContainer, ACLs, no network) is what enforces. It does not pause or block anything by itself.
- Guard mode: it works only through the tool's own hooks, asks only when the tool calls the hook, and sees only what the tool reports. It is cooperative, not a wall; a program running as the user could skip the hook or edit the profile file (the audit digest check detects a changed file but cannot stop it).
- It cannot see @-mentioned files, actions of tools that do not hook, cloud-run agents, or what happens inside a command beyond its text.
- It is silent for new profiles (5 clean sessions, 100 actions, 2 days) and says so; during that time only the fixed rules protect.
- A quiet hijack that produces no finding, no taint and no block can still teach soft features such as a program or site after 3 sessions on 2 days. Hard features (personal folders, dotfolders, AppData, other drives, secrets, system, upload, run-download) can never be learned from behaviour.
- It never makes anything looser. Learning and 'normal here' only silence anomaly's own extra asks; fixed rules, taint and blocks apply unchanged.
- A session that spans a daemon restart is not learned from. Windows path facts (case, junctions, short names) are not checked against Microsoft documentation in this pass; they are handled by canonicalising where the path exists and plain normalised text otherwise.

## Test plan

- Poisoning (core, pure): a hijacked session that reads Documents, dotfolders and AppData 1000 times, finishing 'clean', leaves hard features unestablished; a later `judge` on a ready profile still returns Some. Fails if hard features are ever learned by observation.
- Never-normal: sample paths shared with the analyzer's sensitive-path tests (.ssh\id_rsa, .aws\credentials, .env, *.pem, wallet.dat, Login Data) never enter a profile, even with an empty Assessment (assess stub) and even when the session is clean; POST /normal for those keys returns 400.
- Unclean sessions are dropped whole: table of one injection / tainted-then-cleared / block / ask answered no / ask timeout / pause / alert at Medium / risky trust per case; profile counts do not change.
- Volume: one session with 10 000 actions counts as one session; 5 sessions on one day stays below 'ready' (needs 2 days); 4 sessions never ready.
- Maturity gate: a learning profile never returns Some from judge and never raises a sandbox alert; the 5th session on a 2nd day turns it ready.
- Exact unusual: table of actions (read Documents, write sibling folder, new MCP server, first delete, one new program, three new soft values in 10 minutes, three spread over an hour) with expected result and text; project/toolchain zones are never unusual; the text contains only template words and validated names.
- Hostile text: a target with newlines, ANSI codes, 'user_ok', '[ready]', 10 000 distinct invented program names, names outside `[a-z0-9._-]{1,40}` changes no state beyond caps and creates no 'normal'.
- Only stricter: property test over random assessments, profiles and sessions: final rule >= assess rule; with `Rule::Block` input judge and check are not consulted; anomaly cannot lower taint or trust escalations.
- One question: with a mock G pipeline where anomaly, L and S all fire on one action, exactly one ask is created, with the anomaly sentence; the other two appear only in details.also; after yes, the same key is not asked again in the session; the 4th anomaly ask in a session is suppressed and recorded.
- Replay and tamper: folding the same event list twice gives equal profiles; editing profiles.json (WARDEN_HOME temp folder) makes the digest differ from `anomaly.snapshot`, which triggers a refold from the log and an identical profile; broadcast lag triggers a refold.
- Sandbox fixture: replayed tool.request / process.start / mcp.call events for a ready sandbox profile raise one Medium `unusual_behaviour` alert per feature, none for sensitive paths or denied results (no duplicate with the analyzer rule), and never a pause.
- Routes on test daemon port 7899 with a temp data folder and WARDEN_HOME: GET/PUT config, POST/DELETE normal, reset, auth required, never-normal key refused. No real tool settings, registry, autostart or Ollama touched; the session history is built from fixture events, not from real Claude Code.

## Cut first if time runs short

