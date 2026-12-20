# Roadmap design: memory

Designed read-only against the code on 2026-12-20, then checked by a security reviewer, a reality check and a failure review. **Where a finding below differs from the design, the finding wins.**

## Findings from the checks (apply these)

- **[high, reality]** Eight sources can each turn the same allowed action into a question: taint (G), anomaly (own ok_keys, budget of 3), reviewer (own 60 s cache, decided_by review, computes max() itself), memory (own 'once per session and key' store), network floor_rule, local-AI Unexpected (L), trust is_risky (S), supply's untrusted-project taint. Behaviour's order (taint > anomaly > L > S) does not know the reviewer, memory or netwatch. Each keeps its own 'already asked' memory, so the person can be asked again about the same action for a different reason.
  **Change:** G owns the one funnel. Contract in crates/warden-core/src/guard.rs: struct Escalation {source, key, floor: Rule, line}. Fixed rules first; then every escalator; strictest wins; exactly one question with at most three reason lines; decided_by is the first source in a fixed order (lockdown, self_protect, fixed rule, netwatch floor, memory, taint, anomaly, local_ai, trust, review). One Session.ok_keys and one escalation_key(&Action), both in guard.rs, not in anomaly.rs. The reviewer runs last on the merged result. Each part drops its private asked-once store and Category::Remembered and the reuse of Category::Unexpected for anomaly are not needed.

- **[high, reality]** A hijacked agent can make a good project look bad. Evidence is 'only AgentWarden's scanner', but the scanned text and the key are both under the agent's control: it writes a file with hidden instructions, reads it back (tool.injection or guard.injection at High), and the daemon then reads <repo>\.git\config, which the agent may have edited to name any remote (the project folder is writable in a sandbox and in Guard mode). The remote of a popular repository is remembered; every later session on a real clone starts tainted. Five entries per session are allowed. The same works for file hashes.
  **Change:** Evidence counts only if the file was not written by the same session or sandbox (G's change list / the sandbox checkpoint and file.create events). Read the remote once at session or sandbox start (sandbox_start_check already runs then) and use that cached value for the whole session. Add both as tests. State the remaining risk: text planted by another program is still remembered.

- **[high, failures]** A project is flagged and then tainted for 90 days. Every new High finding extends it. Someone who plants injection text in a file of a project the person really works in (or a popular dependency in the tree) makes every Guard session there start tainted, and the memory expires only if the file is gone. Each session asks on upload, delete, unknown sites. 'I checked, continue' clears only one session. Anyone who never opens the dashboard cannot dismiss it, and ends up allowing by habit.
  **Change:** After the person clears taint twice for the same entry, downgrade it automatically to warn-only (no taint). Add 'False alarm, forget this' to the in-session card, not only the dashboard. Do not extend expiry on the same `fp` seen again. Count taints caused by memory per day in the card: 'Memory started 5 sessions tainted this week'.

- **[medium, security]** The project_remote key comes from <repo>\.git\config, which the hostile repo controls. A repo that claims a legitimate remote (github.com/owner/real) and carries a High injection makes AgentWarden taint every real clone of that project. Events that name a path make the daemon hash or read it (attribution comes from tool-reported source and path). A hook caller can fabricate a High guard.injection with any path or cwd and flag a victim project or file.
  **Change:** Before creating a file or project entry the daemon re-reads the file (safe_path helper, 2 MB cap, regular file) and re-runs scan_injection itself at High. Taint a project on a remote match only when the flagged file hash is present in that project; otherwise warn only. Use no more than a note for remote-only matches. Ignore events whose path is outside the event's cwd.

- **[medium, security]** Imported entries (any file shared by someone) are counted against the same caps, and the eviction rule removes the oldest non-pinned entry. A large import with fresh last_seen evicts real local flagged entries, so a local memory is erased by a shared file. Imported site and file entries can also cause 'ask once' on ordinary sites. Labels from .git/config and imported labels are displayed.
  **Change:** Give imports their own cap (for example 200) that never evicts local entries, and let imports only create 'warn' notes: no ask floor and no taint. Validate labels against the key charset for the kind, strip credentials, and render with textContent. Show the import source and date on each entry.

- **[medium, reality]** Memory: flagged project (git remote or path) starts a Guard session tainted, reason 'memory', new fields tainted_reason and memory. Supply: projects.json state 'untrusted' starts it tainted, reason 'untrusted_project', new field taint_reason, and it wants POST /api/guard/sessions/{key}/trust to refuse (the brief says that route clears taint). Two stores, two field names, two session-start calls, two warnings for one project. Supply's key is the path only; memory's is git remote plus path.
  **Change:** Memory owns the project record and the single session-start call. Supply drops projects.json and project_untrusted and calls memory::mark_project(path, pinned_by_user). One field, taint_reason: null | injection | memory | user_marked. The trust route keeps the brief's meaning (clears the session); a user-marked project simply taints the next session again, so G's route needs no special case.

- **[medium, reality]** Three attribution and wording errors. (1) 'mcp gives mcp_command + mcp_desc' also for injected answers: a fetch or search server that returns a poisoned page would be remembered as a bad server and forced to ask in every sandbox. (2) For shared hosts the key is host/first-path-segment, which is the whole site for stackoverflow.com (/questions), npmjs.com (/package), pypi.org (/project) and reddit.com (/r). (3) 'Worst case of a false entry: one warning and one question per session' is wrong for projects: a tainted session asks about every upload, secret, run-download, system change, unknown site and delete until cleared (EVENT-BRIEF.md:114-116).
  **Change:** (1) Only where == tool_description creates mcp_command and mcp_desc entries; injected answers create nothing. (2) A fixed depth per shared host (stackoverflow /questions/<id>, npmjs /package/<name>, pypi /project/<name>, reddit /r/<sub>/comments/<id>, github and gitlab /<owner>/<repo>); a shared host with no rule is never flagged. (3) Correct the sentence in the design, the docs and the panel: 'risky steps in that project ask until you check it'.

- **[medium, reality]** Size is close to one session only with cuts, and two parts carry risk for little value this week: import (a file of hostile data that creates warnings, with its own validator and UI) and hashing files in the hook path on every Read (up to 2 MB, 20 per minute). Category::Remembered changes Category::ALL (guard.rs:52), the custom-rule map and the categories list in GET /api/guard/config.
  **Change:** Cut: import and export, file-hash lookup on Read (keep file entries only as evidence under a project), package kind, POST /api/memory/check, pinning, project_path as a separate entry type for sandboxes. No new Category: a hit is an Escalation with source 'memory' in G's funnel.

- **[medium, failures]** The consumer of the audit broadcast has no stated handling of `Lagged` (4096 buffer) or of events written before it started (startup order, daemon restart). Under a burst (many tool events) injection records are dropped silently, and memory misses exactly the findings it exists to remember. The write is batched every 2 s, so a crash loses up to 2 s of entries.
  **Change:** Persist `last_seq` in `memory.json`. On start and on `Lagged`, catch up with `audit.query` from `last_seq` and only for the three injection actions. Count lagged events in `memory.hit`/status. Write on every new flagged entry (rare) and batch only the count updates.

- **[medium, failures]** Per-action lookups run inside the hook path: hashing a read file (up to 2 MB, 20 a minute), reading `.git/config` up to 8 folders up, on possible network or cloud paths. A slow disk, antivirus scan or OneDrive file stalls the hook beyond its 50 ms budget. A new `Category::Remembered` changes the category list; an older hook binary or an existing `guard.json` might reject or mis-handle the unknown category.
  **Change:** Give the lookup a 15 ms budget and skip (no hit) when it is exceeded, logging `memory.lookup_skipped`. Skip network and cloud-placeholder paths. Give the category `#[serde(other)]` handling and a default rule on both sides, and test an old `guard.json` and a hook binary one version behind. Show the skipped count in the status.

- **[low, reality]** Exists claims: confirmed for inject.rs (:162, ATTENTION :40, severity rule :205-211), guard.rs and guard/mod.rs types, mcp.rs (seen_path :1123, SeenTool with 300-character descriptions :1199, change detection, mcp.injection :1240), sbcall.rs:37-42 (only agent, mcp, lab areas), agents.rs:773, audit.rs:637, state.rs write_atomic :220, changes/store.rs:44, trust types. Mismatch: mcp.injection has no details.source; it carries where (for example tool_description), server, tool, kinds (mcp.rs:1244). The broadcast channel drops events for a slow reader (capacity 4096, audit.rs:385), and the query window is 50,000 records. Windows: only standard file reads and renames; NTFS case-insensitivity not re-checked, as the design says.
  **Change:** For mcp.injection read details.where; on a lagged broadcast continue from the last seen seq with audit.query(since_seq) and accept a gap if it is older than the window.

## What exists today

- Prompt-injection scanner with severities and signal kinds, the only evidence source this design uses: crates/warden-core/src/inject.rs:162 (scan_injection), :39 (ATTENTION kinds), :205-211 (High = hidden_comment, invisible_text, weak signal or 3+ attention kinds; Medium otherwise)
- Guard types the lookup plugs into: Action/ActionKind (Web, Read, Mcp) crates/warden-core/src/guard.rs:61-89; Finding :92; Context.tainted :174; Category::ALL has 12 entries :52; assess and rule_for are still stubs :178-185
- Guard daemon contract: HookEvent::SessionStart{session,cwd} and Prompt crates/wardend/src/guard/mod.rs:37-47; Outcome.for_user/for_model/warning :50-62; guard::home() :21 (all paths must come from here); routes() is a stub :121
- Sandbox MCP: tool lists are scanned and remembered per sandbox in mcp-tools.json, a changed description is flagged: crates/wardend/src/mcp.rs:1123 (path), :1199 (SeenTool, description clipped to 300), :1206-1239 (changed detection and mcp.tools event), :1240-1244 (mcp.injection per poisoned tool); events and analyzer rules in docs/features/mcp.md:179-198
- Sandbox MCP server config (command, args) is held by the daemon per sandbox (SandboxMeta.ext.mcp): crates/wardend/src/mcp.rs:972 and :1035. The agent can only call /warden/agent, /warden/mcp, /warden/lab: crates/wardend/src/sbcall.rs:37-42, so a new memory area is unreachable from a sandbox
- Sandbox project folder is known to the daemon when the agent starts (project drive mapping): crates/wardend/src/agents.rs:773 (map_project_drive); docs/features/AGENTS.md says tool checks come from presets
- Live audit stream to build a consumer from: AuditLog::subscribe() crates/warden-core/src/audit.rs:637 (broadcast of 4096); events are hash-chained with seq so evidence can point at a record; App::record crates/wardend/src/state.rs:322
- Atomic JSON write helper to reuse: write_atomic crates/wardend/src/state.rs:220; data-folder lock :247; module-level static state pattern: open_calls() crates/wardend/src/mcp.rs:605
- Content hashing helper: store::sha256_file crates/wardend/src/changes/store.rs:44
- Trust score type (Subject kind tool/session/sandbox/mcp; reasons carry audit seq as evidence): crates/warden-core/src/trust.rs:7-38; the brief's trust::is_risky only makes Guard stricter (docs/dev/EVENT-BRIEF.md:197-202)
- Brief already specifies taint: after an injection, upload, secrets, run-download, system, unknown sites and deletes ask until the user clears it (EVENT-BRIEF.md:114-118); clear route POST /api/guard/sessions/{key}/trust (:70)
- Nothing exists for remembering places across sessions or tools: no memory module, store or route (searched crates/ for remote, origin, fingerprint, description hash)

## Gaps

- No persistent record of what AgentWarden found about a project, file, site, MCP server or package; every sandbox and Guard session starts knowing nothing
- No stable identity for a project across tools and clones (git remote plus path), a file (content hash), an MCP server (command key plus description hash) or a site
- Nothing consults history when a Guard session starts or an action is assessed, or when a sandbox starts or an MCP server starts or lists tools
- No way for the person to see, mark as false alarm, forget, export or import such a list
- No defence against poisoning (a good project or shared site made to look bad, flooding) or against a sandbox learning about other projects
- No agreed detail fields on guard.injection / tool.injection (source kind, path, url, cwd, severity, kinds) that a consumer can rely on; no accessor telling whether a path is inside AgentWarden's own repository
- assess cannot say 'ask because this exact thing was flagged before' in a way a custom profile cannot loosen; Category has no suitable variant

## Design

## Cross-agent security memory ("Remembered findings")

Test port 7899. New files, plus one-line registrations and a few small additive calls elsewhere.

### What it is
A small local list of places and things that AgentWarden's own scanner found a high-severity injection in, shared by every protected AI tool and every sandbox on this PC. When Claude Code in a sandbox meets a repository with hidden instructions, the repository's git remote is remembered. Later, Codex or Cursor opened on a clone of it (even at another path) starts its Guard session already tainted and the person sees one plain sentence. Memory never blocks anything by itself. The strongest thing it does is make a risky action ask once. It is not a trust score: trust (part S) scores tools and sessions from how they behaved; memory remembers places and things from what was found in them. Neither feeds the other.

### Files
- crates/warden-core/src/memory.rs (pure, no I/O): Kind, Entry, Evidence, Effect, key normalisers, expiry and merge rules, import validation. `pub mod memory;` in lib.rs.
- crates/warden-core/src/hz_memory.rs: plain sentences for memory.* events (same pattern as hz_mcp.rs); one line in lib.rs.
- crates/wardend/src/memory.rs: store, audit-stream consumer, lookups, routes. Register `mod memory;`, `.merge(memory::routes())`, and `memory::start(&app)` after the audit log opens (module-level static like mcp.rs:605, so App in state.rs is not edited).
- crates/wardend/static/ui-memory.js: `window.AW.memory = { card(), panel() }`.
- Small additive edits: mcp.rs two calls near :1239 and in the call check; agents.rs one call in the start path; part G calls listed below.

### What is remembered
Entry: {id, kind, key, label, state: flagged|dismissed|imported, first_seen, last_seen, count, evidence[<=5], expires, pinned}.

| kind | key | label | lives |
|---|---|---|---|
| project_remote | git remote normalised: lower-case host, owner/repo, no scheme, credentials or .git. Read straight from <repo>/.git/config ([remote "origin"], else any remote; max 64 KB; walk up at most 8 folders). git is never run: a hostile repository can make git run its own programs | github.com/o/r | 90 days from last evidence |
| project_path | folder canonicalised, \\?\ removed, lower-cased (NTFS ignores case). For a sandbox the real folder from its settings, never the project drive letter (agents.rs:773) | the path | 90 days |
| file | SHA-256 of content; regular files up to 2 MB; links refused | file name only | 365 days (exact hash) |
| site | host; for shared user-content hosts (built-in list: github.com, raw.githubusercontent.com, gist.github.com, gitlab.com, pastebin.com, medium.com, reddit.com, stackoverflow.com, npmjs.com, pypi.org, plus trusted_sites) the key is host/first-path-segment, never the bare host | key | 90 days |
| mcp_command | SHA-256 of lower-case program base name, NUL, args joined by NUL; environment never included | server name in that sandbox | 180 days |
| mcp_desc | SHA-256 over sorted name NUL description pairs of the server's tool list (the clipped descriptions at mcp.rs:1199) | server name | 180 days |
| package (cut first) | ecosystem:name from install commands | name | 90 days |

Evidence is only what AgentWarden's own scanner or MCP guard recorded: {ts, tool_id, source: guard|sandbox|mcp|import, severity, kinds[], seq (audit record), fp}. fp is a short hash of signal kinds plus normalised excerpt, to tell "same finding again" from "a new finding". No excerpt text is stored (attacker text, may hold secrets); the audit record at seq has the redacted excerpt. Nothing an agent says, no tool name, no trust score and no blocked action is evidence: a block says what the agent tried, not what the place is.

Creation: a consumer of AuditLog::subscribe() (audit.rs:637), so no emitter is edited.
1. Only guard.injection (G), tool.injection (R) and mcp.injection (mcp.rs:1242) at High severity. Medium creates nothing (that is the "text that only discusses injection" case).
2. Attribution by details.source so a page cannot make a project look bad: file inside the session or sandbox project folder gives file + project_remote + project_path; file outside any project gives file only; web gives site only and the project is untouched; command output with a path gives file only; mcp (sandbox) gives mcp_command + mcp_desc; anything else gives nothing.
3. Never recorded: events from test-lab sandboxes (testlab::is_lab), files inside AgentWarden's own folders or repository, demo/ samples (they contain planted injections on purpose).
4. If the project already has a flagged entry, further files add evidence to the project instead of new file entries.

### Effects (only stricter, never looser)
1. Note: imported entries, or a flagged entry past half its life. Panel only, no interruption.
2. Warn + taint: a flagged project at Guard session start starts the session tainted (part G's taint, EVENT-BRIEF.md:114-116) with reason "memory" and one plain sentence in the Protection page and tray: "Earlier, Claude Code found hidden instructions in this project (github.com/o/r, 12 Dec). Risky actions will ask until you check it." Imported entries warn but never taint.
3. Ask once: the first action in a session touching a flagged file (read, by hash), flagged site or flagged MCP server is raised to at least Ask whatever the profile or custom rule says (a fixed floor, like self_protect is a fixed block). After the answer, the same key does not ask again in that session. In a sandbox a flagged MCP server's calls are max(rule, ask).
Never: block, delete, quarantine, change a profile, change a score.

### Lookup (fast)
- Loaded once from <data>/memory.json into RwLock<Index> (HashMap<(Kind,String), id>). Lookups are in-memory reads; normalising a project costs one .git/config read, cached per cwd for 60 s.
- Guard: G calls session_check on the first event of a session that has a cwd. Per action action_check does: Web host to site key; Read paths to file hash only if the index has any file entries, only regular files up to 2 MB, at most 20 hashes per session per minute (otherwise skipped, and documented). Mcp in Guard mode is not looked up: the hook shows only a name the tool reports, never the command or descriptions, and a name is attacker-chosen.
- warden-guard.exe with the daemon off: no memory. Said plainly.
- Sandbox: at agent start memory::sandbox_start_check(sandbox_id, project) records memory.hit (shown in the activity feed and Memory card); it does not delay or stop the start, since the wall already holds. MCP: when a server starts and when its tool list arrives (mcp.rs:1239) memory computes mcp_command and mcp_desc; on a hit the server's effective rule is at least ask.

### Poisoning, flooding, reading
- Only AgentWarden's scanner events count. No memory area exists under /warden (sbcall.rs:37-42) and all /api/memory routes sit behind the dashboard sign-in, so an agent cannot write or read. memory.json is in <data>, outside every grant.
- Wrong attribution is the main attack, handled by source-based attribution. Shared hosts are never flagged whole; trusted_sites never flagged.
- Caps: 2000 entries (flagged 1500, dismissed 500); per kind: project 400, file 600, site 300, mcp 200, package 100; at most 5 new entries per session and 20 per hour; evidence 5 per entry; one evidence record per (entry, session). When full, the oldest-last_seen entry that is neither pinned nor dismissed goes, so a flood evicts the attacker's entries first.
- Worst case of a false entry: one warning and one question per session; "false alarm" ends it.
- Expiry per table; new High evidence extends; pinned never expires.
- What the model or tool is told (Outcome.for_model) names only the current project or thing, never another entry or a count.
- Import is the only other way in and is deliberately weak (below).

### Review, correct, forget
AW.memory.panel() (Settings, and AW.memory.card() on the Protection page): list newest first with a plain sentence per entry ("Hidden instructions found in this project by Claude Code, 12 Dec; seen 2 times; kept until 11 Mar"), buttons:
- This was a false alarm (dismiss): state dismissed, kept as suppression 365 days. Same fp stays quiet; a different fp reopens it as "again after you dismissed it", warn only (no taint, no ask).
- Keep (confirm): pins it; promotes an imported entry to local.
- Forget: deletes without suppression. Forget everything needs {confirm:true}.
- In a Guard session card with a memory warning: "I checked, continue" (existing trust route clears taint) and "False alarm, forget this" (dismiss). Clearing taint does not touch the entry.

### Import and export (the only sharing)
- GET /api/memory/export: file agentwarden-memory-v1 with only portable flagged local entries (project_remote, file, site, mcp_command, mcp_desc, package; never project_path, no labels with paths, no excerpts, no seq): kind, key, severity, kinds[], first_seen, expires.
- POST /api/memory/import {data, dry_run}: body max 1 MB, max 500 entries, strict schema, unknown fields dropped, key shape checked per kind, control and invisible characters stripped, strings clipped; dismissed and pinned in the file are ignored (a file cannot silence a warning); entries land as state imported, expires in 90 days, warn only, counted against caps. Never overwrites a local entry or reopens a dismissal. Imported text is shown escaped as data. No network, no sync.

### Routes (JSON, behind sign-in; none reachable from a sandbox)
| Route | Body / answer |
|---|---|
| GET /api/memory?state=&kind=&limit= | {enabled, counts:{flagged,dismissed,imported}, entries:[{id, kind, label, state, effect:"warn"\|"note", first_seen, last_seen, count, expires, pinned, portable, tools:[tool_id], evidence:[{ts, tool, source, severity, kinds, seq}]}]} newest first, limit default 200 |
| GET/PUT /api/memory/config | {enabled: bool} default true; off: nothing recorded or looked up, file kept |
| POST /api/memory/{id}/dismiss, /confirm | {} answers the entry |
| DELETE /api/memory/{id} | {} |
| DELETE /api/memory | {confirm:true} answers {removed} |
| GET /api/memory/export | file download |
| POST /api/memory/import | {data, dry_run?} answers {added, skipped:[{why}], total} |
| POST /api/memory/check (cut early) | {project?, url?, file?} answers {hits:[...]} |

Part G adds (additive) to GET /api/guard/sessions/{key}: tainted_reason: null|"injection"|"memory" and memory: null|{id, plain}.

### Events (category memory)
memory.recorded (low; {id, kind, label, tool_id, source, sandbox_id?, session?}), memory.hit (medium; {id, kind, effect, ask, tool_id?, session?}; resource is the label of the current thing only), memory.dismissed, memory.confirmed, memory.forgotten ({kind} or {all:n}), memory.imported ({added, skipped}), memory.exported ({count}), memory.reset (file damaged; kept as memory.json.bad-<time>).

### Storage
<data>/memory.json {version:1, entries:[...]}, about 1 MB at most, written with write_atomic (state.rs:220) at most once per 2 s after a change and on shutdown. A damaged file is renamed and memory starts empty with memory.reset. No file content, excerpts or secrets are stored.

### Functions other parts call
```
wardend::memory::session_check(session_key:&str, cwd:&Path) -> Option<Hit>
wardend::memory::action_check(session_key:&str, cwd:Option<&Path>, k:&ActionKind) -> Option<Hit>  // Some once per (session,key)
wardend::memory::sandbox_start_check(sandbox_id:&str, project:&Path) -> Option<Hit>
wardend::memory::mcp_rule_floor(sandbox_id:&str, server:&str) -> bool   // true: at least ask
// Hit {id, kind, effect, label, tools: Vec<String>, plain: String}
```

### Contract changes needed
1. Part G calls session_check once per session (start tainted, reason memory) and action_check in the Before path, setting rule = max(rule, Ask) regardless of profile. Needs a new Category::Remembered, fixed in the categories list. That changes Category::ALL (guard.rs:52): say so in the report. Fallback if G refuses: Category::UnknownSite for site hits only, drop the file-read ask; project taint remains.
2. G and R: guard.injection and tool.injection details carry severity, kinds[], source (file|web|command|mcp|other), path or url when known, and cwd (guard).
3. guard::is_own_path(&Path) -> bool from Context.own_paths.

### Dashboard
AW.memory.panel(): list, buttons above, Import and Export, on/off switch, one honest paragraph: "Memory only warns and makes risky steps ask. It never blocks, and it stays on this PC." AW.memory.card(): "Remembers N flagged places; M need your look." Text and shape next to colour.

### Build order
1. warden-core memory.rs: normalisers, entry, merge, expiry, caps, import validation, tests.
2. wardend memory.rs: store with load/save/reset, index, caps, routes, events, hz sentences.
3. Audit consumer with attribution and exclusions; tests with fabricated events.
4. Lookups and the four public functions; mcp.rs two calls; agents.rs one call.
5. ui-memory.js; docs/features/memory.md with the limits.
6. Join G against the stub contract (taint, ask) once G merges.

## Needs from other parts

- Part G: call memory::session_check(session_key, cwd) once per session and start it tainted with reason 'memory' (add tainted_reason and memory to the session JSON); call memory::action_check in the Before path and raise the rule to at least Ask regardless of profile or custom rules; add Category::Remembered (or accept the stated UnknownSite fallback)
- Part G: guard.injection details must carry severity, kinds[], source (file|web|command|mcp|other), path or url when known, and cwd; and provide guard::is_own_path(&Path) -> bool built from Context.own_paths
- Part R: tool.injection details must carry severity, kinds[], source, path or url when known; the event's sandbox_id is how memory finds the project folder
- Part U: call AW.memory.card() on the Protection page when present; session rows show tainted_reason 'memory' with the plain sentence and a 'false alarm' button
- Part S: ignore events of category 'memory'; no other coupling (memory never reads a trust score; trust never counts a memory hit against a tool)
- Part T: nothing new; a memory-tainted session surfaces through G's existing light and notification
- Part I: nothing
- Part L: nothing; a local AI answer can never create, dismiss or loosen an entry
- Any roadmap item on MCP description pinning: share one description-hash function with mcp_desc

## Honest limits

- It only knows what AgentWarden's own pattern-based scanner flagged at High severity. New wording gets past the scanner, so a malicious repository can be missed the first time and never remembered.
- Guard mode is cooperative: a tool that does not call the hook, or a program running as the user, can ignore a memory warning. The sandbox is the enforced wall; memory adds no enforcement to it, only information and a stricter MCP rule.
- Guard mode cannot identify MCP servers by command or description (the hook sees only a name the tool reports), so MCP memory works for sandboxes only.
- If the daemon is not running, warden-guard.exe falls back to the plain rules and memory is not consulted.
- A changed file (one byte different) has a new hash and is not recognised; a hostile project at a new git remote or a copied folder at a new path is not recognised until flagged itself. Forks and mirrors have other remotes; a project without a remote is matched by path only.
- A person can be warned wrongly: an attacker who plants injection text in a project the person really uses makes it look bad (the content is hostile, but the person may disagree), or sends an import file. The cost is one warning and one question per session; 'false alarm' ends it.
- Medium-severity findings are not remembered, which avoids false alarms from security text but also drops real weak attacks.
- File hashing on Read is limited to 2 MB, regular files, 20 per minute per session; larger files are not checked.
- Memory is per PC and per data folder; export and import is by file only, with no check of who made the file.
- Windows facts: only std file reads, hashing and rename-over writes are used; no new Windows API, no administrator rights, no driver. NTFS case-insensitive paths is standard behaviour; not re-checked against Microsoft documentation in this read-only pass (not checked).

## Test plan

- warden-core unit: normalize_remote maps https, ssh (git@host:o/r.git), credentials in the URL, mixed case and trailing .git to one key; path normalisation treats case and the \\?\ prefix as equal; site_key never returns a bare shared host; mcp_command ignores env
- warden-core unit: import validation refuses wrong version, over 500 entries, over 1 MB, bad key shapes; strips control and invisible characters; ignores dismissed and pinned from the file; imported entries have effect warn only
- wardend unit with a temporary data folder and WARDEN_HOME set: fabricated guard.injection High with source=file inside a project creates file + project_remote + project_path; source=web creates only site; Medium creates nothing; a test-lab sandbox, own paths and demo/ paths create nothing
- Cross-tool: a High tool.injection from sandbox A on a repo with a .git/config remote, then session_check for a Guard session at a different path with the same remote returns a hit and the session would start tainted (against a mock of G's contract)
- Never blocks: no code path returns Block; every hit yields at most Ask; a custom profile set to allow does not remove the Ask
- Ask once per (session, key): a second action_check on the same key returns None
- False alarm: dismiss then same fp is quiet; a different fp reopens warn-only; forget leaves no suppression; forget-all needs confirm
- Flooding: 100 distinct file hashes from one session create at most 5 entries; beyond caps the oldest non-pinned is evicted; the hourly limit holds; a flagged project takes new files as evidence, not entries
- Attribution: injection read from a web page inside a project never creates a project entry
- Expiry with an injected clock: entries disappear after their lifetime, are extended by new evidence; pinned stay
- Persistence: write_atomic is used; a damaged memory.json is renamed, memory starts empty and memory.reset is recorded
- Export/import round trip between two temporary data folders: export has no project_path and no excerpts; import lands as imported and does not taint
- Isolation on a test daemon at port 7899 (never the real one): a sandbox token calling /warden/memory/* gets 404 and /api/memory without sign-in is refused; memory.json is outside every grant
- Trust independence: folding a log with memory.* events gives the same score as without them
- MCP: a tools/list with a poisoned description records mcp_command and mcp_desc; a later server with the same command key gets effective rule ask; a benign description change alone records nothing

## Cut first if time runs short

- Package kind (npm/pip install parsing) and its lookups
- POST /api/memory/check and the 'is this known?' helper
- Pinning and the Keep button (imported entries then just expire or are forgotten)
- File-by-hash lookup on Read actions in Guard mode (keep file entries for project taint, drop the per-action ask)
- Sandbox MCP forced-ask floor (keep recording and the visible memory.hit)
- project_path entries (keep git remote only; paths are the weakest key)
- The Protection page card (keep only the Settings panel)
- Import/export last of all: it is the item's only sharing mechanism, so cut its dry_run and skip report before the feature itself
