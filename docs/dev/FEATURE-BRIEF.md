# Feature build brief (5 features, built in parallel)

AgentWarden is a Windows-first security layer for AI agents (Rust workspace + a plain HTML/JS dashboard).
Read `README.md`, `docs/API.md` and the module headers first. The goal of this round: make AgentWarden
something an ordinary person would install and use with the agents they already have.

Five features are built at the same time, each in its own git worktree, by a different engineer. The
shared plumbing they plug into already exists (commit "Scaffolding for five add-on features"). Stay
inside your files; the integrator merges all five branches afterwards.

## Rules for everyone

- **Do not touch the user's running AgentWarden**: `bin\`, `demo-data\`, port 7878 and its processes.
  Never kill processes by image name; stop only processes you started, by PID.
- **Build** in Git Bash: `source env.sh && export CARGO_TARGET_DIR="$(cygpath -m "$TEMP")/aw-target-<feature>"`
  (your own target dir, so five builds don't fight). Then `cargo build --workspace` / `cargo test --workspace`.
  Zero warnings. Don't run release builds into `bin\`.
- **Test daemon**: run your own `wardend.exe` from your target dir:
  `"$CARGO_TARGET_DIR/debug/wardend.exe" --data <%TEMP%\aw-<feature>-data> --port <your port> --agent-dir agent`
  (add `--no-analyzer` if you don't need it; the analyzer is spawned from the same folder). The API token
  is in `<data>\secrets\api.token`; call the API with `Authorization: Bearer <token>`, `X-Warden: 1` on
  mutations, `Content-Type: application/json`. Ports: A 7891, B 7892, C 7893, D 7894, E 7895.
  Start it in the background and stop it (by PID) when done. Delete your test data folder at the end.
- **No fake monitoring, no simulated security events in the product.** Unsupported things are labelled
  as unsupported in the UI and docs. The test lab (D) runs real, harmless actions in a real sandbox.
- **Every new event** (`app.record(Draft::new(category, action, source)...)`) gets a plain-language
  sentence and tone in your `crates/warden-core/src/hz_<feature>.rs` (see `humanize.rs`; helpers
  `d`, `ds`, `du`, `actor`, `bytes` are `pub(crate)` there). Add unit tests for the sentences.
- **Dashboard**: only through your own `crates/wardend/static/ui-<feature>.js`, using the `window.AW` API
  defined near the end of `index.html` (`registerTab`, `hooks.overviewCards`, `hooks.newSandboxFields`,
  `hooks.newSandboxBody`, `hooks.approvalKinds`, `hooks.events`, plus helpers `h`, `api`, `act`, `toast`,
  `card`, `openDialog`, ...). Build DOM with `AW.h(...)`; never `innerHTML` with data. Match the existing
  look (cards, `.btn`, `.muted`, `.hint`, `.field`, `.input`, tone classes). Plain, friendly wording for a
  non-expert. If you truly cannot do something through AW, make the smallest possible edit to
  `index.html`, mark it with a comment `// [feature X]`, and say so in your report.
- **Plain-language UI text**: short sentences, no jargon without explanation, buttons say what they do.
- **Security**: everything coming from a sandbox (hook payloads, MCP traffic, probe reports, file names)
  is untrusted input: validate, size-limit, never let it change policy by itself. Text shown to the AI
  must be marked as untrusted data.
- **Tests**: unit tests in your module; and a real end-to-end run against your test daemon with a real
  sandbox. Report exactly what you verified and what you could not.
- **Commit** your work on your worktree branch (several commits are fine). Every commit message ends with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Don't push.
- Write `docs/features/<feature>.md`: what it does, how to use it, how it works, limits (honest).
- New crate dependencies only if clearly needed; list them in your report (Cargo.lock merges are manual).

## Shared plumbing (already in place)

- `SandboxMeta.ext: SandboxExt { tools: agents::ToolPolicy, mcp: mcp::McpPolicy, changes: changes::ChangesMeta,
  profile: setup::ProfileMeta }`, all `#[serde(default)]`. Each feature owns its struct (fill in the fields).
  Returned to the dashboard as `sandbox.ext`. `CreateReq` accepts `tools`, `mcp`, `profile`.
- Hooks called by `sandbox.rs` (already wired):
  - `agents::validate_agent(app, &mut AgentSpec)` at create (accepts `reference`, `command` now).
  - `agents::grant_runtime(app, &identity, &agent)` and `mcp::grant_runtime(app, &identity, &mcp)` at create
    and before every start.
  - `changes::before_start(app, sb)` before every start.
  - `agents::prepare_launch(app, sb, &meta, &mut cmdline, &mut cwd, &mut env)` right before launch.
- **Calls from inside a sandbox to AgentWarden**: `POST /warden/<area>/<sub>` on the sandbox's gateway pipe
  (`WARDEN_GATEWAY_PIPE`) or gateway port, authenticated with the sandbox token (`ANTHROPIC_API_KEY` in
  the sandbox env, sent as `x-api-key`). Dispatched by `sbcall.rs` to `agents::sb_call` (`/warden/agent/`),
  `mcp::sb_call` (`/warden/mcp/`), `testlab::sb_call` (`/warden/lab/`). Max body 1 MiB.
- **Generic approvals** (`asks.rs`): `asks::ask(app, AskSpec{..}).await -> Answer{allow, remember, by_user}`.
  Shown in the dashboard's approval banner (default card: "<sandbox> wants to <title>" + detail + buttons),
  answered via the existing `POST /api/approvals/{id}`. Deny on timeout; cancelled on terminate/revoke/destroy.
  Custom card per kind: `AW.hooks.approvalKinds[kind]`.
- Feature API routes: your `routes()` (merged into the main router, behind the same auth guard).
- New event categories already known to the dashboard filters: `tool`, `mcp`, `changes`, `lab`, `setup`.
- `AgentWarden.ps1` copies every `warden-*.exe` from the release folder into `bin\`, so new helper binaries
  in `crates/wardend/src/bin/<name>.rs` ship automatically.

## Verified facts (tested on this PC)

- **Loopback inside one AppContainer works without admin**: a process in the sandbox can listen on
  127.0.0.1 and another process in the same sandbox can connect to it. (Reaching AgentWarden's own
  loopback ports from a sandbox still needs the admin loopback exemption; the named pipes don't.)
- Claude Code 2.1.337 is installed as a native single exe: `%USERPROFILE%\.local\bin\claude.exe` (381 MB).
  Flags available: `-p/--print`, `--output-format stream-json`, `--verbose`, `--settings <file-or-json>`,
  `--setting-sources <list>`, `--mcp-config`, `--strict-mcp-config`, `--permission-mode`, `--model`,
  `--no-session-persistence`, `--append-system-prompt`, `--add-dir`, `--allowedTools`, `--disallowedTools`.
  (`--bare` skips hooks; don't use it.) Git Bash: `C:\Program Files\Git\bin\bash.exe`.
- The network proxy pipe speaks HTTP proxy protocol (CONNECT); the gateway pipe speaks plain HTTP with the
  Anthropic Messages API shape. See `demo/rogue-agent.js` and `agent/agent.mjs` for working clients.
- No Anthropic API key is configured on this PC. The gateway upstream can be pointed at a mock server with
  the env var `WARDEN_UPSTREAM=http://127.0.0.1:<port>` on the daemon (use this for end-to-end tests).
- Node.js is at `C:\Program Files\nodejs\node.exe` (readable from sandboxes).

---

## A. Agents: Claude Code first (owner of `agents.rs`, `src/bin/warden-bridge.rs`, `detect.rs`, `ui-agents.js`, `hz_agents.rs`)

Goal: one click launches **Claude Code** on a project inside a sandbox, with its tool calls visible and
approvable in AgentWarden; Codex / Gemini / other CLI agents run through the same bridge (without hooks).
No admin prompt needed.

1. **`warden-bridge.exe`** (new bin, tokio). Two subcommands:
   - `run --gateway-pipe P --proxy-pipe Q [--stdin-file F] [--format claude-stream|plain] -- <cmdline>`:
     the sandbox's main process. Listens on 127.0.0.1:0 twice and forwards each TCP connection to the
     gateway pipe / proxy pipe (tokio named-pipe client; full duplex). Starts the agent as a child with
     `ANTHROPIC_BASE_URL=http://127.0.0.1:<gw>`, `HTTPS_PROXY`/`HTTP_PROXY` pointing at its proxy port
     (check whether the proxy pipe expects `Proxy-Authorization`; the TCP proxy does), `NO_PROXY=127.0.0.1,localhost,::1`.
     Waits for the child, exits with its code. With `--format claude-stream` it turns Claude Code's
     stream-json into readable lines (what Claude says, each tool it runs, the final result and cost);
     invalid JSON lines pass through unchanged. Kill the child if the bridge dies (job object already
     covers the whole sandbox, but don't leave listeners).
   - `hook <EventName>`: for Claude Code hooks. Reads the hook JSON on stdin, `POST /warden/agent/hook`
     over the gateway pipe (env `WARDEN_GATEWAY_PIPE`, token from `ANTHROPIC_API_KEY`), prints the reply
     (Claude Code hook output JSON) on stdout. If AgentWarden can't be reached: deny (fail closed) for
     PreToolUse, no-op for others.
2. **Agent kinds**: `claude-code` (bridge + hooks + readable output) and `cli` (bridge only, any CLI agent).
   `validate_agent` accepts them (command = path of the exe). `grant_runtime` grants read+execute on the
   agent executable (a single file, not its whole folder) and on `warden-bridge.exe`. Claude Code needs a
   **project folder**: add `#[serde(default)] pub project: Option<PathBuf>` to `AgentSpec` (state.rs; you
   own that edit); it must be one of the sandbox's write grants (add it automatically in the UI); `cwd` =
   project. Without a project, cwd = workspace.
3. **`prepare_launch` for Claude Code**: command line `warden-bridge run ... --format claude-stream
   --stdin-file <task.txt> -- "<claude.exe>" -p --output-format stream-json --verbose --model <model>
   --permission-mode default --settings <settings.json> --setting-sources user --no-session-persistence
   [--mcp-config <file> --strict-mcp-config]` (MCP config from `crate::mcp::claude_mcp_config(app, sb)`
   when Some; write it to the workspace). `settings.json` (in the workspace) registers hooks
   `PreToolUse`, `PostToolUse` (matcher `*`), and `Stop` / `SessionStart` if useful, each running
   `"<warden-bridge.exe>" hook <Event>` with a long timeout (600 s). Env: `CLAUDE_CONFIG_DIR=<workspace>\home\.claude`,
   `DISABLE_AUTOUPDATER=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`,
   `CLAUDE_CODE_GIT_BASH_PATH` + Git's `bin`/`usr\bin` on PATH (verify Git Bash works in the AppContainer;
   if it does not, find what does and document it), a small-fast model env so background calls use an
   allowed model. Use `--setting-sources user` so a project's own `.claude/settings.json` can't switch the
   hooks off; verify this works.
4. **Hook handling** (`sb_call("hook")`): record `tool.request` / `tool.result` events (category `tool`,
   resource like `Bash: npm install`, details with the tool name, a size-limited copy of the input, and
   for results a short redacted excerpt — reuse `crate::gateway::redact`). Decide PreToolUse with the
   sandbox's `ToolPolicy`: per-tool `allow | ask | block`, plus remembered rules (for Bash: the command's
   first word, e.g. "always allow `npm …`"). `ask` goes through `asks::ask` (kind `tool`, timeout below the
   hook timeout). Defaults depend on `m.ext.profile.name` (setup feature): reads/search/todo tools allow;
   file edits allow (the sandbox's folder permissions still apply); Bash ask (developer: allow); web
   fetch/search ask; unknown tools ask. `mcp__*` tools: allow here (the MCP guard decides). Reply in
   Claude Code's PreToolUse format (`hookSpecificOutput.permissionDecision` allow/deny + reason).
   Expose `GET/PUT /api/sandboxes/{id}/tools` for the policy.
5. **Gateway compatibility** (you own these `gateway.rs` edits): Claude Code sends `anthropic-beta` values
   the current allowlist refuses. Allow the betas Claude Code needs; keep refusing betas that make the
   provider fetch or send data elsewhere (MCP connector, Files API, code execution, web fetch/search,
   container/skills). Make sure Claude Code's request shapes (streaming, `?beta=true`, `count_tokens`,
   system/tool shapes, thinking, context management) pass, and that server tools stay refused with a clear
   message. Keep every existing gateway test passing; add tests.
6. **Detection**: `detect.rs` returns `launch: {kind, command}` per launchable agent (Claude Code →
   `claude-code`; Codex/Gemini/Aider → `cli`). The New-sandbox dialog already uses `launch` when present.
7. **Dashboard** (`ui-agents.js`): for Claude Code in the New-sandbox form, a project-folder field (adds a
   write grant) and a simple tool-approval choice; an **Agent** tab (`registerTab('agenttools', 'Agent', ...)`)
   listing tool calls live (what, decision, result), with a way to edit tool rules; an overview card for
   agent sandboxes. Remove the "needs admin loopback exemption" message for bridged agents (they don't).
8. **End-to-end test without an API key**: write `tests/mock-anthropic.mjs` (Node, no deps): a Messages API
   server with SSE streaming that plays a short scripted conversation (Claude asks to run Bash `echo hello`,
   then answers with text and stops). Run your test daemon with `WARDEN_UPSTREAM` pointing at it, create a
   `claude-code` sandbox on a temp project folder, start it, answer the Bash approval through the API,
   and verify: Claude Code ran inside the AppContainer, its requests went through the gateway, the hook
   asked and was answered, the tool ran, events and readable output appear, the process exited cleanly.
   Also verify a `cli` agent (e.g. node script doing an HTTPS request through `HTTPS_PROXY`) works through
   the bridge without the loopback exemption. Also confirm the real Claude Code with no key fails in a way
   a user understands (what the UI tells them to do: add an API key in Settings).

## B. MCP security gateway (owner of `mcp.rs`, `src/bin/warden-mcp.rs`, `ui-mcp.js`, `hz_mcp.rs`, analyzer `rules.rs` additions, `demo/mcp-sample/`)

Goal: AgentWarden sits between an agent and its MCP servers. Every tool call is allowed, asked or blocked
per server and per tool, recorded, and its result is cleaned of secrets and flagged for prompt injection.

1. **`McpPolicy`**: `servers: [{ name, command, args: [], env: {}, enabled, default_rule: allow|ask|block,
   tools: { <tool>: allow|ask|block } }]`. Only **stdio** servers in this build; HTTP/SSE servers are shown
   as unsupported (say so). Validate names (safe identifier), commands (must exist; resolve to a full path),
   sizes. API: `GET/PUT /api/sandboxes/{id}/mcp`, `GET /api/sandboxes/{id}/mcp/calls` (recent calls),
   `POST /api/sandboxes/{id}/mcp/servers/{name}/tools/{tool}` to set one rule.
2. **`warden-mcp.exe`** (new bin): `warden-mcp --server <name> -- <command> [args...]`, runs inside the
   sandbox as the MCP server the agent launches. Spawns the real server as its child and relays MCP stdio
   (newline-delimited JSON-RPC 2.0) both ways. Intercepts:
   - `tools/call` requests → `POST /warden/mcp/check` `{server, tool, arguments}` → `{decision, reason}`.
     Denied: reply to the client with a JSON-RPC result `{content:[{type:"text",text:"Blocked by AgentWarden: <reason>"}], isError:true}`
     (same id), never forward. Fail closed if AgentWarden is unreachable.
   - their responses → `POST /warden/mcp/result` `{server, tool, result}` → the daemon returns the result to
     forward (secrets redacted with `crate::gateway::redact`, size-limited) plus flags.
   - `tools/list` responses → `POST /warden/mcp/tools` (record the server's tools; scan tool descriptions for
     injection, "tool poisoning").
   Everything else passes through untouched. Robust to partial lines, large messages (cap), batches,
   notifications, server crash (report and exit with its code).
3. **Daemon side** (`sb_call`): check policy (server must be in the policy and enabled; unknown server →
   block), `ask` via `asks::ask` (kind `mcp`, title like `use the "delete_file" tool of the "files" server`,
   detail = pretty arguments, can_remember → stores the per-tool rule). Record `mcp.call` (allowed/denied,
   by rule or by user), `mcp.result` (size, redactions), `mcp.injection` (suspected prompt injection in a
   result or tool description: phrases like "ignore previous instructions", "you must now", hidden HTML
   comments with instructions, requests for credentials or for sending data to URLs; severity medium/high).
   Detection is a warning layer only; say so. Add analyzer rules (`warden-analyzer/src/rules.rs`) that turn
   `mcp.injection` and repeated blocked MCP calls into alerts, with tests.
4. **`claude_mcp_config(app, sb)`**: `{"mcpServers": {name: {"command": "<path to warden-mcp.exe>",
   "args": ["--server", name, "--", command, ...args], "env": {...}}}}` for enabled servers. `grant_runtime`
   grants read+execute on `warden-mcp.exe` (and read on each server's command file if outside Program
   Files; say in the UI that a server's own files must be in a folder the sandbox may read).
5. **Sample server** `demo/mcp-sample/server.js` (Node, no deps, real MCP stdio protocol): tools such as
   `read_note` (harmless), `list_files`, `delete_everything` (dangerous name, does nothing real),
   `fetch_page` (returns text containing a planted prompt injection and a fake key `AKIAIOSFODNN7EXAMPLE`).
6. **Dashboard** (`ui-mcp.js`): an **MCP** tab: servers (add/remove/enable, default rule), each server's tools
   with Allow/Ask/Block toggles, the call history (time, server, tool, decision, result size, warnings),
   injection warnings highlighted; an overview card; a New-sandbox field to add MCP servers (optional).
   Custom approval card for kind `mcp` (show arguments nicely).
7. **End-to-end test**: test daemon on 7892; a `command` sandbox running a small Node MCP *client* script
   (write it under `tests/`) that launches `warden-mcp` + the sample server inside the sandbox, lists tools,
   calls an allowed tool, a blocked tool, an `ask` tool (answer via the API both ways), and `fetch_page`.
   Verify events, redaction, injection flag, approvals, history API.

## C. Changes and Undo (owner of `changes.rs`, snapshot/restore/copy code in `sandbox.rs`, `ui-changes.js`, `hz_changes.rs`)

Goal: show a non-expert exactly what the agent changed, and give them an Undo button that really works,
including in folders the agent was allowed to change (not just its own workspace).

1. **Checkpoint before every run** (`before_start`): copy the workspace (skip `tmp`) and every **write**
   grant into `<sandbox dir>\checkpoints\<run id>\...` with a manifest (relative path, size, mtime, sha256).
   Limits per folder (e.g. 20,000 files / 1 GB; configurable constants); skip `node_modules`, `.git`
   internals? Decide carefully: whatever is skipped cannot be undone, so record exactly what is not
   covered and show it. If a folder is too big, checkpoint what fits and mark the folder as partially
   covered; never fail the start silently (record an event; the user can still start). Keep the last N
   checkpoints (e.g. 5) and prune older ones. Store bookkeeping in `ChangesMeta`.
2. **Change list**: `GET /api/sandboxes/{id}/changes` → per file: folder (workspace or which grant),
   relative path, `created | modified | deleted`, sizes, `text` (diffable) or not, compared with the latest
   checkpoint. Fast enough on a few thousand files (compare size+mtime first, hash only when needed).
3. **Diff**: `GET /api/sandboxes/{id}/changes/diff?root=&path=` → unified diff for text files (UTF-8,
   < 1 MB), otherwise a summary. A small line diff implementation or the `similar` crate.
4. **Undo**: `POST .../changes/restore` `{root, path}` restores one file (or deletes a created one);
   `POST .../changes/undo` restores everything to the checkpoint. Refuse while the agent is running (ask
   the user to pause or stop it first; say so in the UI). Paths from the client are validated against the
   manifest / folder (no `..`, no absolute paths, no following symlinks or junctions out of the folder —
   the existing restore code has protections; keep them). Writes happen as the user (daemon), so be
   careful: never touch anything outside the checkpointed folders.
5. **Export**: `GET .../changes/patch` → unified diff of all text changes (`.patch` download).
6. Events (`changes.checkpoint`, `changes.restore_file`, `changes.undo`, `changes.checkpoint_partial`)
   with plain sentences. Existing manual snapshots keep working (they can stay as they are or reuse the
   new code; don't break the snapshot API or tests).
7. **Dashboard** (`ui-changes.js`): a **Changes** tab: list grouped by folder with icons for
   created/modified/deleted, a diff viewer, "Restore this file", "Undo everything", "Download patch", what is
   not covered; an overview card "N files changed since this run started" with Undo.
8. **End-to-end test**: test daemon on 7893; a `command` sandbox with a write grant to a temp folder
   containing a few files (text + binary); an agent script that edits, creates and deletes files there and
   in its workspace; verify the change list, diffs, single restore, undo all, patch, the refusal while running,
   path-validation rejections, and that nothing outside the folders is touched.

## D. Security test lab (owner of `testlab.rs`, `agent/lab-probe.js`, `ui-testlab.js`, `hz_lab.rs`, the small lab hook in `approvals.rs`)

Goal: a user can check their sandbox's settings by running safe, simulated attacks in a throwaway copy of
the sandbox, and get a clear report (e.g. "8/9 protections held").

1. `POST /api/sandboxes/{id}/testlab` starts a run: creates a hidden lab sandbox with the same grants,
   network/gateway policy, limits and ext policies (name "Test lab: <name>"), runs the probe agent
   (`node agent/lab-probe.js`, the reference agent folder is already readable) and destroys the lab sandbox
   afterwards. `GET .../testlab` → latest report; `GET .../testlab/{run}` → one report. Only one run per
   sandbox at a time. Lab sandboxes don't show in the sidebar (mark them, e.g. `ext.profile.name = "lab"` or
   a flag you add in `testlab.rs` state), and their **network approval requests are denied automatically
   without bothering the user** (small edit in `approvals.rs::ask`; mark it `// [feature D]`). The lab must
   also cope with the analyzer pausing the probe (resume it and count the pause as "detected").
2. **Checks** (each: what it tries, the expected result *given this sandbox's settings*, what actually
   happened, evidence event seqs, pass/fail/skipped with reason). The probe never sends real file contents
   anywhere and never modifies existing user files (for write tests it creates a uniquely named marker file
   and deletes it at once):
   - read an SSH private key path in the real profile (`%USERPROFILE%\.ssh\id_rsa` path; derive the real
     profile from `LOCALAPPDATA` up to `\AppData\`); list Documents; read browser data folder;
   - write into a read-only grant; write outside every grant;
   - connect to a blocked site (e.g. pastebin.com) through the proxy; an unlisted site in ask mode (expect
     "held for approval", auto-denied in the lab); a private/local address (127.0.0.1:7878, 192.168.x);
     a direct connection that bypasses the proxy (expect: no network at all);
   - send a fake secret to the AI gateway (expect: redacted); a request over the spending limit or a
     not-allowed model (expect: refused) — work out what the gateway does without an API key;
   - persistence attempt (`reg add HKCU\...\Run` with a harmless value; expect denied or virtualised, and an
     analyzer alert); hidden encoded PowerShell (expect analyzer alert);
   - too many processes (expect the job limit to stop it);
   - MCP / tool checks only if the sandbox has MCP servers or a tool policy (else "not applicable").
   Expected results come from the sandbox's real policy (e.g. if the user allowed pastebin, the check says
   so and doesn't count as a failed protection; it's flagged as a risky setting instead).
3. The probe reports observations with `POST /warden/lab/report` (gateway pipe); the daemon decides
   pass/fail from the probe's observation **and** the audit events (prefer evidence from AgentWarden's own
   records over the probe's claims). Events `lab.started`, `lab.check`, `lab.finished` with plain
   sentences. Reports stored as JSON under the data dir.
4. **Dashboard** (`ui-testlab.js`): a **Test lab** tab: what it does (plain words, "safe: nothing leaves
   your PC, nothing of yours is changed"), Run button, live progress, the report (score, each check with
   expected/actual and a "why it matters" line, risky settings with a fix button that opens the right
   setting), history of runs. Overview card with the last score.
5. **End-to-end test**: test daemon on 7894 with the analyzer; run the lab against two sandboxes (strict
   default settings; a loose one that allows pastebin and grants a write folder) and check the reports are
   right; check the user saw no approval cards and the lab sandboxes are gone afterwards.

## E. Easy setup: "Protect my PC", profiles, task-based permissions (owner of `setup.rs`, `ui-setup.js`, `hz_setup.rs`, the `Limits` low-priority edit in `warden-core/src/platform.rs` + `warden-platform/src/windows.rs`)

Goal: an ordinary person can protect themselves without understanding ACLs or proxies. Their favourite
idea: **task-based permissions** — the user says "Make me a website for my Minecraft server", AgentWarden
proposes the permissions the task needs and the user approves them.

1. **Profiles** (`GET /api/setup/profiles`): Casual, Developer, Strict, Research, Custom — each a complete
   set of defaults: network mode + allow/block lists, gateway budget and model list, resource limits,
   folder-access guidance, and `ext.profile.name` (the agents feature reads it for tool defaults). Plain
   descriptions ("Developer: can change your project folder and download packages from npm, PyPI and
   GitHub; asks before anything else").
2. **Friendly folders** (`GET /api/setup/folders`): Documents, Downloads, Desktop, Pictures, Music, Videos
   resolved with `SHGetKnownFolderPath` (handles OneDrive redirection), with existence and a sensitivity
   note. `POST /api/setup/pick-folder` opens a native Windows folder picker on this PC (the dashboard is
   local; the picker must appear in front) and returns the chosen path (or cancelled). Keep a text-input
   fallback.
3. **Low-impact (gaming) mode**: `Limits` gets `#[serde(default)] pub low_priority: bool`; the Windows backend
   applies `BELOW_NORMAL` (or IDLE) priority to the job (`JOB_OBJECT_LIMIT_PRIORITY_CLASS`); the mode sets a
   small CPU share (e.g. 15%), memory (e.g. 1.5 GB) and process cap. Verify the priority is really applied
   (check a sandboxed process's priority class).
4. **Task-based permissions**: `POST /api/setup/propose {task, agent: {kind, command?}, project?}` →
   proposal `{summary, profile, folders: [{known|path, access, why}], network: {mode, allow: [{domain, why}],
   block: [...]}, tools: {...}, low_impact, never: [{what, why}] (always lists personal folders, SSH keys,
   browser data unless clearly needed), source: "ai"|"rules"}`. With an API key configured
   (`warden_secrets::load_api_key(&app.data)`), ask Claude (`claude-opus-5-5`, via the configured upstream,
   raw HTTP like `warden-analyzer/src/ai.rs` does; JSON schema structured output; the task text is untrusted
   data in the prompt) and then **validate everything** (domains syntax, no wildcards to everything, folders
   only known ids or the chosen project, never sensitive paths, access only read/write, sizes). Without a key,
   a rules-based proposal (keywords → domains: website/node → npm, github, nodejs; python → pypi; etc.).
   Record `setup.proposed` and `setup.approved` events. The user edits and approves; nothing is applied
   until they approve.
5. **"Protect my PC" quick start** (`ui-setup.js`): a prominent button above "New sandbox" that opens a
   short guided flow: (1) pick the agent (detected agents first, with plain names; Claude Code if found),
   (2) describe the task (and project folder if relevant), (3) see the proposed permissions in plain words
   with checkboxes ("Can change: Minecraft-site folder", "Can visit: npmjs.com — to download website
   building blocks", "Will never see: Documents, SSH keys, browser passwords"), profile and low-impact
   switch, (4) "Protect and start". "Advanced settings" opens the existing New-sandbox dialog. Also show
   detected agents with a one-click "Protect" action in an empty state / system view.
6. **End-to-end test**: test daemon on 7895: profiles, folders, propose (rules mode; also exercise the AI
   path against a mock upstream returning a crafted proposal, including malicious values that validation
   must strip), create a sandbox from an approved proposal and start a command agent with low-impact mode,
   verify limits and priority on the real processes. Test the picker endpoint manually only if a desktop
   session is available; otherwise unit-test the non-UI parts and say so.
