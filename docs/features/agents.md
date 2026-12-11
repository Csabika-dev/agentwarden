# Agents: Claude Code and command-line agents

AgentWarden can run real coding agents inside a sandbox, not only its own reference agent.
Claude Code is supported first and best. Any other command-line agent (Codex, Gemini CLI,
aider, a Node or Python script) can run as a **command-line agent** with the same network
and AI-gateway protection, but without per-tool checks.

## What it does

- **Runs Claude Code in a sandbox.** Claude Code runs in an AppContainer with no capabilities,
  inside a Job Object. It can change only the project folder you give it. Its internet traffic
  goes through AgentWarden's proxy, and its AI calls go through AgentWarden's AI gateway, which
  holds your API key and meters spending. Claude Code never sees your key: it gets a
  per-sandbox token that works only with the gateway.
- **Checks every tool call.** Before Claude Code runs a command, changes a file or fetches a web
  page, AgentWarden decides whether the call can go ahead, must wait for your approval, or is
  blocked. The decision uses the sandbox's tool settings:
  - Presets:

    | Preset | Read and search | Edit files | Run commands | Web | Other tools |
    |---|---|---|---|---|---|
    | careful | allow | ask | ask | ask | ask |
    | balanced | allow | allow | ask | ask | ask |
    | developer | allow | allow | allow | ask | ask |
    | trusting | allow | allow | allow | allow | ask |

    MCP tools are allowed here because AgentWarden's MCP guard checks them.
  - Rules for single tools.
  - Rules for commands by their first word, for example "`npm` commands: allow" or
    "`git` commands: block".

  When you answer an approval with "Always", a rule is added. A block rule on a command applies
  to every part of a chained command (`a; b`, `a && b`, `a | b`). An allow rule applies only to
  one simple command.
- **Shows what the agent is doing in plain words.** The agent's output is turned into readable
  lines ("Tool: PowerShell - npm test", "Result: ...", "Finished: ..."). Every tool call and its
  result appears in the activity feed and on the sandbox's **Agent** tab.
- **Finds installed agents.** The setup screen lists Claude Code, Codex, Gemini CLI, aider, Node
  and Python, and says how each one can be launched.

## How to use it

1. Add your Anthropic API key in **Settings > API key**. The key stays in AgentWarden; agents
   never get it.
2. Choose **New sandbox** and set the agent to **Claude Code**.
   - **Project folder:** the only folder Claude Code may change. It is added under Folder
     access with "write".
   - **Tool approvals:** pick a preset, or keep "Automatic", which follows the sandbox profile:
     strict gives careful, developer gives developer, anything else gives balanced.
   - **Task:** what Claude Code should do.
3. Start the sandbox. When Claude Code wants to do something the settings say to ask about, an
   approval appears. "Allow once" and "Deny" apply to this call only. "Always allow" and
   "Always block" add a rule.
4. Open the sandbox's **Agent** tab to see every tool call, its decision and its result. Change
   the preset or the rules there and choose **Save**.

**Command-line agents:** set the agent to **Command-line agent** and enter the command line, for
example `codex exec --skip-git-repo-check` or `node my-agent.js`. The agent gets these:
- `HTTPS_PROXY` and `HTTP_PROXY`, pointing to AgentWarden's proxy.
- `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY`, pointing to the AI gateway with the sandbox
  token.

If the agent sends its traffic through these settings, every request is checked and recorded.
It does not need the loopback exemption.

API: `GET /api/sandboxes/{id}/tools` returns the tool settings, the defaults and the presets.
`PUT /api/sandboxes/{id}/tools` with `{ "preset": "...", "tools": {...}, "commands": {...} }`
replaces them. See `docs/API.md` for the rest of the API.

## How it works

- **The bridge (`warden-bridge.exe`).** A small program that runs inside the sandbox. It has two
  subcommands:
  - `warden-bridge run` opens loopback ports *inside* the sandbox and forwards them to the
    sandbox's proxy and gateway named pipes, so the agent can use plain `http://127.0.0.1:...`
    addresses. An AppContainer normally cannot connect to the host's loopback, and lifting that
    needs an administrator. With the bridge, no exemption is needed.
    - It starts the agent with the right environment.
    - It formats Claude Code's `stream-json` output into readable lines.
    - It exits with the agent's exit code.
    - If the gateway refuses because no API key is set, it adds a line telling the user to add
      the key in Settings.
  - `warden-bridge hook <Event>` is Claude Code's hook command. It sends the hook's input to
    AgentWarden (`/warden/agent/hook`, authenticated with the sandbox token) and prints the
    answer. For `PreToolUse` it **fails closed**: if AgentWarden cannot be reached or answers
    badly, the tool call is denied.
- **How Claude Code is started.**
  - Command line: `claude -p --output-format stream-json --permission-mode default` with these
    options:
    - `--settings <inline JSON>` registers AgentWarden's hooks: PreToolUse, PostToolUse,
      PostToolUseFailure and SessionStart.
    - `--setting-sources user` means settings files in the project, such as
      `.claude/settings.json` or `settings.local.json`, are not loaded. A project cannot switch
      the hooks off with `disableAllHooks` or pre-allow tools. This was tested with such files in
      the project: the hooks still ran.
    - `--strict-mcp-config` with AgentWarden's MCP configuration.
  - Claude Code's user settings folder is in the sandbox workspace (`CLAUDE_CONFIG_DIR`). If a
    `settings.json` appears there, for example one the agent wrote in an earlier run,
    AgentWarden moves it aside before the next start and records `tool.settings_ignored`.
  - Non-essential traffic, telemetry and the auto-updater are switched off.
  - All model aliases point to the sandbox's model, so background calls stay within what the
    gateway allows.
- **The project folder as a drive letter.** While Claude Code runs, the project folder also
  appears as a free drive letter (Z:, else Y:, ... P:), made like `subst`. Claude Code works in
  that drive.
  - Why: inside an AppContainer, the folders above your project, such as `C:\` and `C:\Users`,
    cannot even be examined. Claude Code's file tools refuse paths whose parent folders they
    cannot examine. Windows PowerShell cannot start programs from such a folder ("Cannot find
    drive ... FileSystem"). At the root of a drive there is nothing above the project.
  - The drive gives no extra access: the sandbox reaches the same folder with the same grant.
  - AgentWarden removes the drive when Claude Code exits. This is recorded as
    `tool.project_drive`.
- **Commands run with PowerShell, not Git Bash.** Git Bash (MSYS2) cannot start inside an
  AppContainer: `bash.exe` fails with 0xC0000142. Claude Code finds Git Bash on its own, so
  AgentWarden turns its Bash tool off (`--disallowedTools Bash`) and turns on Claude Code's
  PowerShell tool (`CLAUDE_CODE_USE_POWERSHELL_TOOL=1`).
  - `git.exe` from `Program Files\Git\cmd` is on `PATH` and works.
  - Claude Code's usual `cmd.exe` wrapper crashes in the sandbox (0xC0000005), so it is off
    (`CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER=1`).
  - Hooks are started without a shell.
- **Node.js inside the sandbox.** The Node.js installer gives its folder permissions without
  "ALL APPLICATION PACKAGES", so no sandbox can start the installed `node.exe`.
  - AgentWarden copies the Node.js folder once into its data folder (`runtime\node-...`, about
    100 MB) and lets each Claude Code or command-line sandbox read that copy.
  - The copy comes first on `PATH`, so `node`, `npm` and `npx` work.
  - A command-line agent started with the installed `node.exe` is started with the copy.
  - `NODE_OPTIONS` gets `--preserve-symlinks --preserve-symlinks-main`. Without them Node
    examines every folder above a script, and npm fails.
- **Grants.** AgentWarden adds read and execute permission for the sandbox on these files:
  - The bridge.
  - `claude.exe`.
  - The Node.js copy.
  - A command-line agent's program or npm package.

  It removes them when the sandbox is destroyed.
- **Tool decisions.** The `PreToolUse` payload is untrusted. It is size-limited and validated,
  secrets are redacted, and it is recorded as `tool.request` with the decision and the reason.
  - An "ask" decision goes to AgentWarden's approvals: it shows in the dashboard and in
    `/api/approvals`, and waits up to 9 minutes. Claude Code's hook timeout is 10 minutes.
  - Results are recorded from `PostToolUse` and `PostToolUseFailure` as `tool.result`, with a
    short redacted excerpt.
  - Nothing that comes from the sandbox can change the tool settings. Only your answers and
    your edits can.
  - Once a sandbox is stopped, has exited, is revoked (disconnected) or has AI access off, every
    tool check is answered "no" and no new question reaches you. An answer you give to an older
    question is then recorded but not applied. If the hook stops waiting, its question is removed
    from the dashboard. See [gateway.md](gateway.md).
- **Gateway compatibility.**
  - The AI gateway accepts the `anthropic-beta` values Claude Code sends, for example
    `claude-code-*`, `interleaved-thinking-*`, `context-management-*`, `fine-grained-tool-streaming-*`
    and `prompt-caching-*`.
  - Every beta that is not on the list is still refused. This includes the betas that would
    let the provider reach the internet or run code for the agent (`web-fetch`, `web-search`,
    `code-execution`, `mcp-client` and similar). Provider-side tools of those kinds are refused
    too (web search, web fetch, code execution, remote MCP, tool search).
  - Refusals carry `x-should-retry: false`, so Claude Code stops at once instead of retrying for
    minutes. Waiting for a budget, or an unreachable provider, carries `x-should-retry: true`.

## Limits (honest)

- **The tool checks are reported by the sandbox itself.** The hooks run inside the sandbox,
  started by Claude Code. They cannot be switched off by project or user settings files (see
  above). But a modified or compromised `claude.exe` could skip them. The real boundary is still
  the sandbox: the AppContainer, the folder grants, the network proxy and the AI gateway apply to
  everything the agent does, whether a tool call was reported or not.
- **Command rules are a convenience, not a boundary.** They look at the first word of each part
  of a command. A command can start a program in ways the rules do not see, for example
  `& 'npm'`, `cmd /c npm` or a script file. Use "careful" or "balanced" if you want to see every
  command.
- **No Bash tool.** Claude Code uses PowerShell (Windows PowerShell 5.1) for commands in a
  sandbox, because Git Bash cannot start in an AppContainer. Prompts and habits that assume Bash
  syntax may need a second try. Git Bash utilities (`ls`, `grep`, `sed` from MSYS2) are not
  available. `git.exe` is.
- **Files outside the project.** Claude Code refuses to read files whose parent folders it cannot
  examine, which is everything outside the project drive except the Windows folder. This is in
  addition to the sandbox's own denial. Folders granted read-only outside the project are
  readable by commands, for example `Get-Content`, but Claude Code's Read tool may refuse them.
- **A drive letter appears while Claude Code runs.** It is visible in Explorer for the duration
  of the run. If AgentWarden itself stops while Claude Code runs, the drive stays until you sign
  out, or until you remove it with `subst Z: /D`. If all letters from P: to Z: are in use, Claude
  Code cannot start. A disconnected network drive whose letter looks free is skipped only if
  `subst` refuses it.
- **Command-line agents get no per-tool checks.** Codex, Gemini CLI, aider and scripts have no
  hook interface that AgentWarden uses yet. For them, AgentWarden enforces the network, the
  gateway and the folders, but does not see their individual tool calls. The Agent tab says so.
- **Only the native Claude Code build.** The npm build (`claude.cmd` running Node) is detected
  but not launchable as a Claude Code agent. Install the native build.
- **Programs in Program Files.** A program whose folder does not allow "ALL APPLICATION
  PACKAGES" cannot be started in any sandbox, and AgentWarden cannot change that without an
  administrator. Node.js is handled with the copy described above. Other such programs, as
  command-line agents, will fail with "Access is denied". The setup screen does not yet warn
  about this. The failure shows in the agent's output when it starts.
- **The Node.js copy uses about 100 MB** of disk space in AgentWarden's data folder. It is made
  again when Node.js is updated.
- **Claude Code's own cost estimate** in the summary line is Claude Code's guess. The gateway
  meters the real cost.
- **Approvals count on the Network tab.** Tool approvals are counted in the dashboard's existing
  approvals counter on the Network tab, as well as on the Agent tab.

## Tests

- Unit tests:
  - `cargo test -p wardend agents` covers presets, decisions, shell parsing, policy validation,
    argv quoting and settings.
  - `cargo test -p wardend gateway` covers the beta allow/deny lists, server tools and
    no-retry headers.
  - `cargo test -p wardend --bin warden-bridge` covers the tokenizer, output formatting and the
    no-key hint.
  - `cargo test -p warden-core hz_agents` covers the event sentences.
- End to end, against a test daemon and the mock provider (`tests/mock-anthropic.mjs`, no API key
  needed). See the header of `tests/e2e-agents.mjs`:
  - `claude --answer allow`: Claude Code runs in the sandbox. The approval is answered through
    the API, PowerShell runs `echo hello`, and the output is readable. The project drive is
    created and removed.
  - `claude --answer deny`: the command does not run, and Claude is told so.
  - `nokey`: with no API key, Claude Code stops quickly. The output says to add the key in
    Settings > API key.
  - `cli`: a Node agent fetches a site through `HTTPS_PROXY` and reaches the gateway, with no
    loopback exemption.
