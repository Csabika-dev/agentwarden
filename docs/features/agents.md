# Agents: Claude Code and command-line agents

AgentWarden can run real coding agents inside a sandbox, not only the built-in one.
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

1. Add your Anthropic API key in **Settings > Anthropic API key**. The key stays
   in AgentWarden; agents never get it.
2. Choose **New sandbox, all options** and set the agent to **Claude Code**.
   - **Project folder:** the only folder Claude Code may change. It is added under Folder
     access with "write".
   - **When to ask you:** pick a preset, or keep "Automatic", which follows the sandbox profile:
     strict gives careful, developer gives developer, anything else gives balanced.
   - **Task:** what Claude Code should do.
3. Start the sandbox. When Claude Code wants to do something the settings say to ask about, an
   approval appears. "Allow once" and "Block" apply to this call only. "Always allow" and
   "Always block" add a rule.
   - For a command, the approval shows the whole command that will run, not a shortened
     version. A long command scrolls inside its box; read all of it before you answer.
4. Open the sandbox's **Agent** tab to see every tool call, its decision and its result. Change
   the preset or the rules there and choose **Save rules**. Save keeps rules that were added in the
   meantime by an "Always" answer: only your own changes are applied.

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
  that drive. A project folder is optional. Without one, the sandbox's own workspace is shown
  this way, and what Claude Code makes is on the sandbox's page under "Files" and "Changes".
  - Why: inside an AppContainer, the folders above your project, such as `C:\` and `C:\Users`,
    cannot even be examined. Claude Code's file tools refuse paths whose parent folders they
    cannot examine. Windows PowerShell cannot start programs from such a folder ("Cannot find
    drive ... FileSystem"). At the root of a drive there is nothing above the project.
  - Claude Code itself refuses `Remove-Item` on a file directly in the root of a drive ("system
    path ... is blocked"). In a sandbox that is the top of the project folder; in the folders
    below it, removing works.
  - The drive does not change what the sandbox may open: Windows still checks the project
    folder's own permissions.
  - A drive letter is only a name, and it can lead to a different folder later. So AgentWarden
    never works through links in a sandbox's folders (see "Links are never followed" below),
    and a sandbox gets its own letter again on its next start. A letter another sandbox has had
    is given out only when no other letter is free.
  - The drive is made last, after every check that can fail. AgentWarden removes it when Claude
    Code exits, when the start fails, when the sandbox is deleted and when AgentWarden is
    stopped with Ctrl+C. It is recorded as `tool.project_drive`, with the `project` or the
    `workspace` it leads to.
  - The alert watcher treats paths on that drive as paths in that folder.
- **Claude Code's own PowerShell script.** On Windows, Claude Code has PowerShell read each command
  before it runs, with a script of its own that it hands over encoded (`-EncodedCommand`). An
  encoded script is also how attacks hide what they do, so the alert watcher looks closely:
  - Only a script that the sandbox's own `claude.exe` hands to PowerShell is looked at this way. The
    record of a program that starts names the program that started it by its full path (`parent`),
    as Windows says it. That alone excuses nothing. (In the first moment of a run the watcher does
    not know the sandbox's `claude.exe` yet; until then only the known script below passes.)
  - The whole script is decoded and read. If it consists only of pieces on a fixed list, which can
    read a command, take it apart and print the result, it is only recorded.
  - What the rules for dangerous commands find in it is an alert that pauses the agent, as in any
    other command.
  - Any other text is an alert without a pause, once a run: a newer Claude Code may use a script
    that AgentWarden does not know yet.
  - Every other encoded script, such as one in a command of the agent, stays an alert that pauses it.
  - Seven programs start with each command, and one of them is the agent's. That one counts towards
    the alert "100 programs started within 10 seconds" (without a pause, once a run); Claude Code's
    reader, AgentWarden's hooks and the console host that Windows starts for each of them do not.
- **Links are never followed.** The agent can change everything in its workspace and in the
  folders it may write. That includes emptying a folder and turning it into a junction (a link)
  to somewhere else. Windows lets a sandbox make a junction only to a place it may write at that
  moment, but the target is stored as text, so a drive letter in it can lead elsewhere later.
  AgentWarden runs as you, so following such a link could give the sandbox access to a folder
  it was never given.
  - Before each start, AgentWarden checks the workspace, `home`, `tmp`, `task.txt`, Claude
    Code's settings folder and files, every granted folder and the project folder. It also checks
    each folder on the way to these paths that lies inside the workspace or inside a folder the
    sandbox may write (Windows follows a junction anywhere in a path, so with write access to
    `C:\code` and read access to `C:\code\lib\x`, the agent could turn `C:\code\lib` into a link).
    If one of them is a junction or symbolic link, the agent does not start. A high-severity
    `sandbox.tamper` event says which path it was.
  - The folder permissions are set through a handle that opens the folder itself, never what a
    link points to. Granting access on a link is refused. Inherited permissions do not pass
    through junctions below a granted folder (tested).
  - Restoring a snapshot first checks that the workspace folder itself is not a link (the agent
    is paused or stopped at that moment, so it cannot change this afterwards). If it is a link,
    nothing is deleted or copied, and a high-severity `sandbox.tamper` event is recorded. Links
    inside the workspace are removed, never followed.
  - Revoking, repairing and deleting do not follow a link either: the link is removed, and what
    it points to is left alone.
- **Commands run with PowerShell, not Git Bash.** Git Bash (MSYS2) cannot start inside an
  AppContainer: `bash.exe` fails with 0xC0000142. Claude Code finds Git Bash on its own, so
  AgentWarden turns its Bash tool off (`--disallowedTools Bash`) and turns on Claude Code's
  PowerShell tool (`CLAUDE_CODE_USE_POWERSHELL_TOOL=1`).
  - `git.exe` from `Program Files\Git\cmd` is on `PATH` and works.
  - Claude Code's usual `cmd.exe` wrapper crashes in the sandbox (0xC0000005), so it is off
    (`CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER=1`).
  - Hooks are started without a shell.
- **Node.js inside the sandbox (Windows).** The Node.js installer gives its folder permissions without
  "ALL APPLICATION PACKAGES", so no sandbox can start the installed `node.exe`. A per-user
  `node.exe` may sit in a general folder (for example `%USERPROFILE%\bin` or `C:\tools`) next to
  scripts, keys or settings files, which a sandbox must not read.
  - So, wherever Node.js is installed, AgentWarden copies only `node.exe`, `npm`, `npx` and
    `corepack` (their command files and their packages) once into its data folder
    (`runtime\node-...`). Each Claude Code or command-line sandbox may read that copy, never the
    folder `node.exe` came from.
  - The copy comes first on `PATH`, so `node`, `npm` and `npx` work.
  - A command-line agent started with the installed `node.exe`, and an MCP server started with
    `node.exe`, `npm` or `npx` from that folder, are started with the copy.
  - Sandboxes made by earlier versions were given read access to a per-user Node.js folder. That
    access is taken back the first time such a sandbox starts with this version (and when it is
    deleted).
  - `NODE_OPTIONS` gets `--preserve-symlinks --preserve-symlinks-main`. Without them Node
    examines every folder above a script, and npm fails.
- **Node.js inside the sandbox (Linux and macOS).** One in a folder of the system (`/usr`, `/opt`, Homebrew)
  is in every sandbox and runs from there, with `npm` and `npx`. One in your home folder (nvm, fnm,
  volta) is not in a sandbox: AgentWarden copies its `node` program, and `npm` and `npx` do not work then.
- **Grants.** AgentWarden adds read and execute permission for the sandbox on these files:
  - The bridge.
  - `claude.exe`.
  - The Node.js copy.
  - A command-line agent's program or npm package. If the program is a link (for example a
    WinGet command alias), AgentWarden grants the real file it leads to.

  It removes them when the sandbox is deleted.
- **Tool decisions.** The `PreToolUse` payload is untrusted. It is size-limited and validated,
  secrets are redacted, and it is recorded as `tool.request` with the decision and the reason.
  - An "ask" decision goes to AgentWarden's approvals: it shows in the dashboard and in
    `/api/approvals`, and waits up to 9 minutes. Claude Code's hook timeout is 10 minutes.
  - For a command, the approval shows the complete command, exactly as it will run. A command
    that cannot be shown that way is blocked instead of asked about, and Claude Code is told why:
    - longer than 4,000 characters (`decided_by: too_long`);
    - something in it looks like a secret key or password (`decided_by: hidden_text`). Hiding it
      would not be safe: the hidden part could just as well be more commands;
    - it contains invisible characters, or characters that change the order in which text is
      shown (control characters, zero-width characters, right-to-left overrides and similar;
      `decided_by: hidden_text`). Line breaks and tabs are fine.
  - For other tools, the approval shows the tool's input. Invisible characters are written out
    as `\u{...}`. Secrets in it are hidden, and the approval says so.
  - If a tool request is larger than about 900 KB, `warden-bridge` shortens its long strings
    to fit. A rule decided on shortened text might not match what would run, so a shortened
    command is always blocked (`decided_by: too_large`). Other tools are decided by their name,
    which is never shortened.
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
  - The name of a beta that is not on the list is left out of the request, and the record says so
    (`beta_left_out`). A newer Claude Code therefore keeps working, and nothing new is switched on
    before AgentWarden knows it. The list does not have the betas that would let the provider reach
    the internet or run code for the agent (`web-fetch`, `web-search`, `code-execution`,
    `mcp-client` and similar).
  - Provider-side tools of those kinds are refused, with or without such a name (web search, web
    fetch, code execution, remote MCP, tool search). This also counts for a tool that is added in
    the middle of a conversation.
  - Refusals carry `x-should-retry: false`, so Claude Code stops at once instead of retrying for
    minutes. `x-should-retry: true` comes only when trying again can help: when the provider cannot
    be reached, or when other requests hold the part of the budget that this one needs.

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
  of the run. If AgentWarden is ended without Ctrl+C (closed, killed or crashed) while Claude
  Code runs, the drive stays until you sign out, or until you remove it with `subst Z: /D`. If
  all letters from P: to Z: are in use, Claude Code cannot start. A disconnected network drive
  whose letter looks free is skipped only if `subst` refuses it.
- **Which letter a sandbox had is remembered only while AgentWarden runs.** After a restart, or
  when all other letters are taken, a letter can go to a different sandbox than before. A link an
  agent left behind that names that letter would then lead to the other sandbox's project. This
  matters only if something follows the link: AgentWarden itself does not (see "Links are never
  followed"), and the agent's own access is still checked by Windows on the folder it reaches.
  You or another program following such a link would reach the folder the letter shows at that
  time.
- **Links are checked when a sandbox starts, and before a snapshot is restored.** While the agent
  runs, it can make new links; the check before the next start catches the paths AgentWarden
  itself uses. Revoking a granted folder that lies inside another folder the sandbox may write
  does not check the folders on the way for links; at worst AgentWarden removes this sandbox's own
  permissions in the folder the link leads to. Other parts of
  AgentWarden that read the workspace (snapshots, the change list) skip links on their own.
  Hard links are not checked: Windows lets a sandbox make a hard link only to a file it may
  already change, so writing through one gives it nothing new.
- **A link that you made yourself** in place of a granted folder or the project folder also
  stops the sandbox from starting. Grant the real folder instead (AgentWarden resolves links
  when you add a folder).
- **Approvals show commands of up to 4,000 characters.** Longer commands that need your approval
  are blocked. So are commands that contain something that looks like a secret, or invisible
  characters: AgentWarden cannot show them to you in full. A command that legitimately needs a
  key must read it from a file or an environment variable. Look-alike letters (for example a
  Cyrillic "а" in place of a Latin "a") are not detected; they show on screen, but may be hard
  to tell apart.
- **Approvals for other tools may not show everything.** For a file write or a web request, very
  long input is cut short (the approval says how much is not shown), and secrets are hidden.
  These tools are decided by their name, and what they do is still limited by the sandbox.
- **Command-line agents get no per-tool checks.** Codex, Gemini CLI, aider and scripts have no
  hook interface that AgentWarden uses yet. For them, AgentWarden enforces the network, the
  gateway and the folders, but does not see their individual tool calls. The Agent tab says so.
- **Only the native Claude Code build.** The npm build (`claude.cmd` running Node) is detected
  but not launchable as a Claude Code agent. Install the native build. On Linux and macOS the same goes
  for a `claude` that is a script or leads to another program (Volta, mise, snap).
- **Programs in Program Files.** A program whose folder does not allow "ALL APPLICATION
  PACKAGES" cannot be started in any sandbox, and AgentWarden cannot change that without an
  administrator. Node.js is handled with the copy described above. Other such programs, as
  command-line agents, will fail with "Access is denied". The setup screen does not yet warn
  about this. The failure shows in the agent's output when it starts.
- **The Node.js copy uses about 100 MB** of disk space in AgentWarden's data folder. It is made
  again when Node.js is updated. Global npm packages installed next to `node.exe` (as some
  version managers do) are not copied, so they cannot be run inside a sandbox; packages in
  `%APPDATA%\npm` are handled per command-line agent, as before.
- **Claude Code's own cost estimate** in the summary line is Claude Code's guess. The gateway
  meters the real cost.
- **Where waiting tool approvals are counted.** They show in the question bar, in the header's count
  ("1 question for you") and on the Agent tab. The Network tab counts only connection
  requests.

## Tests

- Unit tests:
  - `cargo test -p wardend agents` covers presets, decisions, shell parsing, policy validation,
    argv quoting and settings. It also covers the whole command in approvals, blocking
    shortened or too-long commands, the Node.js copy holding only Node.js, drive letters staying
    with their sandbox, and command lines with an unclosed quote.
  - `cargo test -p wardend sandbox` checks that a start is refused when the workspace, the
    settings folder or the project folder is a junction.
  - `cargo test -p warden-platform grants_never_follow_links` checks, on real folders, that a
    grant on a junction is refused and that inherited permissions do not pass through a junction
    below a granted folder.
  - `cargo test -p warden-analyzer project_drive` checks that paths on the project drive count as
    inside the project.
  - `cargo test -p warden-analyzer script` checks what the alert watcher makes of encoded scripts:
    Claude Code's own, the same with something added or changed, one from another program, and one
    it does not know.
  - `cargo test -p wardend gateway` covers which betas are sent on, server tools and
    no-retry headers.
  - `cargo test -p wardend --bin warden-bridge` covers the tokenizer, output formatting and the
    no-key hint.
  - `cargo test -p warden-core hz_agents` covers the event sentences.
- End to end, against a test daemon and the mock provider (`tests/mock-anthropic.mjs`, no API key
  needed). See the header of `tests/e2e-agents.mjs`:
  - `claude --answer allow`: Claude Code runs in the sandbox. The approval is answered through
    the API, PowerShell runs `echo hello`, and the output is readable. The project drive is
    created and removed. With `--no-project` the same without a project folder.
  - `claude --answer deny`: the command does not run, and Claude is told so.
  - `nokey`: with no API key, Claude Code stops quickly. The output says to add the key in
    Settings > API key.
  - `cli`: a Node agent fetches a site through `HTTPS_PROXY` and reaches the gateway, with no
    loopback exemption.
  - `links`: plays an agent that turned its workspace, then its settings folder, into a junction
    to another folder. The start is refused with a `sandbox.tamper` event. Nothing is granted,
    written or moved through the junction, and deleting the sandbox leaves the other folder
    alone.
