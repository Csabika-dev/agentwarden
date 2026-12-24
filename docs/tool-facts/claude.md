# Tool facts: claude

Researched and checked against primary sources on 2026-12-20. Where the check corrects the research, the check wins. Nothing here was run against the real tool unless it says so, as [this part](#tried-with-the-real-program-when-no-hook-runs) does.

## Summary

Checked 2026-12-20 against the live docs and changelog. Latest release: v2.1.353 (2026-12-18). Nothing was run against a real Claude Code install, so all behaviour below is as documented, not tested.

FIT: Claude Code supports everything AgentWarden needs from one user-level file, %USERPROFILE%\.claude\settings.json. PreToolUse can allow, ask, deny, rewrite the input or add context. PostToolUse can add a warning or replace the output.

RECOMMENDED REGISTRATION: exec form. Put the bare .exe path in "command" with no inner quotes, and set "args". No shell is involved, so spaces need no quoting. Add "onFailure": "block" on PreToolUse, because hooks otherwise FAIL OPEN on a crash, missing exe, bad JSON or timeout. Exec form needs v2.1.139+, onFailure v2.1.295+, updatedToolOutput for built-in tools v2.1.121+.

TRUST: the docs describe no per-hook review step. Interactive sessions hold back ALL settings-file hooks, including the user's own, until the folder's workspace trust dialog is accepted. `-p`/SDK sessions treat the folder as trusted. Edits to settings.json are normally picked up live. /hooks is a read-only viewer.

COVERAGE: user-level hooks also run inside subagents (stdin then has agent_id and agent_type), in the VS Code extension and in LOCAL Code-tab sessions. Cloud sessions do not read the local settings.json.

GAPS AGENTWARDEN MUST HANDLE:
1. Files the user @-mentions are inserted with no tool call, so no PreToolUse fires. Option: CLAUDE_CODE_DISABLE_FILE_MENTIONS=1 (v2.1.299+).
2. Shell commands injected while a skill loads need a PreSkillShellCommand hook.
3. A failed tool call fires PostToolUseFailure, whose only documented event field is additionalContext. A failed command's output can be warned about but there is no documented way to replace it.
4. On Windows the PowerShell tool is often the main shell. A matcher of only "Bash" misses it.
5. On a personal setup without managed settings, an installed "mod" can approve a call that the hook blocked.
6. disableAllHooks (a project file can override the user's value), an organisation's allowManagedHooksOnly, and --bare can stop user hooks.
7. WebFetch is normally called inside a built-in web-fetch subagent; hooks matching WebFetch still apply.

CLAUDE DESKTOP CHAT: it does not use ~/.claude/settings.json hooks as far as the docs show. Plugin hooks are ignored in chat, except in the newer "unified Claude experience", which is rolling out in stages. Cowork loads plugin hooks but its docs say it does not read ~/.claude. Local MCP servers are set in claude_desktop_config.json. The documented Windows path is %APPDATA%\Claude\, but an open bug says MSIX installs read another folder, so detect the file instead of assuming the path.

FILES: no tool was installed or started and no config was changed.

## Corrections from the check (these override the mechanisms below)

- **Claimed:** PreSkillShellCommand is listed as simply 'Stable' with a config example and no minimum version.
  **True:** It needs Claude Code v2.1.332 or later. On v2.1.331 and older, a settings file that names it opens a warning dialog at the start of each interactive terminal session ('Unknown hook event ... was ignored') and the hook does not run. Write this entry only after checking the installed version.
  Source: https://code.claude.com/docs/en/hooks.md#preskillshellcommand ; CHANGELOG 2.1.332

- **Claimed:** PreSkillShellCommand: 'exit 2, permissionDecision or decision "block"; it can only block.'
  **True:** More dangerous than it sounds for shared code: on this event "ask", "defer" and ANY updatedInput are all treated as a deny. A guard that reuses its PreToolUse 'ask' reply here silently blocks the command. Return only deny, or nothing. hookEventName may be "PreToolUse" or "PreSkillShellCommand".
  Source: https://code.claude.com/docs/en/hooks.md#preskillshellcommand-decision-control

- **Claimed:** Narrower matcher option '^(Bash|PowerShell|Monitor|Edit|Write|NotebookEdit|Read|Glob|Grep|WebFetch|WebSearch|Agent|mcp__.*)$'.
  **True:** The syntax is valid but it leaves gaps. It misses REPL (Code Mode), ReadMcpResourceTool (MCP resource text, not matched by mcp__.*), Skill, Workflow, SubagentHandback, SendMessage, Artifact and RemoteTrigger, plus any tool added later. Use "*" for a security guard and filter inside the exe.
  Source: https://code.claude.com/docs/en/tools-reference.md (tool table); https://code.claude.com/docs/en/hooks.md#matcher-patterns

- **Claimed:** The only failure cases listed are missing exe, bad exit code, invalid JSON and timeout.
  **True:** There is another trap for a guard with a background daemon. If the hook prints an allow and then starts a background process that inherits its stdout/stderr, Claude Code BLOCKS the call ('stdio went quiet', 'refusing to honor the suspect capture'). Also, a non-async hook with unredirected child output can take up to 10 s to finish, and a deny printed by the child after the hook exits is not honoured. If warden-guard.exe auto-starts the AgentWarden daemon, do not let the child inherit the stdio handles, and print the decision first.
  Source: https://code.claude.com/docs/en/hooks.md#hooks-that-start-a-background-process

- **Claimed:** additionalContext and systemMessage 'are capped at 10,000 characters each'.
  **True:** Text over the cap is not just cut. Claude Code saves it to a file in the session directory and replaces it with the file path plus a preview of up to 2,000 characters, and does not ask Claude to read the file. A long warning can therefore be missed. Plain stdout has the same cap.
  Source: https://code.claude.com/docs/en/hooks.md#json-output

- **Claimed:** PostToolUseFailure's 'only documented event field is additionalContext'.
  **True:** additionalContext is the only field in that event's own table, but the decision-control table also lists PostToolUseFailure under top-level decision:"block" with reason, and exit 2 shows stderr to Claude. It remains true that no way to replace the failed output is documented. The 'error' string is middle-truncated for long output, so a scan of it can miss text.
  Source: https://code.claude.com/docs/en/hooks.md#decision-control , #posttoolusefailure-input

- **Claimed:** In a -p run where nobody can answer, an 'ask' is denied.
  **True:** True only when the run has no permission host. With --permission-prompt-tool or an SDK canUseTool callback, that host decides, and a PermissionRequest hook can also approve. In auto mode some 'ask' calls can be denied by the classifier before any prompt, and an 'ask' on SubagentHandback shows no prompt and the call runs. Use deny where the call must not run.
  Source: https://code.claude.com/docs/en/hooks.md#permissionrequest and #pretooluse-ask-decisions-in-auto-mode

- **Claimed:** 'allow' skips the user's prompt.
  **True:** Not always. It does not skip deny or ask rules, critical-path rm removals, reads from network (UNC) paths, MCP tools marked requiresUserInteraction, or org 'ask' connector tools, and in plan mode it has no effect on calls that are not read-only. For a Monitor command matched only through a "Bash" matcher, allow and updatedInput have no effect. The advice to print nothing instead of 'allow' is right.
  Source: https://code.claude.com/docs/en/hooks-guide.md#hooks-and-permission-modes ; https://code.claude.com/docs/en/permissions.md#hook-approvals-in-plan-mode ; hooks.md#match-monitor-commands

- **Claimed:** REWRITE INPUT: add updatedInput with the whole input object (no further warnings).
  **True:** Three cautions. (1) In auto mode, updatedInput without permissionDecision can be denied ('a hook changed this call's input after auto mode reviewed it'). (2) If several hooks rewrite the same call, which rewrite wins is not guaranteed. (3) On Windows do not double backslashes in a rewritten Bash command: since v2.1.340 Bash refuses most such commands.
  Source: https://code.claude.com/docs/en/hooks.md#pretooluse-updatedinput-in-auto-mode ; hooks-guide.md (Limitations); CHANGELOG 2.1.340/341 area

- **Claimed:** WebFetch PostToolUse: 'Scan result' with one meaning.
  **True:** tool_response.result has two meanings. Inside the built-in web-fetch subagent it is the page text. When Claude calls WebFetch itself it is an answer to Claude's question, so the raw page is not visible to the hook. Also, a PreToolUse hook that blocks Agent calls stops the page being fetched at all.
  Source: https://code.claude.com/docs/en/tools-reference.md#rules-hooks-and-claudemd-with-the-web-fetch-subagent

- **Claimed:** PostToolBatch tool_response can be treated like PostToolUse's.
  **True:** The research does say it is the text the model sees, which is right, but note the shapes differ: PostToolUse passes the structured object, PostToolBatch a serialized string or content-block array (Read text has line-number prefixes). Use separate parsers. Also, PostToolUse tool_response can be a plain string for a failed call, so never assume an object.
  Source: https://code.claude.com/docs/en/hooks.md#posttoolbatch-input and #posttooluse-input

- **Claimed:** Unknown: exact JSON key for user-scope MCP servers inside .claude.json.
  **True:** It is a top-level "mcpServers" object. The docs only say user-scope servers are stored in ~/.claude.json. I confirmed the key by a read-only check on this PC: the real %USERPROFILE%\.claude.json has "mcpServers" at the top level (only the key's presence was checked; no values were displayed). Per-project servers are at projects["<path>"].mcpServers.
  Source: Local read-only check of %USERPROFILE%\.claude.json; https://code.claude.com/docs/en/mcp.md#user-scope

- **Claimed:** The claude_desktop_config.json location is disputed, with three candidates given equal weight.
  **True:** Still not settled officially, but there is better evidence for this PC. Claude Desktop here is MSIX version 19.39161.4.0 (family Claude_pzs8sxrjxfjjc). %APPDATA%\Claude\claude_desktop_config.json exists and was modified today, the Packages\...\LocalCache\Roaming\Claude file does not exist, and no Claude-Data folder was listed. So the documented path looks live here. Caveat: this check ran from a session that may itself be a child of the packaged app, where MSIX can redirect %APPDATA%. Other PCs can differ: the official desktop docs name %LOCALAPPDATA%\Claude-Data, Claude-3p and Packages\Claude_pzs8sxrjxfjjc as user-data folders. Probe all and pick the newest.
  Source: Local read-only check; https://code.claude.com/docs/en/desktop.md (line on persisting user data); https://github.com/anthropics/claude-code/issues/26073 (open)

- **Claimed:** The Help Center article 10949351 is cited as a source for the config path and Edit Config.
  **True:** The page as fetched does not mention claude_desktop_config.json, Edit Config or MSIX. It covers desktop extensions and gives logs at %LOCALAPPDATA%\Claude\logs. The config path and format come from modelcontextprotocol.io, which gives logs at %APPDATA%\Claude\logs. A user's copy of the MSIX manifest in #26073 lists LocalAppData\Claude\logs, which favours the Help Center's log path.
  Source: https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop ; https://modelcontextprotocol.io/docs/develop/connect-local-servers.md

- **Claimed:** Issue #91574 suggests PreToolUse may not be enforced for Write.
  **True:** Mostly explained. A follow-up user test on v2.1.278 found the top-level permissionDecision shape is not enforced, while the nested hookSpecificOutput reply with exit 0 does block, and stderr plus exit 2 does block. One part (PreToolUse missing from the reporter's debug log) is unexplained. #82314 was closed by the stale bot, not diagnosed; a Linux commenter also reported user-level hooks not firing in the VS Code extension. Keep the live self-test for VS Code.
  Source: https://github.com/anthropics/claude-code/issues/91574 ; https://github.com/anthropics/claude-code/issues/82314

- **Claimed:** Trust: hooks wait until 'the folder's workspace trust dialog is accepted'.
  **True:** Right, with details that matter for a self-test. Trust on a parent folder is enough for settings-file hooks, except in a git repository nested inside it. In a repository the trust is keyed on the git root. Started in the home directory, trust lasts for that session only and is not saved, so the dialog returns each time.
  Source: https://code.claude.com/docs/en/permissions.md#project-allow-rules-and-workspace-trust ; hooks.md#workspace-trust

- **Claimed:** If settings.json has invalid JSON or a rejected value, the file 'can be skipped, hooks included'.
  **True:** Correct but two-tiered. Invalid JSON or a value the schema rejects drops the whole file (Settings Error: a dialog in interactive sessions, stderr lines in -p text output). Bad single entries, such as an unknown hook event name or a malformed permission rule, are skipped and the rest stays in effect. A matcher array under PreToolUse, PermissionRequest or PreSkillShellCommand stops all that file's other hooks.
  Source: https://code.claude.com/docs/en/settings.md#fix-a-broken-settings-file ; debug-your-config.md#check-hooks

- **Claimed:** SessionEnd hooks share a 1.5-second budget.
  **True:** That is the default. If settings give a longer per-hook timeout, Claude Code raises the budget to match, up to 60 seconds.
  Source: https://code.claude.com/docs/en/hooks-guide.md (Limitations)

- **Claimed:** MCP timeout: only MCP_TIMEOUT, example 10000.
  **True:** MCP_TIMEOUT (startup) defaults to 30000 ms. Tool execution uses MCP_TOOL_TIMEOUT or a per-server "timeout", also in milliseconds. Hook "timeout" is in SECONDS. Do not mix the units.
  Source: https://code.claude.com/docs/en/env-vars.md ; https://code.claude.com/docs/en/mcp.md

## Final examples from the check

VERSION GATE (read the installed version first)
- >= 2.1.295: write the config below (args needs 2.1.139, onFailure needs 2.1.295).
- >= 2.1.332: also add the PreSkillShellCommand entry. Older versions show a warning dialog for it.
- Older than 2.1.295: refuse or warn, because the guard would fail open.

FILE: %USERPROFILE%\.claude\settings.json (or %CLAUDE_CONFIG_DIR%\settings.json). Merge into the existing "hooks" key, keep other entries, write atomically. The install path and timeouts are placeholders. "timeout" is in SECONDS.

{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe",
            "args": ["hook", "claude-code", "PreToolUse"],
            "timeout": 30,
            "onFailure": "block"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe",
            "args": ["hook", "claude-code", "PostToolUse"],
            "timeout": 30
          }
        ]
      }
    ],
    "PostToolUseFailure": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe",
            "args": ["hook", "claude-code", "PostToolUseFailure"],
            "timeout": 30
          }
        ]
      }
    ],
    "PreSkillShellCommand": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [
          {
            "type": "command",
            "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe",
            "args": ["hook", "claude-code", "PreSkillShellCommand"],
            "timeout": 30,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}

(Leave out the PreSkillShellCommand block below v2.1.332. The matcher must be a string, never an array.)

STDIN, PreToolUse. The shape follows the docs; the Windows values are illustrative. Treat every field except hook_event_name and tool_name as optional, and ignore unknown fields.

{
  "session_id": "abc123",
  "prompt_id": "550e8400-e29b-41d4-a716-446655440000",
  "transcript_path": "C:\\Users\\me\\.claude\\projects\\...\\transcript.jsonl",
  "cwd": "C:\\project",
  "permission_mode": "default",
  "hook_event_name": "PreToolUse",
  "tool_name": "PowerShell",
  "tool_input": { "command": "Get-ChildItem -Recurse", "description": "List files", "timeout": 120000, "run_in_background": false },
  "tool_use_id": "toolu_01ABC123..."
}

tool_input by tool:
- Bash / PowerShell: command, description, timeout (milliseconds), run_in_background
- Write: file_path, content
- Edit: file_path, old_string, new_string, replace_all
- Read: file_path, offset, limit
- Glob: pattern, path
- Grep: pattern, path, glob, output_mode, "-i", multiline
- WebFetch: url, prompt, offset
- WebSearch: query, allowed_domains, blocked_domains, mode
- Agent: prompt, description, subagent_type, model
- REPL (Code Mode): code
- mcp__<server>__<tool>: the server's own arguments, plus top-level "mcp_server": {"name": "...", "source": "user"}. Base trust on source.
Inside a subagent the input also has agent_id and agent_type.

STDIN, PostToolUse: the same common fields plus tool_input, tool_response, tool_use_id, duration_ms. tool_response is usually an object but can be a string (a failed call, or an MCP result) or an array (MCP content blocks).
Text to scan: Bash .stdout and .stderr; Read (type "text") .file.content; WebFetch .result; WebSearch .results; Grep .content and .filenames; MCP the string or each text block; REPL .result/.stdout/.stderr/.error. The PowerShell shape is undocumented: walk all string values.

STDIN, PostToolUseFailure: no tool_response; instead top-level "error" (string, can be truncated), "is_interrupt", "duration_ms".

STDIN, PreSkillShellCommand: tool_name, tool_input.command, tool_use_id, command_name, command_source, invoked_by.

REPLIES: exit 0, exactly one JSON object on stdout, nothing else (logs go to a file or stderr). Keep reasons under 10,000 characters.

PreToolUse, no opinion (normal prompts continue): exit 0 with empty stdout. Do not send "allow".

PreToolUse, deny:
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"AgentWarden blocked this command: it deletes files outside the project."}}
Equivalent: exit 2 with the reason on stderr.

PreToolUse, ask the user:
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"AgentWarden: this command uploads a file to an unknown host."}}
Not confirmed to prompt in bypassPermissions mode. If permission_mode is "bypassPermissions", use deny for anything that must not run.

PreToolUse, continue but warn the model:
{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"AgentWarden: this path holds credentials."}}

PreSkillShellCommand: send only deny or nothing. "ask", "defer" and updatedInput are all treated as a block.
{"hookSpecificOutput":{"hookEventName":"PreSkillShellCommand","permissionDecision":"deny","permissionDecisionReason":"AgentWarden blocked this command."}}

PostToolUse, warn the model (output kept):
{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"AgentWarden: the fetched page contains text that looks like instructions to an AI agent."}}

PostToolUse, replace the output: copy the received tool_response, change only text fields, keep every other field. Bash example:
{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"AgentWarden removed a secret from this output.","updatedToolOutput":{"stdout":"[redacted]","stderr":"","interrupted":false,"isImage":false}}}
MCP: "updatedToolOutput": [{"type":"text","text":"[redacted]"}]

PostToolUseFailure, warn only (replacement is not documented):
{"hookSpecificOutput":{"hookEventName":"PostToolUseFailure","additionalContext":"AgentWarden: the error output contains a secret."}}

GUARD RULES
1. Any exit code other than 0 or 2 is a failure. Catch every internal error in PreToolUse and exit 2 with a reason.
2. Garbled non-JSON stdout with exit 0 lets the call through, even with onFailure "block". Build the JSON fully, then print it once (UTF-8, no BOM).
3. If the exe starts the daemon, the child must not inherit stdout or stderr, or Claude Code blocks an allowed call. Print the decision first.
4. Normalise \ and / before comparing paths.
5. After install, tell the user to open a trusted folder, check /hooks, and run a live test in the CLI, VS Code and the Code tab.

CLAUDE DESKTOP ORDINARY CHAT: no hook to register. Say in the UI that chat tool calls are not checked.

MCP INVENTORY (read only):
- Claude Code: %USERPROFILE%\.claude.json -> top-level "mcpServers" (user scope) and projects["<path>"].mcpServers (local scope); <project>\.mcp.json -> "mcpServers".
- Claude Desktop: probe these, use the newest that exists: %APPDATA%\Claude\claude_desktop_config.json (documented, and present on this PC); %LOCALAPPDATA%\Claude-Data\<package family name>\claude_desktop_config.json; %LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude_desktop_config.json.
Format:
{ "mcpServers": { "name": { "command": "C:\\path\\server.exe", "args": [], "env": {} } } }
Fully quit and reopen Claude Desktop after a change.

## Confirmed by the check

- Latest changelog entry is 2.1.353. Version anchors found in the changelog: args exec form 2.1.139, updatedToolOutput for all tools 2.1.121, onFailure 2.1.295, PreToolUse additionalContext 2.1.9, UserPromptSubmit attachments 2.1.348.
- Path: user hooks live in %USERPROFILE%\.claude\settings.json under "hooks". CLAUDE_CONFIG_DIR moves the folder. A standalone hooks file does not work for a user.
- Exec form: with args set there is no shell, and command must be a real .exe (.cmd/.bat fail). An absolute path with spaces is valid with no inner quotes. "args": [] also selects exec form.
- Shell form on Windows uses Git Bash, else PowerShell. A command that is only a quoted path is printed by PowerShell, not run.
- Stdin common fields: session_id, prompt_id (absent before the first input), transcript_path, cwd, scratchpad_dir, permission_mode (Manual arrives as "default"; not on all events), effort, hook_event_name; agent_id and agent_type inside subagents. Tool events add tool_name, tool_input, tool_use_id.
- file_path for Read, Write and Edit is absolute and uses backslashes on Windows. The PowerShell tool uses tool_input.command like Bash. Without Git Bash the Bash tool is not registered at all.
- Reply shape: permissionDecision, permissionDecisionReason, updatedInput and additionalContext go INSIDE hookSpecificOutput with hookEventName. Precedence is deny > defer > ask > allow.
- Exit codes: 0 = success and JSON is applied; 2 = block with stderr as the reason; any other code = non-blocking error, though valid JSON is still applied unless onFailure is "block".
- Fail-open by default on missing exe, crash, invalid JSON and timeout. onFailure "block" closes all of these for PreToolUse. Plain-text (non-JSON) stdout with exit 0 is NOT a failure, so the call proceeds.
- Without Git Bash, shell-form PreToolUse/PermissionRequest/PreSkillShellCommand hooks with onFailure unset fail closed. Exec form does not, so it needs onFailure "block". In Code Mode a PreToolUse timeout refuses the call by default.
- Hook timeout is in seconds: 600 default for command hooks, 30 for UserPromptSubmit. No maximum is documented.
- Deny holds in every permission mode, including bypassPermissions.
- PostToolUse cannot undo a call. updatedToolOutput must match the tool's own shape or Claude can get the original. decision "block" keeps the original output visible.
- Published output types match the research for Bash (stdout holds merged stdout+stderr), Read, WebFetch, WebSearch, Grep and MCP.
- @-mentioned files and injected skill commands do not fire PreToolUse. CLAUDE_CODE_DISABLE_FILE_MENTIONS=1 (2.1.299+) works from shell, user or managed settings, not project settings.
- PermissionRequest has no tool_use_id, and exit 2 is not read as a decision there; onFailure "block" denies the request.
- ConfigChange can stop only the live reload; the file stays changed and no message is shown.
- Trust: no per-hook approval step is documented. Settings-file hooks wait for workspace trust in interactive sessions; VS Code asks the same question. -p and SDK sessions run hooks without asking. Edits are normally picked up live. /hooks is read-only in the terminal.
- Hooks in settings apply to the CLI, the VS Code extension (shared settings) and local Code-tab sessions, and fire inside subagents. Cloud sessions do not read the local settings.json.
- disableAllHooks follows settings precedence, so a project file can override the user's value. allowManagedHooksOnly, --bare and (without managed settings or a Team/Enterprise login) a mod can defeat user hooks.
- Claude Desktop ordinary chat: no user-level hook. The official support table says plugin hooks are ignored in chat, except in the unified Claude experience (staged rollout). Cowork loads plugin hooks and does not read ~/.claude. Company-run 'Claude Desktop on 3P' is the admin exception.
- Chat MCP config on Windows: the documented file is %APPDATA%\Claude\claude_desktop_config.json with an mcpServers object; use absolute paths and fully quit and reopen. Local Code-tab sessions also load these servers; the standalone CLI does not. add-from-claude-desktop is for macOS and WSL.
- Rules in %USERPROFILE%\.claude\rules\*.md without paths load at launch and are guidance only. Skill listing text is cut at 1,536 characters, and 'synced' is a reserved skill folder name ('anthropic-skills' is reserved too).
- COULD NOT CONFIRM: real behaviour of any hook on this PC (nothing was run).
- COULD NOT CONFIRM: whether a hook's "ask" still prompts in bypassPermissions mode. The docs list what still prompts there and hook 'ask' is not on the list.
- COULD NOT CONFIRM: the PowerShell tool's tool_response shape. It is not in the published ToolOutputSchemas.
- COULD NOT CONFIRM: how versions before 2.1.139 or 2.1.295 treat the args and onFailure fields.
- COULD NOT CONFIRM: whether a UTF-8 BOM on stdout breaks JSON detection. The docs require output to be only the JSON object, so writing UTF-8 without a BOM is the safe choice (my inference).
- COULD NOT CONFIRM: whether unified-experience chat can start a local Windows .exe from a plugin hook, and which config path every MSIX build reads.
- COULD NOT CONFIRM: Claude Code source code. I checked the docs, changelog, published SDK types and issues, not the program's source.

## Mechanisms as researched

### Pre-tool hook (PreToolUse)

**status:**

Stable. Exec form (args) needs v2.1.139+. onFailure needs v2.1.295+. PreToolUse additionalContext needs v2.1.9+. mcp_server in the input needs v2.1.274+. Current release v2.1.353.

**windows_support:**

Yes. EXEC FORM (args present): the .exe is spawned directly with no shell; command must resolve to a real executable (.cmd and .bat do not work). An absolute path with spaces, such as C:\Program Files\nodejs\node.exe, is valid as is, with no inner quotes. SHELL FORM (args absent): runs in Git Bash, or in PowerShell if Git Bash is not installed; the 'shell' field can be "bash" or "powershell". In PowerShell a command that is only a quoted path is printed, not run, so it needs the call operator: "& \"C:\\path\\guard.exe\"". Use exec form to avoid all of this.

On Windows file_path arrives absolute with backslashes. The PowerShell tool is enabled automatically without Git Bash (the Bash tool is then not registered at all), and is on by default for claude.ai and Console accounts when Git Bash is present.

**user_config_path_windows:**

%USERPROFILE%\.claude\settings.json, under the "hooks" key. CLAUDE_CONFIG_DIR replaces the folder (then %CLAUDE_CONFIG_DIR%\settings.json). Hooks do NOT belong in .claude.json, and there is no standalone user hooks file. Entries merge with project, local and managed hooks.

**config_example:**

{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe",
            "args": ["hook", "claude-code", "PreToolUse"],
            "timeout": 30,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}

(The install path and timeout are placeholders.)

MATCHER RULES: "*", "" or omitted = all tools. Only letters, digits, _, -, spaces, comma and | = exact, case-sensitive names. Any other character = UNANCHORED JavaScript regex. The matcher must be a string; an array under PreToolUse stops that file's other hooks loading too.

Narrower option: "^(Bash|PowerShell|Monitor|Edit|Write|NotebookEdit|Read|Glob|Grep|WebFetch|WebSearch|Agent|mcp__.*)$".

MCP tools are named mcp__<server>__<tool>; plugin servers are mcp__plugin_<plugin>_<server>__<tool>. A "Bash" matcher also covers Monitor commands from v2.1.314. Code Mode (experimental, CLI only) adds a tool named REPL with tool_input.code.

**stdin_example:**

SHELL (quoted from docs):
{
  "session_id": "abc123",
  "prompt_id": "550e8400-e29b-41d4-a716-446655440000",
  "transcript_path": "/home/user/.claude/projects/.../transcript.jsonl",
  "cwd": "/home/user/my-project",
  "scratchpad_dir": "/tmp/claude-1000/-home-user-my-project/abc123/scratchpad",
  "permission_mode": "default",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": { "command": "npm test", "description": "Run test suite", "timeout": 120000, "run_in_background": false },
  "tool_use_id": "toolu_01ABC123..."
}

PowerShell has the same tool_input fields with tool_name "PowerShell".

FILE WRITE on Windows (quoted from docs, '...' is theirs):
{ "hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": { "file_path": "C:\\project\\src\\index.ts", "content": "..." }, ... }

The rest are assembled from the documented field tables; the common fields above also apply.
EDIT: {"tool_name":"Edit","tool_input":{"file_path":"...","old_string":"...","new_string":"...","replace_all":false}}
READ: {"tool_name":"Read","tool_input":{"file_path":"...","offset":10,"limit":50}}
WEBFETCH: {"tool_name":"WebFetch","tool_input":{"url":"https://example.com/api","prompt":"...","offset":100000}}
WEBSEARCH: {"tool_name":"WebSearch","tool_input":{"query":"...","allowed_domains":[],"blocked_domains":[],"mode":"standard"}}
GREP: pattern, path, glob, output_mode, -i, multiline. GLOB: pattern, path.
MCP: {"tool_name":"mcp__memory__create_entities","tool_input":{<the server's own arguments>},"mcp_server":{"name":"memory","source":"user"}}

mcp_server.source can be sdk, plugin, user, project, local, dynamic, managed, enterprise, claudeai or agent. Base trust on source, not name. built_in: true can also appear. Inside a subagent the input also has agent_id and agent_type. Optional fields can be missing.

**deny_reply_example:**

Print ONE JSON object and nothing else on stdout, and exit 0.

NO OPINION (normal permission flow continues): exit 0 with no output. Prefer this to "allow", because "allow" skips the user's prompt.

ALLOW: {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"..."}}

ASK: {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"can be shown to the user in the prompt"}}
The prompt is labelled [settings]. In a -p run where nobody can answer, the call is denied.

DENY: {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"shown to Claude"}}
Or exit 2 with the reason on stderr. Deny holds in every permission mode, including bypassPermissions.

LET IT GO ON, WITH A WARNING FOR THE MODEL: {"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"..."}}
It appears next to the tool result. Top-level "systemMessage" is shown to the user instead.

REWRITE INPUT: add "updatedInput":{...the whole input object...} inside hookSpecificOutput.

Other facts: "defer" exists for -p only. With several hooks the order is deny > defer > ask > allow. The user's deny and ask rules still apply over "allow". permissionDecision at the top level is silently ignored; it must be inside hookSpecificOutput. The old top-level decision "approve"/"block" is deprecated for this event. additionalContext and systemMessage are capped at 10,000 characters each.

**fail_behaviour:**

FAILS OPEN by default: a missing exe, an exit code other than 0 or 2, invalid JSON or a timeout lets the call continue to the normal permission flow, with a 'PreToolUse:<tool> hook failed' notice for failures.

With "onFailure":"block" all of those block the call. In that mode any exit code other than 0 or 2 counts as a failure even if valid JSON was printed. Without it, valid JSON plus exit 1 is still applied. Plain-text stdout is not counted as a failure, so a garbled non-JSON answer still passes.

Exceptions: shell-form hooks on Windows without Git Bash fail closed when onFailure is unset (v2.1.299+). In Code Mode a timeout refuses the call by default.

If settings.json itself has invalid JSON or a rejected value, the file can be skipped, hooks included, so write it safely and atomically.

**timeout:**

Field "timeout", in seconds. Default 600 for command hooks. No maximum is documented. Matching hooks run in parallel. A timed-out hook is cancelled and its output discarded.

Sources: https://code.claude.com/docs/en/hooks.md, https://code.claude.com/docs/en/hooks-guide.md, https://code.claude.com/docs/en/permissions.md, https://code.claude.com/docs/en/tools-reference.md, https://code.claude.com/docs/en/debug-your-config.md, https://code.claude.com/docs/en/code-mode.md, https://code.claude.com/docs/en/agent-sdk/typescript.md, https://claude.com/docs/third-party/claude-desktop/hooks.md, https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md

### Post-tool hook (PostToolUse, PostToolUseFailure, PostToolBatch)

**status:**

Stable. updatedToolOutput works for all tools since v2.1.121 (MCP only before that).

**windows_support:**

Yes, same exec-form rules as PreToolUse.

**user_config_path_windows:**

%USERPROFILE%\.claude\settings.json (or %CLAUDE_CONFIG_DIR%\settings.json), "hooks" key.

**config_example:**

{
  "hooks": {
    "PostToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe", "args": ["hook", "claude-code", "PostToolUse"], "timeout": 30 } ] }
    ],
    "PostToolUseFailure": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe", "args": ["hook", "claude-code", "PostToolUseFailure"], "timeout": 30 } ] }
    ]
  }
}

Do not set "async": true if the hook must warn in time or replace output. PostToolBatch takes no matcher and runs once per batch, before the next model call.

**stdin_example:**

Quoted from docs (Write):
{
  "session_id": "abc123",
  "transcript_path": "/Users/.../.claude/projects/.../00893aaf-19fa-41d2-8238-13269b9b3ca0.jsonl",
  "cwd": "/Users/...",
  "permission_mode": "default",
  "hook_event_name": "PostToolUse",
  "tool_name": "Write",
  "tool_input": { "file_path": "/path/to/file.txt", "content": "file content" },
  "tool_response": { "filePath": "/path/to/file.txt", "type": "create" },
  "tool_use_id": "toolu_01ABC123...",
  "duration_ms": 12
}

The result is in tool_response. Shapes from the published Agent SDK types (? = optional; text to scan is named):
Bash: {stdout, stderr, interrupted, isImage?, persistedOutputPath?, ...}. stdout holds the command's stdout and stderr merged.
Read: {type:"text", file:{filePath, content, numLines, startLine, totalLines}}; other types are image, notebook, pdf and parts. Scan file.content.
WebFetch: {bytes, code, codeText, result, durationMs, url}. Scan result.
WebSearch: {query, results:[{tool_use_id, content:[{title,url}]} | string], durationSeconds, searchCount?}
Grep: {mode?, numFiles, filenames, content?, ...}
MCP: a string, or an array of content blocks such as [{"type":"text","text":"..."}]; mcp_server is also present.

PostToolUseFailure has a top-level "error" string, "is_interrupt" and "duration_ms" instead of tool_response.
PostToolBatch has tool_calls:[{tool_name, tool_input, tool_use_id, tool_response}], where tool_response is the text the model sees.

**deny_reply_example:**

Exit 0 with one JSON object.

WARN THE MODEL (output kept): {"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"AgentWarden: the fetched page contains text that looks like instructions to an AI agent."}}
Docs advise factual wording; text that reads like an out-of-band system command can trigger Claude's own injection defences.

STRONGER FEEDBACK (output still visible to Claude): {"decision":"block","reason":"..."}. Exit 2 with stderr also shows stderr to Claude. Neither undoes the tool call.

REPLACE OUTPUT (quoted Bash example):
{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"Additional information for Claude","updatedToolOutput":{"stdout":"[redacted]","stderr":"","interrupted":false,"isImage":false}}}

The replacement must match the tool's own output shape or Claude can get the original. Safest method: copy tool_response and change only the text field. For MCP use a string or [{"type":"text","text":"[redacted]"}]. updatedMCPToolOutput is the older MCP-only field.

STOP THE TURN: {"continue":false,"stopReason":"..."}.

PostToolUseFailure documents only additionalContext as its event-specific field.

**fail_behaviour:**

Cannot block; the tool has already run. If the hook crashes, is missing or times out, Claude gets the original output. Docs say a "block" failure does what exit code 2 does on that event, which for PostToolUse is only showing stderr to Claude. If the user presses Esc, running hooks are cancelled. After Ctrl+Enter they have 10 seconds.

**timeout:**

Seconds; default 600; no documented maximum.

Sources: https://code.claude.com/docs/en/hooks.md, https://code.claude.com/docs/en/agent-sdk/typescript.md, https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md

### Session, prompt and config hooks (SessionStart, UserPromptSubmit, PermissionRequest, PreSkillShellCommand, ConfigChange)

**status:**

Stable. UserPromptSubmit 'attachments' input needs v2.1.348+. SessionStart supports only command and mcp_tool hooks.

**windows_support:**

Yes, same exec-form rules.

**user_config_path_windows:**

%USERPROFILE%\.claude\settings.json (or %CLAUDE_CONFIG_DIR%\settings.json), "hooks" key.

**config_example:**

{
  "hooks": {
    "SessionStart": [ { "hooks": [ { "type": "command", "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe", "args": ["hook", "claude-code", "SessionStart"], "timeout": 10 } ] } ],
    "UserPromptSubmit": [ { "hooks": [ { "type": "command", "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe", "args": ["hook", "claude-code", "UserPromptSubmit"], "timeout": 10 } ] } ],
    "PreSkillShellCommand": [ { "matcher": "Bash|PowerShell", "hooks": [ { "type": "command", "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe", "args": ["hook", "claude-code", "PreSkillShellCommand"], "timeout": 30, "onFailure": "block" } ] } ],
    "ConfigChange": [ { "matcher": "user_settings", "hooks": [ { "type": "command", "command": "C:\\Program Files\\AgentWarden\\warden-guard.exe", "args": ["hook", "claude-code", "ConfigChange"], "timeout": 10 } ] } ]
  }
}

SessionStart matchers: startup, resume, clear, compact, fork. UserPromptSubmit has no matcher support.

**stdin_example:**

UserPromptSubmit (quoted): {"session_id":"abc123","transcript_path":"...","cwd":"/Users/...","permission_mode":"default","hook_event_name":"UserPromptSubmit","prompt":"Write a function to calculate the factorial of a number"}

SessionStart: common fields plus "source", and optionally model, agent_type, session_title.

PermissionRequest: tool_name and tool_input like PreToolUse but with no tool_use_id, plus an optional permission_suggestions array. Fires only when Claude Code is about to prompt.

ConfigChange (quoted fields): "hook_event_name":"ConfigChange","source":"project_settings","file_path":"/Users/.../my-project/.claude/settings.json"

**deny_reply_example:**

SessionStart context: {"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"..."}} or plain text on stdout. It cannot block.
SEEN with the real program (2.1.337, 2026-12-23): a top-level {"systemMessage":"..."} from SessionStart is shown in the window as "SessionStart:startup says: ...", and again after /clear.
SEEN with the real program (2.1.337, 2026-12-24): the same field from PostToolUse, next to hookSpecificOutput.additionalContext, is shown in the window as "PostToolUse:Read says: ...". The model gets only the additionalContext (`tests/guard-e2e.mjs`).

UserPromptSubmit block: {"decision":"block","reason":"shown to the user"} or exit 2. Context: hookSpecificOutput.additionalContext. The prompt text cannot be rewritten.

PermissionRequest deny: {"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"..."}}}. Exit 2 is not read as a decision on this event.

PreSkillShellCommand: exit 2, permissionDecision or decision "block"; it can only block.

ConfigChange: {"decision":"block","reason":"..."} or exit 2 stops the live reload only. The file on disk stays changed, and the user sees no message.

**fail_behaviour:**

Fails open unless onFailure is "block". A timed-out UserPromptSubmit hook still lets the prompt through without its context. Once every hook on a slow UserPromptSubmit finishes the model starts, so a stuck hook stalls the session until the timeout.

**timeout:**

Seconds. UserPromptSubmit defaults to 30. SessionStart, PermissionRequest, PreSkillShellCommand and ConfigChange use the 600 command-hook default. SessionEnd hooks share a 1.5-second budget.

Sources: https://code.claude.com/docs/en/hooks.md, https://code.claude.com/docs/en/hooks-guide.md

### Hook trust, scope and what can switch hooks off

**status:**

Stable.

**windows_support:**

Same on Windows. One user issue reports hooks never firing in the VS Code extension and bundled CLI on Windows with v2.1.220 (#82314, closed as not planned). Another, open, reports PreToolUse not enforced for Write on macOS with v2.1.245 (#91574); its repro prints permissionDecision at the top level, which the docs say is ignored. AgentWarden should run a live self-test after install.

**user_config_path_windows:**

Folder trust is stored in %USERPROFILE%\.claude.json at projects["<path>"].hasTrustDialogAccepted. Leave that to the user. Hooks stay in %USERPROFILE%\.claude\settings.json.

**config_example:**

No extra registration is needed. The user checks the result by typing /hooks in a terminal session, which shows each hook, its source file and the full command. The VS Code extension has its own Hooks view with editing (v2.1.269+).

**stdin_example:**

Inside a subagent the normal input also contains "agent_id" and "agent_type" (for example "Explore").

**deny_reply_example:**

Not a reply mechanism. Settings that stop user hooks: "disableAllHooks": true in any settings file (project overrides user); managed "allowManagedHooksOnly" or "strictPluginOnlyCustomization" covering hooks; the --bare flag; debug safe mode. On a machine without managed settings, managed-mcp.json or a Team/Enterprise login, an installed mod can approve a call a PreToolUse hook blocked.

**fail_behaviour:**

Interactive sessions: no settings-file hook runs until the user accepts the workspace trust dialog (VS Code shows the same trust question). `claude -p` and SDK sessions never show it and run the hooks. No separate approval for a new or changed hook is documented; edits are normally loaded live, and a restart forces it.

WHERE USER HOOKS APPLY: CLI yes; VS Code extension yes (shared settings); Code tab local sessions yes; subagents yes for tool events. SSH sessions run on the remote machine with its own config. Cloud sessions do not read the local ~/.claude/settings.json. For the built-in web-fetch subagent, SubagentStart/Stop hooks run only from managed settings, but PreToolUse/PostToolUse on WebFetch work.

**timeout:**

Not applicable.

Sources: https://code.claude.com/docs/en/hooks.md, https://code.claude.com/docs/en/permissions.md, https://code.claude.com/docs/en/vs-code-settings.md, https://code.claude.com/docs/en/desktop.md, https://code.claude.com/docs/en/sub-agents.md, https://code.claude.com/docs/en/tools-reference.md, https://code.claude.com/docs/en/settings-reference.md, https://github.com/anthropics/claude-code/issues/82314, https://github.com/anthropics/claude-code/issues/91574

### User-level MCP config (Claude Code)

**status:**

Stable.

**windows_support:**

Yes. `claude mcp add-from-claude-desktop` works only on macOS and WSL, not native Windows.

**user_config_path_windows:**

%USERPROFILE%\.claude.json (a file beside the .claude folder, not inside it). With CLAUDE_CONFIG_DIR set, .claude.json moves into that folder. Claude Code writes this file itself (account details, trust, state), so prefer its CLI to editing it. Project servers live in .mcp.json at the project root.

**config_example:**

Documented command form: claude mcp add --transport stdio --scope user <name> -- <command> [args...]
Or: claude mcp add-json <name> '{"type":"stdio","command":"C:\\path\\server.exe","args":[]}' --scope user

For a read-only inventory: per-project (local scope) servers are at projects["<path>"].mcpServers, as shown in the docs. User-scope servers are in the same file, but the docs do not print the exact key.

An entry with no "type" is treated as stdio. Scope precedence: local, project, user, plugin, claude.ai connectors.

**stdin_example:**

MCP servers get MCP protocol messages, not hook JSON. To check MCP calls use PreToolUse/PostToolUse with the matcher mcp__.* .

**deny_reply_example:**

Use the PreToolUse replies. A server's own tool can force approval with _meta["anthropic/requiresUserInteraction"]: true.

**fail_behaviour:**

If .claude.json cannot be parsed, interactive sessions ask whether to fix or reset it, and a `claude -p` run exits. A bad edit here is therefore worse than a bad settings.json edit.

**timeout:**

Server startup timeout is set with the MCP_TIMEOUT environment variable, in milliseconds (example value in docs: 10000).

Sources: https://code.claude.com/docs/en/mcp.md, https://code.claude.com/docs/en/claude-directory.md, https://code.claude.com/docs/en/settings.md

### User-level skills folder and rules file

**status:**

Stable.

**windows_support:**

Yes.

**user_config_path_windows:**

Skill: %USERPROFILE%\.claude\skills\<skill-name>\SKILL.md. Rule: %USERPROFILE%\.claude\rules\<name>.md. User instructions: %USERPROFILE%\.claude\CLAUDE.md. With CLAUDE_CONFIG_DIR set, docs place rules at <dir>\rules\ and CLAUDE.md at <dir>\CLAUDE.md. Do not name a skill folder 'synced' (reserved).

**config_example:**

RULE (best for always-on safety text) - %USERPROFILE%\.claude\rules\agentwarden.md: plain Markdown with no frontmatter. Without a "paths" field it loads at the start of every session.

SKILL - %USERPROFILE%\.claude\skills\agentwarden\SKILL.md:
---
name: agentwarden
description: What this skill does and when to use it
---
<instructions>

The --- must be the first line. Description plus when_to_use is cut at 1,536 characters in the listing. A skill loads only when invoked or when Claude judges it relevant.

**stdin_example:**

None; these are text files.

**deny_reply_example:**

None. Docs say rules are guidance that Claude Code does not enforce. Use hooks for enforcement.

**fail_behaviour:**

If a skill's YAML does not parse, it still loads but with no fields set. If a rule's YAML does not parse, the rule loads as if it had no paths. Skill changes are picked up within the session.

**timeout:**

Not applicable.

Sources: https://code.claude.com/docs/en/skills.md, https://code.claude.com/docs/en/memory.md, https://code.claude.com/docs/en/claude-directory.md

### Claude Desktop ordinary chat (and Cowork): hooks

**status:**

No user-level settings.json hook found for chat. The official support table says plugin hooks (hooks/hooks.json) are IGNORED in chat, except in a conversation with the 'unified Claude experience', a staged rollout that merges chat and Cowork. Cowork loads plugin hooks.

**windows_support:**

No per-user hook file exists for chat in the docs. Separately, 'Claude Desktop on 3P' (a company-run model provider deployment) runs Claude Code managed-settings hooks and plugin hooks in tasks and chats; hooks in chats there need Desktop 1.52386.0+. That is an administrator feature, not a normal consumer install.

**user_config_path_windows:**

None. Cowork's docs say it does not read the Claude Code ~/.claude directory. A request to support ~/.claude/settings.json hooks in Cowork (#63360) was closed as not planned on 2026-06-30.

**config_example:**

None for chat. A possible route is a plugin with hooks/hooks.json that the user installs on their claude.ai account, but ordinary chat ignores the hooks part, and many tasks run in the cloud where a local .exe does not exist.

**stdin_example:**

Not applicable for ordinary chat. In 3P deployments, shell commands in the Claude tab reach the hook script with the tool name mcp__workspace__bash.

**deny_reply_example:**

Not applicable for ordinary chat. The built-in protection is Claude Desktop's own approval setting (Manual or Auto) and 'Always ask' per connector tool.

**fail_behaviour:**

AgentWarden cannot check ordinary chat tool calls through hooks and should say so in its UI. Inference, not documented: placing a local MCP proxy in front of each stdio server could inspect those calls.

**timeout:**

Not applicable.

Sources: https://claude.com/docs/plugins/platform-support.md, https://claude.com/docs/plugins/build.md, https://claude.com/docs/cowork/overview.md, https://claude.com/docs/third-party/claude-desktop/hooks.md, https://support.claude.com/en/articles/16761823-claude-cowork-and-chat-are-one-claude, https://github.com/anthropics/claude-code/issues/63360

### Claude Desktop MCP config (chat, also loaded into local Code-tab sessions)

**status:**

Stable format, but the real file location on Windows MSIX installs is disputed (issue #26073 is open). Desktop extensions (.mcpb) are the newer install route.

**windows_support:**

Documented path: %APPDATA%\Claude\claude_desktop_config.json, opened from Settings > Developer > Edit Config. User reports for MSIX builds give two other locations: %LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude_desktop_config.json (Aug-Sep 2026) and, for Desktop 4.4212.0.0, %LOCALAPPDATA%\Claude-Data\<package family name>\claude_desktop_config.json (Nov 2026 comment). Check all of them and use the one the app keeps updating.

**user_config_path_windows:**

%APPDATA%\Claude\claude_desktop_config.json (official), with the MSIX variants listed under windows_support. The Nov 2026 comment shows the app's code checking a CLAUDE_USER_DATA_DIR variable; that is not documented. The 3P edition uses %LOCALAPPDATA%\Claude-3p\ as its data folder.

**config_example:**

Quoted from the official MCP docs (Windows):
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem@2.4.1",
        "C:\\Users\\username\\Desktop",
        "C:\\Users\\username\\Downloads"
      ]
    }
  }
}

Paths must be absolute. An "env" object is supported. Quit and reopen Claude Desktop fully after a change.

**stdin_example:**

MCP protocol messages only. In a local Code-tab session these servers' tools also go through Claude Code hooks as mcp__<server>__<tool>. The standalone CLI does not load this file.

**deny_reply_example:**

No hook reply. Claude Desktop asks the user for approval itself, depending on the permission setting.

**fail_behaviour:**

A bad path or bad JSON means the server does not connect. Official pages disagree on the log folder: %APPDATA%\Claude\logs in the MCP docs, %LOCALAPPDATA%\Claude\logs in the Help Center.

**timeout:**

Not documented on the pages checked.

Sources: https://modelcontextprotocol.io/docs/develop/connect-local-servers.md, https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop, https://code.claude.com/docs/en/desktop.md, https://claude.com/docs/third-party/claude-desktop/data-storage.md, https://github.com/anthropics/claude-code/issues/26073

## Tried with the real program: when no hook runs

Claude Code 2.1.337 on Windows, `claude -p` with a stand-in for the AI, 2026-12-23. The hooks stood in the user's `settings.json` and only wrote down that they ran. "Dropped" means that none of them did.

**A project's files** (`.claude/settings.json`, `.claude/settings.local.json`)

- `"disableAllHooks": true` in either drops the user's hooks. The local file goes before the project's, and both before the user's: project `true` with local `false` runs them, and so does user `true` with project or local `false`.
- Only the folder Claude Code is started in counts, not one above it, also inside a repository. In a git worktree the files of the main copy do not count. In the home folder `~/.claude/settings.local.json` is the local file.
- Only the word `true` counts, at the top level, in a file that is valid. `"true"`, `1`, a comment or a comma too many in the file: no effect. The same with a wrong value beside it in one of the settings named below: then the file does not count. When the key stands there twice, the last one wins.
- A wrong value in `hooks` does not have that effect: with `[]`, null, `true`, a text or a number there the file counts, and so does its `"disableAllHooks": true`. The same with null in `enableAllProjectMcpServers`.
- Read all the same: a byte order mark, UTF-16 LE with one, letters of an old code page, a key written with escapes, more than 1 MB, `.CLAUDE/SETTINGS.JSON` in capitals (Windows), `.claude` as a junction to another folder.
- No effect from a project: its `env`, `allowManagedHooksOnly`, `strictPluginOnlyCustomization`.

**The user's `settings.json`**

- The whole file is dropped, hooks included, by: a comment, a comma too many, a raw tab in a text, UTF-16 without a mark or in the other byte order; `disableAllHooks` as `true`, `"true"` or null; a wrong type in `cleanupPeriodDays`, `model`, `permissions` and its lists, `defaultMode` (an unknown word), `env`, `statusLine`, `includeCoAuthoredBy`, `alwaysThinkingEnabled`, `enableAllProjectMcpServers` (null is fine), `outputStyle`, `apiKeyHelper`, `enabledPlugins`; under `PreToolUse`, `PermissionRequest` and `PreSkillShellCommand` any damaged entry, another program's as well (no `type` or an unknown one, a matcher that is no text, a missing `command`, a `timeout` that is not a positive number, `args` that is no list of texts, an unknown word in `onFailure`).
- With anything but an object in `hooks` the file counts, and there are no hooks in it.
- In its `env`, `CLAUDE_CODE_SIMPLE` (`1`, `true` or `on`) and `CLAUDE_CODE_SAFE_MODE` (`1` or `yes`) do the same.
- It is still read with: a byte order mark, UTF-16 LE with one, letters of an old code page, names Claude Code does not know, a malformed permission rule, any damage under other events (`Stop`, `PostToolUse`, `SessionStart`, `Notification`), an empty list of hooks, a matcher that is a broken pattern.

**A start** with `--bare`, `--safe-mode` or `CLAUDE_CODE_SIMPLE=1` in the environment runs no user hook.

**Where Claude Code was started** can be read from `~/.claude/projects/<folder>/<session>.jsonl`: the first line of type `user` has `cwd`. `claude -p` writes that file too, but adds nothing to `projects` in `.claude.json`.

Not tried, because it would have changed this computer's own settings: managed settings (`allowManagedHooksOnly` and others).

## Could not be confirmed

- Apart from the part above, nothing was tested on a real install. Run a live check in the CLI, VS Code and the Code tab before relying on any of this.
- Maximum allowed value of "timeout": not documented.
- Behaviour of versions older than v2.1.139 (args) or v2.1.295 (onFailure) when they meet those fields: not documented. The installer should read the Claude Code version first and refuse or warn on older ones.
- Output shape of the PowerShell tool in tool_response: not listed in the published output types. Capture a real sample before replacing PowerShell output; until then copy the received object and change only its text.
- Whether a hook's "ask" still shows a prompt in bypassPermissions mode: the docs state this clearly only for "deny". Use deny for anything that must not run.
- Whether replacing Read output works for images, PDFs and notebooks, and how hooks see very large results saved to disk (persistedOutputPath): not confirmed.
- Exact JSON key for user-scope MCP servers inside .claude.json: the docs show only the per-project form. A top-level "mcpServers" object is likely but not confirmed.
- Whether %USERPROFILE%\.claude\rules files reach every subagent: not confirmed.
- Which claude_desktop_config.json path current Claude Desktop MSIX builds really read: official docs and user reports disagree, and the newest report is a user's own analysis of one build.
- Whether hooks in the unified Claude experience can start a local Windows .exe on a normal consumer install: the docs say plugin hooks load there but not where they run.
- Claude Code's source is not published in its GitHub repository in readable form as far as I used it. I relied on the repository's changelog and issues plus the official docs.
- The two GitHub reports of PreToolUse hooks not firing (#82314, #91574) are user reports that I did not reproduce.
