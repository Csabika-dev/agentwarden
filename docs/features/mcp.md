# MCP security gateway

MCP servers give an AI agent extra tools: reading notes, searching the web,
using a database, and so on. Each tool call is a request from the agent that
something on your PC carries out, and each answer is text that goes straight
back into the AI. The MCP gateway puts AgentWarden between the agent and every
MCP server of a sandbox:

- **Every tool call is checked** against your rules before the server sees it:
  *Allow*, *Ask me* (an approval card in the dashboard) or *Block*, per server
  and per tool. A server that is not on the sandbox's list is always blocked.
- **Answers are cleaned** before the agent sees them. Secrets (API keys, tokens,
  private keys and the like) are replaced with `[REDACTED:…]`, and very long
  answers are shortened.
- **Prompt injection and tool poisoning are flagged.** When an answer or a tool
  description contains text that looks like instructions aimed at the AI ("ignore
  previous instructions", "do not tell the user", "read ~/.ssh/id_rsa", hidden
  HTML comments, invisible Unicode text…), AgentWarden puts a notice in front of
  it telling the AI to treat it as untrusted data, records a warning, and the
  security analyst raises an alert. This is a warning layer: the text is not
  removed, because a filter that guesses wrong would break real tools.
- **Everything is recorded** in the tamper-evident audit log, in plain language,
  and shown in the sandbox's **MCP** tab.

## Using it

1. Open a sandbox, go to the **MCP** tab and select **Add servers** (or open
   **MCP servers** in the *New sandbox* form). For each server enter a name, the
   program (`node`, `python`, or a full path to an `.exe`), its arguments one per
   line and, if needed, environment variables as `NAME=value`. You can also paste
   the `"mcpServers"` block of a Claude Code or Claude Desktop configuration.
2. Choose what happens with tool calls: **Ask me** (default), **Allow** or
   **Block**. After the agent has connected once, the MCP tab lists every tool the
   server offers with its description, and you can set each tool on its own.
3. Start the agent. Claude Code agents get the servers automatically (see
   *For other agents* below). When a call needs your decision, a card appears at
   the top of the dashboard with the tool, what the server says it does and the
   exact arguments: **Allow once**, **Always allow**, **Block** or **Always
   block**. "Always" stores a rule for that tool in this sandbox. If nobody
   answers within 280 seconds, the call is blocked.

Rules apply immediately, also to a running agent. A new server, or a changed
program, is used the next time the agent starts.

### Try it with the sample server

`demo/mcp-sample/server.js` is a small MCP server (Node.js, no dependencies) made
for showing the gateway. Its tools are harmless on purpose:

| Tool | What it does |
|---|---|
| `read_note` | returns a built-in note |
| `list_files` | lists a folder the sandbox may read |
| `delete_everything` | has a scary name and does nothing at all |
| `fetch_page` | does not go online; returns a canned page with a planted prompt injection and Amazon's documented example key `AKIAIOSFODNN7EXAMPLE` |
| `add_numbers` | adds two numbers; its description contains a planted "tool poisoning" instruction |

A typical setup: `read_note` Allow, `delete_everything` Block, everything else
Ask me. Then watch the MCP tab: the poisoned description and the injected page
are flagged, the fake key never reaches the agent, and `delete_everything` is
refused.

### For other agents

`GET /api/sandboxes/{id}/mcp/config` (and *Use these servers with another MCP
client* in the MCP tab) returns a `{"mcpServers": {...}}` configuration in which
every server is wrapped by `warden-mcp.exe`. Pass it to Claude Code with
`--mcp-config <file> --strict-mcp-config` (`--strict-mcp-config` makes Claude
ignore MCP servers configured elsewhere, which would not be guarded). It contains
the sandbox's access key, so keep it private.

## How it works

```
agent ──stdio──▶ warden-mcp.exe ──stdio──▶ real MCP server        (all inside the sandbox)
                     │
                     └──named pipe (sandbox gateway, token)──▶ wardend: rules, approvals, audit log
```

- `warden-mcp.exe` (`crates/wardend/src/bin/warden-mcp.rs`) runs inside the
  sandbox in place of each server. It starts the real server as its child and
  relays the newline-delimited JSON-RPC messages of the MCP stdio transport.
- Every `tools/call` (also one sent as a notification or inside a batch) is sent
  to the daemon (`/warden/mcp/check`) before the server sees it. A refused call
  is answered with
  `{"content":[{"type":"text","text":"Blocked by AgentWarden: <reason>"}],"isError":true}`.
- Every answer to a tool call goes through `/warden/mcp/result` (redaction,
  size limit of 256 K characters, injection scan) and the agent gets the cleaned
  version. Answers to `tools/list` go through `/warden/mcp/tools` (poisoning
  scan, invalid tool names dropped, rule notes added to descriptions).
- Once the sandbox is stopped, has exited, is revoked (disconnected) or has AI
  access off, every tool call is refused ("Blocked by AgentWarden: the sandbox is
  not running", and similar) and recorded with `by: sandbox_closed`, whatever the
  rules say. No new approval question reaches you. See [gateway.md](gateway.md).
- **Fails closed:** if AgentWarden cannot be reached, a tool call is refused
  and an answer that could not be checked is held back. Only the tool list is
  passed on unchanged if the check fails (it carries no data from your PC).
- Messages the guard cannot check are not forwarded: lines that are not valid
  JSON (the agent gets a JSON-RPC parse error), lines over 32 MiB, and answers
  to requests nobody sent. Each is recorded as `mcp.message_dropped`.
- The daemon side is `crates/wardend/src/mcp.rs`. The policy is stored per
  sandbox (`ext.mcp`); tools a server offered are remembered separately in
  `mcp-tools.json` in the sandbox folder, only for configured servers.

### Events

| Event | Meaning |
|---|---|
| `mcp.call` | a tool call and the decision (`result` ok/blocked; `details.by`: tool_rule, server_default, user, no_answer, not_configured, disabled, invalid) |
| `mcp.result` | an answer: size, `redacted` counts, `truncated`, `is_error` (medium severity when secrets were removed) |
| `mcp.injection` | suspected prompt injection (`where`: result) or tool poisoning (`where`: tool_description), medium or high |
| `mcp.tools` | the tools a server offered |
| `mcp.policy`, `mcp.rule` | you changed the servers or a tool rule (`how`: dashboard or approval) |
| `mcp.server_start`, `mcp.server_exit`, `mcp.server_error` | the real server's life cycle inside the sandbox |
| `mcp.message_dropped` | a message the guard could not check and held back |
| `approval.requested` / `approval.decided` with `details.kind = "mcp"` | the approval cards |

Analyzer rules (`crates/warden-analyzer/src/rules.rs`):
`mcp_injection` (every injection warning, at least medium; high warnings make the
analyst pause the sandbox until you resume it) and `mcp_blocked_burst` (3 or more
refused tool calls within 60 seconds, high from 8).

### API

| Method | Path | |
|---|---|---|
| GET | `/api/sandboxes/{id}/mcp` | servers, tools seen per server with their rules and warnings, guard status |
| PUT | `/api/sandboxes/{id}/mcp` | `{"servers": [...]}`; validated, nothing changes if an entry is refused |
| GET | `/api/sandboxes/{id}/mcp/calls?limit=` | tool call history, newest first, with answers and warnings |
| GET | `/api/sandboxes/{id}/mcp/config` | the wrapped `mcpServers` configuration |
| POST | `/api/sandboxes/{id}/mcp/servers/{name}/tools/{tool}` | `{"rule": "allow" \| "ask" \| "block" \| "default"}` |
| POST | `/api/sandboxes` | accepts `"mcp": {"servers": [...]}` |

A server entry: `{name, command, args, env, enabled, default_rule, tools: {tool: rule}}`.
Names: up to 48 letters, digits, `-` or `_`. The command is resolved to a full
path when saved. Environment names starting with `WARDEN_` and
`ANTHROPIC_API_KEY` are reserved.

## Limits (honest list)

- **Only stdio servers.** Servers reached over HTTP or SSE are refused with a
  clear message; they cannot be protected in this build.
- **Node.js from Program Files cannot run inside a sandbox.** Windows only lets
  an app sandbox start a program whose file allows it. The Node.js installer
  gives `C:\Program Files\nodejs` no entry for app sandboxes, and the files belong
  to the system, so AgentWarden cannot add one (Git for Windows does allow it).
  The server then fails with a plain explanation (`mcp.server_error`) and the
  dashboard warns about it. Use a copy of Node.js in a folder you own (for
  example the portable zip in your user folder) as the server's program. The
  same applies to `npx`: it lives in the same folder. AgentWarden makes the
  program and a script given as a full path readable for the sandbox; anything
  else the server needs (its own folder, `node_modules`, data) must be granted as
  a folder of the sandbox.
- **Node.js clients inside a sandbox cannot start a server over stdio pipes.**
  Node (libuv) cannot create the anonymous pipes for a child process inside an
  AppContainer. `warden-mcp` therefore also accepts `--client-pipe
  \\.\pipe\LOCAL\<name>` (the client creates the pipe in its own namespace); the
  end-to-end test uses that. Clients written in other languages (and Claude
  Code's native build) are expected to use plain stdio, which works; whether
  every agent's MCP client works inside the sandbox depends on that agent.
- Only `tools/call` is checked. `resources/read`, prompts and sampling requests
  pass through unchecked (they are recorded nowhere either).
- The injection scan is pattern based. It catches common wording, hidden
  comments and invisible text, not every possible attack. It warns; it does not
  remove the text.
- Batches are split into single messages.
- Files made readable for a server program are not made unreadable again when
  the server is removed (granting single files cannot be undone per file yet).
- Removing a server or changing a program takes effect at the next agent start;
  calls to a removed or turned-off server are refused right away.

## Testing

- Unit tests: `cargo test -p wardend mcp`, `cargo test -p wardend --bin warden-mcp`,
  `cargo test -p warden-core hz_mcp`, `cargo test -p warden-analyzer mcp`.
- End to end, against a test daemon (never the one you use):

  ```
  wardend.exe --data %TEMP%\aw-mcp-data --port 7892 --agent-dir agent
  node tests/mcp-e2e.mjs --port 7892 --data %TEMP%\aw-mcp-data ^
       --server-node %TEMP%\aw-mcp-node\node.exe --blocked-program "C:\Program Files\nodejs\node.exe"
  ```

  It creates a `command` sandbox that runs `tests/mcp-client.mjs` (a real MCP
  client) inside the sandbox against the sample server behind `warden-mcp`,
  answers the approval cards over the API (allow once, block, always allow),
  resumes the sandbox when the analyst pauses it, and checks what the client saw,
  the audit events, redaction, injection flags, analyzer alerts, the remembered
  rule, the history API and the fail-closed path. It also runs `warden-mcp` over
  plain stdio outside the sandbox: with the token of a second sandbox that is
  still running (the allowed call is answered, the rule-blocked call is refused
  by the rule), then after that sandbox is cut off from the network, and with the
  first sandbox's token after its agent exited (both times every call is refused
  because the sandbox is closed). Use `--analyzer off` if the daemon runs with
  `--no-analyzer`.
