# MCP security gateway

MCP servers give an AI agent extra tools: reading notes, searching the web,
using a database, and so on. Each tool call is a request from the agent that
something on your PC carries out, and each answer is text that goes straight
back into the AI. The MCP gateway puts AgentWarden between the agent and every
MCP server of a sandbox:

- **Each server runs in a sandbox of its own**, separate from the agent. The
  agent cannot read the server's program, its environment values (API keys you
  give it) or its folders, and can only reach it through AgentWarden.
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
   line and, if needed, environment variables as `NAME=value` (they are given
   only to the server, never to the agent) and folders the server may read or
   change. You can also paste the `"mcpServers"` block of a Claude Code or Claude
   Desktop configuration.
2. Choose what happens with tool calls: **Ask me** (default), **Allow** or
   **Block**. After the agent has connected once, the MCP tab lists every tool the
   server offers with its description, and you can set each tool on its own.
3. Start the agent. Claude Code agents get the servers automatically (see
   *For other agents* below). When a call needs your decision, a card appears at
   the top of the dashboard with the tool, what the server says it does and the
   arguments (every argument is listed; very long values are shortened and the
   card says so): **Allow once**, **Always allow**, **Block** or **Always
   block**. "Always" stores a rule for that tool in this sandbox; it is only
   offered when the card shows the arguments in full. If nobody answers within
   280 seconds, the call is blocked.

Rules apply immediately, also to a running agent. A new server is offered the
next time the agent starts; a changed program, arguments, environment or
folder list is used from the agent's next connection to that server.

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
every entry is `warden-mcp.exe connect --server <name> --pipe <pipe>`. Pass it to
Claude Code with `--mcp-config <file> --strict-mcp-config` (`--strict-mcp-config`
makes Claude ignore MCP servers configured elsewhere, which would not be
guarded). It holds no program paths, arguments, environment values or keys:
the pipe only accepts connections from this sandbox's agent identity, and only
while AgentWarden runs.

## How it works

```
 agent's sandbox                     wardend (you)                      server's own sandbox
 ┌───────────────────┐   pipe    ┌──────────────────────┐   pipe   ┌─────────────────────────────┐
 │ agent ─stdio─▶    │──────────▶│ rules, approvals,    │─────────▶│ warden-mcp host ─stdio─▶    │
 │ warden-mcp connect│ (agent    │ redaction, injection │ (server  │ real MCP server (env, its   │
 │                   │  SID only)│ scan, audit log      │ SID only)│ program, script, folders)   │
 └───────────────────┘           └──────────────────────┘          └─────────────────────────────┘
```

- **The real server never runs as the agent.** For each sandbox and server,
  AgentWarden creates a separate AppContainer identity
  (`agentwarden.<sandbox>.mcp.<hash>`), grants only that identity the server's
  program, a script given as a full path, the folders you list for the server
  and a work folder of its own (`mcp/<server>` in the sandbox folder, used as
  its home and temp folder). The identity is removed, and its grants revoked,
  when the server is removed or turned off and when the sandbox is deleted.
- **Environment values stay with the server.** They are stored in the policy
  and sent by the daemon straight to the server's host process over its private
  pipe. They are not in the agent's MCP config, the agent's command line, the
  workspace copy of the settings, or the audit log.
- **The agent side is only a relay.** `warden-mcp connect` copies stdio to a
  named pipe the daemon listens on (`\\.\pipe\agentwarden-<sandbox>-mcp-<server>-<random>`),
  whose ACL lets in only the agent's AppContainer SID. When the agent connects,
  the daemon starts the server in its own sandbox (`warden-mcp host`, which
  then starts the program) and relays every message itself. Up to 4
  connections per server at a time.
- **Every check runs in the daemon:** each `tools/call` (also one sent as a
  notification or inside a batch) is checked against your rules before the
  server sees it, and a refused call is answered with
  `{"content":[{"type":"text","text":"Blocked by AgentWarden: <reason>"}],"isError":true}`.
  Answers to `tools/call`, `resources/read` and `prompts/get` are cleaned
  (redaction, size limit of 256 K characters, injection scan). Answers to
  `tools/list` are cut to the fields MCP defines with size limits, scanned as a
  whole (names, descriptions, schemas, annotations) and the tool inventory is
  updated: tools are never dropped from it, and a description that changed
  since AgentWarden first saw it is flagged.
- **Fails closed:** if the server cannot be prepared or started, if the
  daemon cannot be reached, or if a tool list cannot be checked, requests get an
  error and nothing unchecked reaches the agent.
- Messages AgentWarden cannot check are not forwarded: lines that are not valid
  JSON (the agent gets a JSON-RPC parse error), lines over 32 MiB, answers to
  requests nobody sent, and MCP tasks (`tools/call` with `task`, `tasks/*`),
  whose answers would arrive later and unchecked; `capabilities.tasks` is
  removed from the server's `initialize` answer. Each is recorded as
  `mcp.message_dropped`.
- **Network:** the server gets no network access of its own. Its host starts a
  small proxy on loopback (with a random password) that forwards to the parent
  sandbox's network proxy, so the server's traffic follows the sandbox's network
  rules and is recorded like the agent's. Programs that ignore
  `HTTPS_PROXY`/`HTTP_PROXY` get no network.
- Node.js from Program Files cannot be started in an app sandbox; AgentWarden
  starts its own copy of Node.js (the one it uses for agents) instead, so
  `node` as installed works as the server program.
- The daemon side is `crates/wardend/src/mcp.rs` (checks, policy) and
  `crates/wardend/src/mcp/host.rs` (identities, pipes, the relay). The policy is
  stored per sandbox (`ext.mcp`); tools a server offered are remembered in
  `mcp-tools.json`, server identities and their grants in `mcp-hosts.json`,
  both in the sandbox folder.

### Events

| Event | Meaning |
|---|---|
| `mcp.call` | a tool call and the decision (`result` ok/blocked; `details.by`: tool_rule, server_default, user, no_answer, not_configured, disabled, invalid) |
| `mcp.result` | an answer to a tool call, resource read or prompt (`details.method` for the latter two): size, `redacted` counts, `truncated`, `is_error` (medium severity when secrets were removed) |
| `mcp.injection` | suspected prompt injection (`where`: result) or tool poisoning (`where`: tool_description), medium or high |
| `mcp.tools` | the tools a server offered; `changed` lists tools whose description changed (medium) |
| `mcp.policy`, `mcp.rule` | you changed the servers or a tool rule (`how`: dashboard or approval) |
| `mcp.server_start`, `mcp.server_exit`, `mcp.server_error` | the real server's life cycle in its own sandbox (`sid`, `identity`, `stopped_by`) |
| `mcp.message_dropped` | a message AgentWarden could not check and held back (`reason`: invalid_json, too_large, unexpected_response, unsupported) |
| `approval.requested` / `approval.decided` with `details.kind = "mcp"` | the approval cards |

Process events of the server (`process.start`/`process.exit`, its output as
`terminal.output`, redacted) carry `agent_id` `mcp:<server>`.

Analyzer rules (`crates/warden-analyzer/src/rules.rs`):
`mcp_injection` (every injection warning, at least medium; high warnings make the
analyst pause the sandbox until you resume it) and `mcp_blocked_burst` (3 or more
refused tool calls within 60 seconds, high from 8).

### API

| Method | Path | |
|---|---|---|
| GET | `/api/sandboxes/{id}/mcp` | servers, tools seen per server with their rules, warnings and changes, guard status, which servers are running |
| PUT | `/api/sandboxes/{id}/mcp` | `{"servers": [...]}`; validated, nothing changes if an entry is refused |
| GET | `/api/sandboxes/{id}/mcp/calls?limit=` | tool call history, newest first, with answers and warnings |
| GET | `/api/sandboxes/{id}/mcp/config` | the `mcpServers` configuration (relay entries only) |
| POST | `/api/sandboxes/{id}/mcp/servers/{name}/tools/{tool}` | `{"rule": "allow" \| "ask" \| "block" \| "default"}` |
| POST | `/api/sandboxes` | accepts `"mcp": {"servers": [...]}` |

A server entry: `{name, command, args, env, folders: [{path, access: "read"|"write"}], enabled, default_rule, tools: {tool: rule}}`.
Names: up to 48 letters, digits, `-` or `_`. The command is resolved to a full
path when saved. Environment names starting with `WARDEN_` and
`ANTHROPIC_API_KEY` are reserved. Up to 16 folders; drive roots, Windows,
Program Files, ProgramData and AgentWarden's data folder are refused.

From inside a sandbox, the only MCP endpoint is a dry run
(`/warden/mcp/check` answers what *would* happen, with `dry_run: true`, and
records nothing); calls, answers and tool lists are only handled by the daemon
on its own relay.

When an approval card cannot show every argument in full, it says what is left
out and offers only *Allow once* and *Block*, so a rule is never stored for a
call you could not fully see.

## Limits (honest list)

- **Only stdio servers.** Servers reached over HTTP or SSE are refused with a
  clear message; they cannot be protected in this build.
- **The injection scan is pattern based.** It looks at the text after
  normalizing look-alike letters, fullwidth and math letters and removing
  invisible characters, and flags hidden text it finds. It catches common
  wording, not every possible attack, and it warns; it does not remove the text.
  What a server does with an allowed call is up to the server.
- **Requests from the server to the agent pass through.** Sampling,
  elicitation, roots and notifications from the server reach the agent unchecked
  (they are not tool answers). Only answers to `tools/call`, `resources/read` and
  `prompts/get` are cleaned.
- **MCP tasks are not supported**; task-based calls are refused.
- **Network only through the sandbox's proxy.** A server that ignores the proxy
  variables has no network.
- **Programs that do not allow app sandboxes.** Windows only lets an app
  sandbox start a program whose file allows it. AgentWarden handles Node.js from
  Program Files (it uses its own copy); other programs installed for all users
  may still be refused. The server then fails with a plain explanation
  (`mcp.server_error`). Use a copy of the program in a folder you own.
  `npx`, `uvx` and similar launchers usually need more folders than the server
  gets; list them as the server's folders or point the server at the installed
  script.
- **Changes apply to new connections.** A new server is offered to the agent
  the next time it starts (Claude Code reads its MCP config at start). A changed
  program, arguments, environment or folder list ends the server's open
  connections; the agent's next connection uses the new settings. Rules apply
  right away.
- Batches are split into single messages.
- For sandboxes made with an older version, script files that were made
  readable for the agent are revoked from the agent when the sandbox is started
  or deleted; other files a server needed back then are not tracked.

## Testing

- Unit tests: `cargo test -p wardend mcp`, `cargo test -p wardend --bin warden-mcp`,
  `cargo test -p warden-core hz_mcp`, `cargo test -p warden-analyzer mcp`.
- End to end, against a test daemon (never the one you use):

  ```
  node tests/mock-anthropic.mjs --port 7993 --steps steps.json
  set WARDEN_UPSTREAM=http://127.0.0.1:7993
  wardend.exe --data %TEMP%\aw-mcp-data --port 7893 --agent-dir agent
  node tests/mcp-e2e.mjs --port 7893 --data %TEMP%\aw-mcp-data
  node tests/mcp-e2e.mjs --port 7893 --data %TEMP%\aw-mcp-data --claude %USERPROFILE%\.local\bin\claude.exe --mock-log mock.ndjson --claude-only
  ```

  `steps.json` for the Claude Code run:
  `[{"tool":"mcp__notes__read_note","input":{"name":"todo"}},{"tool":"mcp__notes__delete_everything","input":{"path":"C:\\"}},{"tool":"mcp__notes__fetch_page","input":{"url":"https://example.com/minecraft-tips"}}]`.
  Set the test daemon's analyzer to `alert_only` (`PUT /api/analyzer/config`)
  before the Claude Code run, because the sample server has a poisoned tool.

  The first run creates a `command` sandbox that runs `tests/mcp-client.mjs` (a
  real MCP client) inside the sandbox against the sample server, answers the
  approval cards over the API (allow once, block, always allow), resumes the
  sandbox when the analyst pauses it, and checks what the client saw, that the
  server ran under its own identity, that the server's environment value
  reached neither the agent's config, workspace nor the audit log, the audit
  events, redaction, injection flags, analyzer alerts, the remembered rule, the
  history API, refused MCP tasks, plain stdio through `warden-mcp connect`
  outside the sandbox and the fail-closed path. Use `--analyzer off` if the
  daemon runs with `--no-analyzer`. `--blocked-program <exe>` checks the
  explanation for a program Windows refuses to start in the server's sandbox.
