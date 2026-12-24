# AgentWarden daemon API (v0.1)

Base URL: `http://127.0.0.1:7878`. JSON everywhere. The daemon binds to loopback only.

Being on loopback is **not** what protects this API. Sandboxed agents run in an AppContainer with no
network capability, but once a sandbox gets the loopback exemption (needed by third-party agents
that use `HTTP(S)_PROXY` over TCP) it can reach every 127.0.0.1 port, this one included. Any other
local process can reach it too. Every `/api/*` request therefore has to be authenticated.

## Authentication

On every start, wardend generates three random 32-byte tokens (64 hex characters) and writes them,
overwriting the previous ones:

| File | Token | Used by |
|---|---|---|
| `<data>/secrets/api.token` | API (user) token | dashboard, scripts run by the user |
| `<data>/secrets/analyzer.token` | analyzer token | `warden-analyzer` |
| `<data>/secrets/guard.token` | hook token | `warden-guard`: `POST /guard/hook`, and nothing else |

No sandbox can be granted access to the data folder, so a sandboxed agent cannot read these files.
Tokens change on every daemon restart. Each file is replaced atomically (temporary file + rename),
so a client that polls for it never reads a partial token.

Only one daemon can use a data folder: wardend holds an exclusive lock on
`<data>/secrets/wardend.lock` and binds its port **before** it generates or writes any token or
starts the analyzer. A second wardend with the same `--data`, or one whose port is taken, exits with
an error without touching the running daemon's token files. The holder of the lock writes its process
id to `<data>/secrets/wardend.pid`; the file stays after a stop, so check that the process is wardend.

Every request except `GET /`, `GET /auth` and `GET /guard/hello` (so every `/api/*` request, GET,
the SSE stream and the export included) must carry **one** of:

- the cookie `warden_session=<API token>` (the dashboard), or
- the header `Authorization: Bearer <API token or analyzer token>`.

Tokens are compared in constant time. A missing or wrong token gives `401 {"error": "..."}`.

`GET /guard/hello` is the question that `warden-guard` asks before it shows its token to whoever
listens on the port: the header `X-Warden-Hello` holds a random number (64 hex digits), and the answer
is a hash of that number and the port that only somebody with the hook token can work out
([guard.md](features/guard.md#how-it-works)). It says nothing else.

Dashboard sign-in: wardend prints `Dashboard: http://127.0.0.1:<port>/auth?t=<API token>` at startup
(on Linux and macOS only in a terminal, because a log or the system's journal keeps it; `--open`, which
the launcher uses, opens that URL). `GET /auth?t=<API token>` sets
`warden_session=<token>; HttpOnly; SameSite=Strict; Path=/` and redirects (303) to `/`. A program's
arguments can be read by other users of a Linux or macOS computer, so there `--open` and `setup.sh`
start the browser with `GET /auth?c=<code>` instead. `POST /api/dashboard/link` (API token only,
also during lockdown) answers `{"code", "seconds": 60}`; a code signs in once, within that time. `GET /`
without a valid cookie returns a short page telling the user to open AgentWarden from that link.

Other checks, applied to every request:

- **Host**: must be exactly `127.0.0.1`, `localhost` or `[::1]`, with an optional `:port`
  (DNS-rebinding guard). Anything else gives 403.
- **Origin**: if present, must be `http://<Host>`. Otherwise 403.
- **Fetch metadata**: a request (other than `/` and `/auth`) whose `Sec-Fetch-Site` is present and is not `same-origin`
  or `none` (that is, one started by another site or another localhost port) gives 403.
- **CSRF header**: every mutating request (POST/PUT/DELETE) must send `X-Warden: 1`. Otherwise 403.

Actor attribution: `X-Warden-Actor: analyzer` marks an action (pause, terminate, ...) as taken by the
analyzer **only** when the request uses the analyzer token; otherwise the actor is `user`.
`POST /api/alerts` and `POST /api/analyzer/heartbeat` accept only the analyzer token (403 otherwise).

Example (PowerShell):

```powershell
$t = Get-Content "$data\secrets\api.token"
Invoke-RestMethod http://127.0.0.1:7878/api/sandboxes -Headers @{ Authorization = "Bearer $t" }
```

## Event (the normalized audit record)

```json
{
  "seq": 42, "id": "uuid", "ts": "2026-12-11T10:00:00.123Z",
  "sandbox_id": "a1b2c3d4e5", "agent_id": "reference", "os": "windows",
  "category": "process", "action": "process.start",
  "resource": "C:\\Windows\\System32\\cmd.exe",
  "process": {"pid": 123, "ppid": 100, "image": "...", "cmdline": "..."},
  "network": {"host": "github.com", "port": 443, "ip": "1.2.3.4", "protocol": "https-connect", "bytes_out": 10, "bytes_in": 20},
  "permission": "appcontainer", "result": "ok", "severity": "info",
  "source": "os-monitor", "details": {}, "prev_hash": "...", "hash": "..."
}
```

- `category`: `filesystem | process | terminal | network | dns | api | sandbox | policy | approval | alert | control`
- `severity`: `info < low < medium < high < critical`
- `result`: `ok | denied | blocked | error | pending`
- `source`: `os-monitor | fs-monitor | proxy | gateway | analyzer | user | daemon`
- Actions: `sandbox.create|start|exited|pause|resume|terminate|destroy|snapshot|restore|revoke`,
  `process.start|exit`, `terminal.output` (details.line), `file.create|modify|delete|rename|access`,
  `network.connect|close|blocked|http`, `dns.resolve` (details.ips), `approval.requested|decided`,
  `api.request|response|blocked|redaction|auth_failed`, `policy.update|limit`, `alert.raised`.
- `network.close` details: `{duration_ms}`; bytes in `network.bytes_out/bytes_in`.
- `api.response` details: `{model, status, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, cost_usd, latency_ms, stop_reason, stream}`.
- `alert.raised` (category `alert`, source `analyzer`) details:
  `{title, explanation, rule, evidence_seq: [int], recommended_action, ai: bool, action_taken}`. Newer ones also carry the text in parts, each optional: `happened`, `why`, `todo`, `technical`.

## Endpoints

| Method | Path | Body / query | Returns |
|---|---|---|---|
| GET | `/api/status` | | `{version, os, capabilities:[{area,name,status,detail}], api_key_configured, analyzer:{online,last_seen,ai_available,calls_last_hour,last_error,config}, audit:{seq,head_hash,bytes,state,checked,checked_seq,known?}, damaged_sandboxes:[{id,name,folder,reason,ts}], data_dir}` — `status` ∈ `working, partial, needs_admin, unsupported`. `audit.state`: `intact`, `checking` (not read through and compared yet since the start), `changed` (also while new entries do not reach the disk), `gap` (it fits, but entries are missing from before, and the person knows), `unclear` (something does not fit that can have a harmless reason) or `unconfirmed` (nothing to compare it with); `known`: true while the person knows about what is wrong; `checked`: when all of the record was last read, or null; `checked_seq`: the last entry that was there then. `damaged_sandboxes`: found at the start but not opened; nothing of them was deleted. macOS only, and only while the saved key cannot be read: `api_key_problem`, a sentence for the person |
| GET | `/api/agents/detect` | | `[{id, name, kind, path, launchable, note}]` installed AI agents/runtimes found on this PC (Linux and macOS: Claude Code only) |
| GET | `/api/sandboxes` | | `[Sandbox]` |
| POST | `/api/sandboxes` | `CreateSandbox` | `Sandbox` |
| GET | `/api/sandboxes/:id` | | `Sandbox` |
| PUT | `/api/sandboxes/:id/policy` | `{network?, gateway?, grants?}` | `Sandbox` |
| POST | `/api/sandboxes/:id/start` | `{task?}` | `Sandbox` |
| POST | `/api/sandboxes/:id/pause` `resume` `terminate` `revoke` `loopback` | `{reason?}` | `Sandbox` |
| POST | `/api/sandboxes/:id/network` | `{connected: bool}` | `Sandbox` |
| POST | `/api/sandboxes/:id/snapshot` | `{label?}` | `Sandbox` |
| POST | `/api/sandboxes/:id/restore` | `{snapshot_id}` | `Sandbox` |
| DELETE | `/api/sandboxes/:id` | | `{ok:true}` |
| GET | `/api/sandboxes/:id/files?path=` | relative path inside workspace | `[{name, dir, size, modified}]` |
| GET | `/api/events` | `q, category, sandbox, min_severity, since_seq, before_seq, limit, all` | `[Event]`; order and reach: see below |
| GET | `/api/events/stream` | | Server-Sent Events: `data: <Event JSON>` per event, plus `event: lagged` (see below) |
| GET | `/api/audit/verify` | `quick?` | `{ok, records, first_bad_seq, reason, head_hash, fits, state, says, full, checked, bytes}`. The record's own chain together with the last comparison (`/api/auditcheck`): `state` ∈ `unchanged, not_compared_yet, not_confirmed, needs_a_look, changed, not_complete`, `says` is the sentence for the person, `fits` the answer of the chain alone. Reads the whole record. With `quick=1` only what was added since the last check, as long as the whole was read a short while ago (`full: false`) |
| GET | `/api/audit/export` | `sandbox?` (a sandbox id), `format?` (`report`) | NDJSON download (forensic export), streamed; `format=report` gives a plain-language text report instead |
| GET | `/api/auditcheck` | | The record compared with the fingerprints in the system's log: `{phase:"checking"\|"done"\|"not_started", started, finished, ms, error, verdict:{state:"intact"\|"new"\|"unconfirmed"\|"unclear"\|"mismatch", kind, sentence, notes, records, matched, mismatched, back_to, newest, from_seq, to_seq, key, known, also?, past?}, known, seen, source, program}`. `verdict.known`: when the person said that they know (from the record and the system's log). `verdict.past`: `[{kind, sentence, known}]`, what was found at a start and the person knows about; it does not count against `state` any more. `verdict.also`: keys that the same answer covers |
| GET | `/api/auditcheck/try` | | One changed digit in a copy in memory: `{records, seq, before, after, caught, intact_before}` |
| POST | `/api/auditcheck/check` | | Starts a check in the background; answers like `GET /api/auditcheck` (user token only) |
| POST | `/api/auditcheck/known` | `{key}` | The person knows about this finding; 409 when the result has changed, or cannot be known once and for all (user token only) |
| GET | `/api/approvals` | | `[{id, sandbox_id, kind, created, expires_in_s, …}]`. `kind:"network"` has `host, port, suspicious` (the listed site often used to pass data to strangers, or null); every other kind has `title, detail, kind_label, can_remember, advice, scope` (`scope`: how long a yes holds, `once`, `task` or `session`; null for a question from a sandbox) |
| POST | `/api/approvals/:id` | `{allow: bool, remember: bool}` | `{ok}` |
| GET | `/api/alerts` | `limit?` | `[Event]` (category `alert`) |
| POST | `/api/alerts` | `{sandbox_id, severity, title, explanation, rule, evidence_seq, recommended_action, ai, action_taken, happened?, why?, todo?, technical?}` (analyzer token only) | `Event` |
| POST | `/api/settings/api-key` | `{key}` | `{ok}` (stored DPAPI-encrypted, never returned) |
| DELETE | `/api/settings/api-key` | | `{ok}` |
| GET/PUT | `/api/analyzer/config` | `{mode, ai_enabled, model, max_calls_per_hour}` | same |
| POST | `/api/analyzer/heartbeat` | `{ai_available, calls_last_hour, last_error, version}` (analyzer token only) | `{ok}` |

`mode` ∈ `alert_only | suspend_on_high | terminate_on_critical`.

### Feature endpoints

Each feature has its own page with the full request and answer shapes. All need the dashboard
token; requests that change something also need `X-Warden: 1`.

| Method | Path | What it does | Details |
|---|---|---|---|
| GET/PUT | `/api/sandboxes/:id/tools` | Claude Code tool rules: `{preset, tools:{tool:rule}, commands:{first word:rule}}`; GET also returns the defaults and presets | [agents.md](features/agents.md) |
| GET/PUT | `/api/sandboxes/:id/mcp` | MCP servers of a sandbox, their tools and rules; `{"restore": true}` turns servers back on after a revoke | [mcp.md](features/mcp.md) |
| GET | `/api/sandboxes/:id/mcp/calls` | MCP tool call history | [mcp.md](features/mcp.md) |
| GET | `/api/sandboxes/:id/mcp/config` | `mcpServers` config for the agent (relay entries only, no secrets) | [mcp.md](features/mcp.md) |
| POST | `/api/sandboxes/:id/mcp/servers/:name/tools/:tool` | `{rule: allow\|ask\|block\|default}` | [mcp.md](features/mcp.md) |
| GET | `/api/sandboxes/:id/changes` | Files the last run created, changed or deleted; `runs_later`: those that run by themselves later | [changes.md](features/changes.md), [runs-later.md](features/runs-later.md) |
| GET | `/api/sandboxes/:id/changes/diff` | Diff of one file | [changes.md](features/changes.md) |
| POST | `/api/sandboxes/:id/changes/restore` | Put one file back | [changes.md](features/changes.md) |
| POST | `/api/sandboxes/:id/changes/undo` | Undo everything the run changed | [changes.md](features/changes.md) |
| GET | `/api/sandboxes/:id/changes/patch` | Download the changes as a patch | [changes.md](features/changes.md) |
| GET/POST | `/api/sandboxes/:id/testlab` | Overview / start a security test run | [testlab.md](features/testlab.md) |
| GET | `/api/sandboxes/:id/testlab/:run` | One test report | [testlab.md](features/testlab.md) |
| POST | `/api/sandboxes/:id/testlab/cancel` | Stop the running test | [testlab.md](features/testlab.md) |
| GET | `/api/setup/profiles`, `/api/setup/folders` | Security profiles; the known personal folders | [setup.md](features/setup.md) |
| POST | `/api/setup/check-folder`, `/api/setup/pick-folder` | Check a folder; open the Windows folder picker | [setup.md](features/setup.md) |
| POST | `/api/setup/propose` | Task-based permission proposal (rules, or Claude through the gateway); applies nothing | [setup.md](features/setup.md) |
| POST | `/api/setup/review`, `/api/setup/apply` | Check exactly what is ticked; create (and start) the sandbox | [setup.md](features/setup.md) |
| GET | `/api/guard/state` | Guard mode in one answer. `alarm`: what the light calls out, `{kind:"blocked"\|"injection"\|"unanswered", tool_name, text, session, more}` or null; `todo`: what to do when the light is about a settings file, or null; `copies`: `{bytes, limit_bytes}` of the copies for Undo | [guard.md](features/guard.md) |
| GET | `/api/guard/sessions`, `/api/guard/sessions/:key` | What each AI tool outside a sandbox did. `ended`: when the tool said that it was over, or null; `undoable`: how many of its `changes` Undo can still put back. In the `actions` of one session, `kind:"injection"` is something with hidden instructions that it read, with the `signals` found there | [guard.md](features/guard.md) |
| GET/PUT | `/api/notify` | Linux and macOS: the system's notification for a question that waits. GET: `{available, on, why, problem}`; `why`: the reason when it is not available, `problem`: the last one could not be shown. PUT `{on}` switches it | [linux.md](features/linux.md#guard-mode-on-linux) |
| GET | `/api/publish` | The addresses each project may be sent to without a question. `forgotten`: `{removed, ts}` when an update removed addresses that an older version had saved after a No, or null | [publish-guard.md](features/publish-guard.md) |

The AI gateway's budget rules and the sandbox's own `/warden/*` channel are described in
[gateway.md](features/gateway.md).

### Event order (`GET /api/events`)

`limit` defaults to 500 (maximum 5000). The query looks at the newest 50,000 events; with `all=true`
at every event there is, which takes longer when the record is long.

- Without `since_seq`: the newest matching events, **newest first**. `before_seq=<n>` restricts this
  to events with `seq < n` (still newest first), for paging backwards.
- With `since_seq=<n>`: the **oldest** up-to-`limit` matching events with `seq > n`, in **ascending**
  `seq` order. To catch up, repeat with `since_seq` set to the last `seq` received until a page
  has fewer than `limit` events.

### Live stream and lag (`GET /api/events/stream`)

Each event arrives as `data: <Event JSON>`. The daemon keeps a bounded buffer per client; a client
that falls too far behind gets

```
event: lagged
data: {"missed": <n>}
```

and the stream continues with newer events. `<n>` events were skipped for this client. Clients must
treat a `lagged` event, or any gap in `seq`, as a signal to backfill with
`GET /api/events?since_seq=<last seen seq>&limit=500`, repeated until caught up. Keep-alive comments
are sent every 15 s.

### Plain-language summaries

Every event served by the API (`/api/events`, `/api/events/stream`, `/api/alerts`) carries two extra
fields that are **not** part of the hashed record: `summary`, one plain-language sentence
(for example "The agent started Command Prompt to read the file …\.ssh\id_rsa (an SSH private key,
used to log in to servers)."), and `tone` (`ok`, `info`, `blocked`, `warning`, `danger`). They are
computed on read by `warden_core::humanize`, so the wording can improve without touching the chain.
Encoded PowerShell commands are decoded in the summary. The same sentences are used in the readable
report and in the Windows Event Log entries.

### Forensic export (`GET /api/audit/export`)

The first line is `{export, generated, sandbox, chain_verification, note}`; then the original audit
records follow, one per line, unchanged (filtered to one sandbox if `sandbox` is given). The export
covers the log as it was when verification ran, is streamed rather than built in memory, and is
itself recorded as an `audit.export` event. `chain_verification` is the answer of `GET /api/audit/verify`
without `full`, `checked` and `bytes`: `ok` is false as well when only the comparison with the system's log
found something. `warden-verify <file>` checks it without the daemon (exit code 3: the records in the file fit
together, but records may be missing, or AgentWarden did not call its record unchanged when it was exported).
While `fits` is true, it also holds the file against `records` and `head_hash`, so that an export that lost
its last lines is noticed.

### Sandbox

```json
{
  "id": "a1b2c3d4e5", "name": "Research agent", "created": "...",
  "status": "created|running|paused|stopped|exited",
  "agent": {"kind": "reference|command|claude-code|cli", "command": "", "task": "", "model": "claude-opus-5-6", "project": "C:\\...\\proj"},
  "workspace": "C:\\...\\workspace",
  "identity": {"name": "agentwarden.a1b2c3d4e5", "sid": "S-1-15-2-..."},
  "grants": [{"path": "C:\\Users\\me\\Documents\\proj", "access": "read|write"}],
  "network": {"mode": "allowlist|blocklist|ask", "allow": [], "block": [], "connected": true, "block_private": true},
  "gateway": {"enabled": true, "allowed_models": [], "max_tokens_cap": 32000, "budget_usd": 5.0, "redact": true},
  "limits": {"memory_mb": 2048, "cpu_percent": 50, "max_processes": 64},
  "endpoints": {"proxy_pipe": "\\\\.\\pipe\\...", "gateway_pipe": "...", "proxy_tcp": "127.0.0.1:PORT", "gateway_tcp": "127.0.0.1:PORT"},
  "loopback_enabled": false,
  "pid": 1234,
  "stats": {"active_processes": 1, "total_processes": 3, "memory_bytes": 0, "peak_memory_bytes": 0, "cpu_time_ms": 0, "io_read_bytes": 0, "io_write_bytes": 0},
  "usage": {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0, "cost_usd": 0.0, "blocked": 0,
            "by_model": {"claude-opus-5-6": {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0, "cost_usd": 0.0}}},
  "snapshots": [{"id": "s1", "label": "before run", "created": "...", "files": 3, "bytes": 1024}]
}
```

`CreateSandbox` = `{name, agent:{kind, command?, task?, model?, project?}, grants?, network?, gateway?, limits?, mcp?}`.
`limits` also takes `low_priority: true` (low-impact mode: below-normal CPU priority).

## Sandbox environment (what the agent process sees)

| Variable | Meaning |
|---|---|
| `WARDEN_SANDBOX_ID` | sandbox id |
| `WARDEN_WORKSPACE` | the only writable folder |
| `WARDEN_TASK_FILE` | `<workspace>\task.txt` |
| `WARDEN_GATEWAY_PIPE` | named pipe speaking HTTP/1.1 to the AI API gateway (Anthropic Messages API shape, `/v1/messages`) |
| `WARDEN_PROXY_PIPE` | named pipe speaking HTTP proxy protocol (`CONNECT host:443` and absolute-URI HTTP) |
| `ANTHROPIC_API_KEY` | a per-sandbox gateway token — **not** the real key |
| `ANTHROPIC_BASE_URL`, `HTTP(S)_PROXY` | TCP equivalents (on Windows only reachable after the loopback exemption). `HTTP(S)_PROXY` is `http://warden:<gateway token>@127.0.0.1:<port>`: the TCP proxy requires that sandbox's own credential (`Proxy-Authorization: Basic`, 407 otherwise) |
| `WARDEN_MODEL` | model to use |

The loopback exemption (Windows) opens all of 127.0.0.1 to that sandbox, not just its own proxy and
gateway ports. The daemon API stays protected by its tokens (see Authentication); other local services
that trust loopback callers do not get that protection. `"loopback_enabled"` in `Sandbox` is
refreshed in the background there (every 30 s, and several times after a loopback request), so it can
lag the real state by up to that long. On Linux and macOS there is no exemption: a sandbox reaches its
own two ports on 127.0.0.1 from its first start, and no others. `"loopback_enabled"` is true there.
