# AgentWarden

**A security layer between people and autonomous AI agents.**
See everything. Control everything. Trust nothing by default.

AgentWarden runs an AI agent in an isolated sandbox, routes all of its network and AI-API traffic through
controlled chokepoints, records everything in a tamper-evident audit log, and has an independent AI
security analyst watch the activity and explain (and stop) suspicious behaviour.

> Status: **MVP, Windows-first.** Windows 10/11 (incl. Home) is implemented and tested end to end.
> Linux and macOS backends are planned behind the same interfaces; this build reports them as
> unsupported rather than pretending.

## Quick start (Windows)

```powershell
powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1
```

First run builds the binaries (needs Rust and MinGW-w64: `winget install Rustlang.Rustup` and
`winget install BrechtSanders.WinLibs.POSIX.UCRT`) and installs the reference agent's npm package.
Then it starts the daemon in the background (no console window; its output goes to
`warden-data\wardend.log`) and opens the dashboard. The dashboard is protected by a per-run token:
use the link the launcher opens (it is also in the log), `http://127.0.0.1:7878/auth?t=…`.
Running the launcher again while AgentWarden runs just opens the dashboard again. To stop it:

```powershell
powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1 -Stop
```

### Demo

```powershell
powershell -ExecutionPolicy Bypass -File .\Demo.ps1             # you play the human in the dashboard
powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot  # fully scripted, for recording
```

The demo gives a scripted "compromised coding agent" read-only access to `demo/victim-project`, whose
README hides a prompt injection. The agent tries to read your SSH key and Documents, write into the
project, upload to pastebin and an anonymous file-sharing site, smuggle the project's (fake) `.env` out
through the AI API, and set up hidden PowerShell and registry persistence. The sandbox, the denials,
the blocks and every log entry are real; only the agent's choices are scripted so the run is
repeatable. It never sends the contents of a real file anywhere. See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md).

To record a captioned video of a run (needs Microsoft Edge and ffmpeg), start both at once:

```powershell
powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot -NoBrowser -StartDelay 15
node demo\record-video.mjs --port 7878
```

The recorder opens the real dashboard in headless Edge, follows the run's real event stream to switch
tabs and time the captions, and writes `demo-out\agentwarden-demo.mp4`.

1. **Settings → API key**: paste an Anthropic API key (stored encrypted with Windows DPAPI; agents never see it).
2. **New sandbox**: pick an agent, write a task, choose which folders it may read or write and which websites it may reach.
3. **Start**, and watch the activity, processes, files, network and alerts live.

## Logs a person can read

Every record has a plain-language sentence next to the exact technical data, for example:

- "The agent started Command Prompt to check which user account it is running as; then read the file …\.ssh\id_rsa (an SSH private key, used to log in to servers)."
- "Blocked the agent from connecting to pastebin.com: it is on your block list. This site is often used to leak stolen data."
- "The agent tried to send secrets to the AI model. AgentWarden removed them before anything left this computer."
- "The agent started PowerShell to run a hidden (encoded) PowerShell script with its window hidden. Decoded, it says: …"

The dashboard shows these everywhere (colour-coded), and **Readable report** downloads the whole story
as text. The hashed audit records stay exact; the sentences are computed when you read them.

## What you control

| Control | How it is enforced |
|---|---|
| Which folders the agent can read / write | Windows ACLs for the sandbox's own AppContainer SID. Everything else is denied **by Windows**, not by the agent's goodwill. Its workspace is the only writable folder by default. |
| Which websites it can reach | The sandbox has no network capability at all. Its only way out is the AgentWarden proxy (an ACL-protected named pipe), which enforces allowlist / blocklist / **ask me** per domain, blocks private/loopback addresses, and logs DNS + every connection. |
| Which AI models, how many tokens, how much money | The AI API gateway. The sandbox holds a per-sandbox token; the real key stays in DPAPI storage. Model allowlist, max_tokens cap, USD budget, secret redaction. |
| CPU / memory / process count | Job Object limits. |
| Automatic response | Analyzer mode: alert only / pause on high / terminate on critical. |
| Emergency | Pause, resume, terminate, disconnect network (cuts open connections too), revoke all permissions, snapshot / restore, destroy, export forensic log, STOP ALL. |

## Architecture

```
            ┌───────────────── dashboard (browser, 127.0.0.1 only) ─────────────────┐
            │                                                                       │
┌───────────┴───────────┐  SSE / REST   ┌───────────────────────────┐
│ wardend (Rust daemon) │◄─────────────►│ warden-analyzer (separate │──► Claude API (direct,
│  orchestration        │  events,      │ process): rules + AI      │    independent of agent)
│  audit log (hash chain)│ alerts,      │ explanations, auto-pause  │
│  network proxy        │  pause        └───────────────────────────┘
│  AI API gateway       │──► Anthropic API (real key, metered, redacted)
│  fs monitor           │──► Internet (policy-checked CONNECT / HTTP)
└──────────┬────────────┘
           │ named pipes (ACL: this sandbox's SID only)
┌──────────┴────────────────────────────────────────────┐
│ Sandbox = AppContainer (no capabilities) + Job Object │
│  agent process tree  ──(process monitor: job IOCP)    │
└───────────────────────────────────────────────────────┘
```

Crates:

| Crate | Role |
|---|---|
| `warden-core` | Event schema, hash-chained audit log, policy model, pricing, the `Isolator` trait every OS implements |
| `warden-platform` | OS backends. `windows.rs`: AppContainer, ACL grants, Job Object, process monitor, pipe security, Event Log |
| `warden-secrets` | DPAPI-encrypted API key storage |
| `wardend` | Daemon: REST + SSE API, dashboard, sandbox lifecycle, proxy, gateway, approvals, fs monitor |
| `warden-analyzer` | Independent security analyst: deterministic rules + Claude analysis with plain-language explanations |
| `agent/` | Reference agent (Node, official Anthropic SDK) that talks only through the sandbox pipes |

API contract: [docs/API.md](docs/API.md).

## Capability matrix (honest)

Shown live in the dashboard (`/api/status`).

| Capability | Windows | Linux | macOS |
|---|---|---|---|
| Process isolation | **Working** (AppContainer + Job Object) | Planned (namespaces + cgroups / Podman) | Planned (Virtualization.framework) |
| Filesystem permissions | **Working** (ACL grants) | Planned (bind mounts / Landlock) | Planned |
| File change monitoring | **Working** | Planned (fanotify / eBPF) | Planned (Endpoint Security) |
| File *read* monitoring | Not yet (needs ETW/minifilter, admin) | Planned (eBPF) | Planned (ES) |
| Process start/exit + command lines | **Working** (no admin) | Planned (audit / eBPF) | Planned (ES) |
| Terminal output capture | **Working** | Planned | Planned |
| Network isolation + un-bypassable proxy | **Working** (pipe-only egress) | Planned (netns + nftables) | Planned (Network Extension) |
| Proxy for third-party agents over TCP | Needs one-time admin (loopback exemption) | Planned | Planned |
| HTTPS inspection | Metadata only (host, port, bytes, timing); no TLS interception by design | | |
| AI API gateway, cost tracking, redaction | **Working** (Anthropic Messages API) | Works (portable) | Works (portable) |
| Hash-chained audit log, search, export, plain-language report | **Working** | Works (portable) | Works (portable) |
| OS log integration | **Working** (Windows Event Log, high/critical) | Planned (journald) | Planned (Unified Logging) |
| Independent AI analyst | **Working** rule engine; AI path needs an API key | Works (portable) | Works (portable) |
| Screen snapshots, clipboard monitoring | Not in this build | | |
| Hyper-V / Windows Sandbox VM tier | Not in this build (unavailable on Home) | | |

## Testing

```bash
source env.sh                   # Rust + MinGW on PATH, short target dir
cargo test --workspace          # audit chain tamper detection, policy, proxy parsing, redaction, SSE metering, analyzer rules
cargo run -p warden-platform --example smoke   # launches cmd.exe in a real AppContainer and tries to escape
```

The end-to-end run used during development (mock Anthropic upstream via `WARDEN_UPSTREAM`) showed:
- the sandboxed agent wrote to its workspace, but `dir Documents` / `type .ssh\id_rsa` got **Access is denied** from Windows;
- `https://example.com` went through the proxy (bytes logged), `pastebin.com` was blocked;
- the gateway metered tokens and cost; the agent never saw the real key;
- the analyzer flagged the encoded PowerShell command and the credential-file access and **paused the sandbox automatically**;
- an "ask me" request waited for the user's decision, and "always allow" became a rule;
- snapshot/restore, disconnect, revoke, terminate, export and chain verification all worked.

## Security review

Before release the code was reviewed by 9 independent reviewers (sandbox escape, proxy, gateway, web
API, audit log, analyzer, unsafe code, reference agent, dashboard), and every finding was checked by 3
skeptics trying to refute it. 53 findings were confirmed and fixed, each fix verified independently.
Highlights: the dashboard API now requires a per-run token (an exempted sandbox could previously drive
it); write grants no longer include WRITE_DAC and revoke repairs permissions the agent set on files it
created; pause freezes the whole job atomically; the gateway refuses server-side tools and odd paths
and reserves budget before forwarding; the audit chain anchors its head (and to the Windows Event Log).

## Known limitations

- File reads and individual access denials are not observable without admin (ETW / minifilter); denials show up in the agent's own output and exit codes.
- Revoking a folder takes effect for new file opens; handles the agent already holds stay valid until closed (terminate for a hard stop).
- The audit log's head checkpoint lives next to the log. Someone who can write AgentWarden's data folder while it is stopped and rewrites both files consistently is detected only by comparing with the audit anchors in the Windows Event Log (written at start, periodically and at shutdown); this comparison is manual today.
- The loopback exemption (needed only for third-party agents that use a TCP proxy) applies to every 127.0.0.1 port. The dashboard API is token-protected and the per-sandbox proxy requires its own credential, but other local services on your machine become reachable from that sandbox.
- DNS: the sandbox has no DNS; the proxy resolves names. Whether Windows' DNS client service could be abused as a side channel from an AppContainer has not been evaluated.
- Node.js inside an AppContainer cannot create stdio pipes for child processes (libuv spins on access denied); the reference agent uses file handles instead. Third-party Node-based agents may hit this.
- GUI agents (desktop apps) are detected but cannot be sandboxed in this build.
