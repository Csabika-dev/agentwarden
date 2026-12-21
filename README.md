# AgentWarden

**A security layer between people and autonomous AI agents.**
See everything. Control everything. Trust nothing by default.

AgentWarden runs an AI agent in an isolated sandbox, routes all of its network and AI-API traffic through
controlled chokepoints, records everything in a tamper-evident audit log, and has an independent AI
security analyst watch the activity and explain (and stop) suspicious behaviour.

> Status: **MVP, Windows-first.** Windows 10/11 (incl. Home) is implemented and tested end to end.
> **Linux** has a namespace sandbox in this build (no root needed; see
> [docs/features/linux.md](docs/features/linux.md)), and **macOS** has a Seatbelt sandbox (see
> [docs/features/macos.md](docs/features/macos.md)). The daemon `wardend` builds for both, with
> its proxy and AI gateway on private Unix sockets and `wardend --install-autostart` for start at
> login. Both compile, and their logic is tested on every system, but their end-to-end tests run
> only on the CI's Ubuntu and Mac machines: they are **proven only once CI has run there**.
> Guard mode (checking the AI tools you already use) is Windows only in this build. Whatever a
> system cannot do is reported as unsupported rather than pretended.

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
2. **Protect my PC** (easy setup): pick an agent (Claude Code, another command-line agent, or the
   reference agent), describe the task, and AgentWarden proposes only the folders, websites and tool
   permissions that task needs. You tick what to allow. Or use **New sandbox** to set everything by hand.
3. **Start**, and watch the activity, processes, files, network and alerts live.

## Protecting real coding agents

| Feature | What it does | Details |
|---|---|---|
| **Claude Code in a sandbox** | Runs Claude Code (or any command-line agent) in the AppContainer with only its project folder writable. Every tool call goes through AgentWarden first: allowed, blocked, or held for your approval by tool and by command (presets careful / balanced / developer / trusting). Approvals show the whole command; a command with hidden characters or text that looks like a secret is blocked rather than shown cut short. | [agents.md](docs/features/agents.md) |
| **MCP security gateway** | Each MCP server runs in its own sandbox, started by AgentWarden. The agent only gets a relay. Every tool call is checked against your rules (allow / ask / block per tool); answers are cleaned of secrets and scanned for prompt injection; poisoned tool descriptions are flagged. Server secrets never reach the agent. | [mcp.md](docs/features/mcp.md) |
| **Deletes in Guard mode** | Before an AI tool's delete command runs, works out from its text which files it names (1 second and 20,000 entries at most), says how many, how big and where on the question, and saves them so Undo can put them back (at most 2,000 files, 20 MB each; folders a command can rebuild are left out). When it cannot save them all, it asks first in every profile and says "AgentWarden cannot undo this"; a target only known when the command runs is said so, not guessed. Scripts and programs that delete files themselves are not seen. | [deletes.md](docs/features/deletes.md) |
| **Changes and Undo** | Saves a checkpoint of the folders the agent may change before each run, lists every file it created, changed or deleted with a diff, and puts back one file or everything. | [changes.md](docs/features/changes.md) |
| **Security test lab** | One click runs up to 17 simulated attacks (SSH key theft, uploads, secrets to the AI, persistence, hidden PowerShell, process flood, MCP and tool abuse) in a hidden copy of the sandbox and reports which protections held, in plain words. | [testlab.md](docs/features/testlab.md) |
| **Easy setup and task-based permissions** | Profiles (Casual, Developer, Strict, Research, Custom), a proposal built from the task (by rules, or by Claude through the gateway, whose answer is checked and can never exceed the rules), a review of exactly what is ticked, and a low-impact mode for gaming (at most 15% of the processor, at below-normal priority). | [setup.md](docs/features/setup.md) |
| **Publish guard** | Before a protected AI tool pushes a project's code to an address the project did not have when the session started, forces a push, makes a repository or gist public, publishes a package, image or release, copies files to another machine or bucket, or deletes something outside this PC (`terraform destroy`, `gh repo delete`, `DROP DATABASE`), it asks once, naming the destination and saying what cannot be undone. A push to the usual remote stays quiet; a yes makes the address known for the project. It sees only the commands an AI tool reports (Guard mode, and Claude Code in a sandbox), not what a script does by itself. | [publish-guard.md](docs/features/publish-guard.md) |
| **Files that run later** | A git hook, an npm install script or an AI tool's own settings do their work after the session is over. Before a protected AI tool changes one from a fixed list (git hooks and settings, `.husky`, editor tasks, `.npmrc`, AI tools' settings and skills, shell profiles), AgentWarden asks once per file and session and says when it runs (an AI tool's own settings: at every change, by the fixed rules). `package.json`, `build.rs` and workflows never ask; with the others they are on a "Runs later" list, for a sandbox and for a Guard session, that shows what is new (a new `postinstall` script) with a button to put it back. It goes by file name, as far as the command names it: files outside the list, and files a script writes by itself in Guard mode, are not recognised. | [runs-later.md](docs/features/runs-later.md) |
| **Budget you can trust** | The AI gateway reserves the worst case of every request (fallback models, cache writes, compaction) before it is sent, so the spending limit holds. | [gateway.md](docs/features/gateway.md) |
| **The record checks itself** | At every start and on one click, compares the activity record with the fingerprints AgentWarden wrote into the system's own log, and says in one sentence what came out. A mismatch is a critical entry and a red light; where a harmless explanation cannot be told from the other one, a yellow one. `warden-verify` checks an exported record without AgentWarden. It shows that the record matches what was written down, not that it is complete, and reaches back only as far as the system's log does; a program running as you can push old fingerprints out of that log, or imitate them. Run on Windows; on Linux and macOS (administrator account needed) the reading is built but has not run on a real system. | [record-check.md](docs/features/record-check.md) |
| **Decoy keys** | Fake keys in real formats (AWS, SSH, GitHub, a production `.env`), made once per installation, in each new sandbox's own home folder. When one shows up in a sandboxed agent's message to the AI, a plain-HTTP web request, a tool result or an MCP call, the sandbox is paused and a critical record says which decoy, never its value. Opt-in for the AI tools you already use (Guard mode): decoy files in your home folder, removed with one click; an action that names one is refused. It only fires where AgentWarden sees text: a send inside HTTPS is not seen, and silence proves nothing. | [decoy-keys.md](docs/features/decoy-keys.md) |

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
| What Claude Code's tools may do | A hook inside the sandbox asks the daemon before every tool call; rules per tool and per command, approvals in the dashboard. A closed, stopped or revoked sandbox gets no to everything. |
| Which MCP tools it may call | MCP servers run under their own AppContainer identity; the daemon relays and checks every message. |
| Undo | Checkpoints of the granted folders before each run; per-file restore or undo everything. |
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
| `warden-platform` | OS backends. `windows.rs`: AppContainer, ACL grants, Job Object, process monitor, pipe security, Event Log. `linux/`: namespaces, mount tree, Landlock, seccomp, cgroup v2, pty, journald; `warden-sandbox-init` is each Linux sandbox's PID 1. `macos/`: Seatbelt profile, process group control, process monitor, pty capture, limits, Unified Logging, connections view, LaunchAgent file |
| `warden-secrets` | API key storage: DPAPI-encrypted on Windows, the login Keychain on macOS, a 0600 file (not encrypted) on Linux |
| `wardend` | Daemon: REST + SSE API, dashboard, sandbox lifecycle, proxy, gateway, approvals, fs monitor |
| `warden-analyzer` | Independent security analyst: deterministic rules + Claude analysis with plain-language explanations |
| `agent/` | Reference agent (Node, official Anthropic SDK) that talks only through the sandbox pipes; `lab-probe.js` for the test lab |
| `warden-bridge` (in `wardend`) | Runs inside the sandbox with Claude Code: loopback forwarders to the sandbox pipes and the tool-check hook |
| `warden-mcp` (in `wardend`) | `connect`: the agent's relay to an MCP server; `host`: starts the real server in its own sandbox |

API contract: [docs/API.md](docs/API.md).

## Capability matrix (honest)

Shown live in the dashboard (`/api/status`). macOS column: *built, proven on CI only once CI runs* (the
code compiles for macOS and has macOS-only end-to-end tests; it has not run on a Mac yet).

Linux column: built in this build, **proven on CI only once CI runs** (`.github/workflows/ci.yml`,
Ubuntu 24.04, end-to-end test `crates/warden-platform/tests/linux_sandbox.rs`). Each row is also probed on the
machine itself and reported in the dashboard with the reason and the fix when it cannot work there.

| Capability | Windows | Linux (built; proven on CI only once CI runs) | macOS |
|---|---|---|---|
| Process isolation | **Working** (AppContainer + Job Object) | Built: user, mount, PID, network, IPC, UTS namespaces; agent as your uid with no capabilities, no_new_privs, seccomp. No root. Ubuntu 23.10+ needs a one-time fix for its AppArmor rule on user namespaces (shown with the exact command); until then agents are not started | Built (Seatbelt profile per sandbox, deny by default, + own process group); runs as your user |
| Filesystem permissions | **Working** (ACL grants) | Built: private read-only mount tree with only system folders and your grants (read-only or read/write), private /tmp; plus Landlock on kernel 5.19+. New or widened grants apply at the next start; revoke unmounts at once | Built (read / read-write rules in the profile; changes apply from the next start) |
| CPU / memory / process limits, pause, kill | **Working** (Job Object) | Built: cgroup v2 in a transient systemd user scope (freeze, kill, memory.max, cpu.max, pids.max at 16 tasks per process). Without a systemd user manager: degraded (signals, no limits), reported as such | Built, partial: pause and kill of the whole process group; memory and process-count limits enforced by AgentWarden every 100 ms; no CPU cap (lower priority instead) |
| File change monitoring | **Working** | Built (inotify) | Built (FSEvents, through the daemon's file watcher) |
| File *read* monitoring | Not yet (needs ETW/minifilter, admin) | Not in this build (needs fanotify with root) | Not available (needs Endpoint Security: Apple entitlement + admin) |
| Process start/exit + command lines | **Working** (no admin) | Built, partial: cgroup.procs and /proc polled every 100 ms (very short processes can be missed; exit codes for the main program only) | Built, partial (kqueue + 100 ms scan; very short processes can be missed) |
| Terminal output capture | **Working** | Built (pty) | Built (pty) |
| Network isolation + un-bypassable proxy | **Working** (pipe-only egress) | Built: empty network namespace; the only way out is AgentWarden's proxy and gateway over Unix sockets | Built (Seatbelt denies all network except the sandbox's own Unix sockets) |
| Proxy for third-party agents over TCP | Needs one-time admin (loopback exemption) | Built, no admin: the sandbox's init passes 127.0.0.1:<proxy port> on to the proxy socket | Built, no admin: Claude Code and command-line agents connect to the daemon's own proxy and gateway ports for that sandbox, which ask for the sandbox's own credential and token; the profile allows exactly those two ports, connect only (a sandbox can never listen on a port). A plain custom command gets the same two ports only after "allow loopback" (no admin) |
| HTTPS inspection | Metadata only (host, port, bytes, timing); no TLS interception by design | Same | Same |
| AI API gateway, cost tracking, redaction | **Working** (Anthropic Messages API) | Works (portable) | Works (portable) |
| Hash-chained audit log, search, export, plain-language report | **Working** | Works (portable) | Works (portable) |
| OS log integration | **Working** (Windows Event Log, high/critical) | Built (systemd journal, native protocol: `journalctl -t agentwarden`) | Built (Unified Logging via syslog) |
| API key storage | **Working** (DPAPI, encrypted) | Partial: file readable only by you (0600), **not encrypted** | Built (login Keychain) |
| Network view (connections per program) | **Working** | Built (/proc/net/tcp, tcp6) | Built (libproc + lsof) |
| Start at login | Setup.ps1 | Built: `wardend --install-autostart` (systemd user service, or XDG autostart) | Built: `wardend --install-autostart` (a LaunchAgent in `~/Library/LaunchAgents`, loaded with `launchctl`); not yet offered by setup or a tray |
| Folders that can never be granted or be a project | **Working** (Windows folders, drive roots, AgentWarden's data) | Built: `/`, system folders (`/usr`, `/etc`, `/bin`, `/lib*`, the system parts of `/var`, ...), `/opt`, `/var`, `/tmp` and `/home` themselves (folders inside them are fine), package managers' folders (`/home/linuxbrew`, `/usr/local`, ...) and folders on `PATH` (`~/.local/bin`, `~/.cargo/bin`, `~/bin`, ...), `~/.config/git`, the home folder and the folders above it, `~/.ssh`, `~/.gnupg`, shell start files, autostart folders, AgentWarden's own folders | Built: the same, plus `/System`, `/Library`, `/private/etc`, `/opt/homebrew`, `~/Library/LaunchAgents`, `~/Library/Keychains`, programs' settings and saved logins in `~/Library` (`Application Support`, `Cookies`, `Mail`, `Messages`, `Containers`, ...), AgentWarden's socket folders; compared without case |
| MCP servers in their own sandbox | **Working** | Not in this build: the agent gets no MCP servers, and the log says why | Not in this build: the agent gets no MCP servers, and the log says why |
| Guard mode (hooks in the AI tools you already use) | **Working** (helps a lot, not a wall) | Not in this build (the check program and the tools' hook commands are written for Windows) | Not in this build (same) |
| Tray icon | **Working** | Not in this build (the dashboard runs in any browser) | Not in this build (the dashboard runs in any browser) |
| Independent AI analyst | **Working** rule engine; AI path needs an API key | Works (portable) | Works (portable) |
| Screen snapshots, clipboard monitoring | Not in this build | Unsupported (sandboxes have no display) | |
| Hyper-V / Windows Sandbox VM tier | Not in this build (unavailable on Home) | No VM tier | |

## Testing

```bash
source env.sh                   # Rust + MinGW on PATH, short target dir
cargo test --workspace          # audit chain tamper detection, policy, proxy parsing, redaction, SSE metering, analyzer rules
cargo run -p warden-platform --example smoke   # launches cmd.exe in a real AppContainer and tries to escape
```

End-to-end tests run against a separate test daemon (never the one on port 7878), with a mock
Anthropic upstream (`WARDEN_UPSTREAM`, `tests/mock-anthropic.mjs`):

| Test | Covers |
|---|---|
| `tests/e2e-agents.mjs` | Real Claude Code in a sandbox: tool approvals allowed and denied, no key, a command-line agent, and a hostile agent that turns its workspace into a junction |
| `tests/mcp-e2e.mjs` | The sample MCP server (with a poisoned tool) through the relay: rules, approvals, redaction, injection flags, secrets never in the agent's config or the log, revoke, fail closed; `--claude` runs real Claude Code with it |
| `tests/changes-e2e.mjs` | Checkpoints, diffs, per-file restore, undo everything, undoing the undo, junction tricks |
| `tests/setup-e2e.mjs` | Profiles, task-based proposals (rules and AI, including a malicious AI answer), review and apply, low-impact mode on real processes |

How to start each one is in its header and in the feature docs.

The first end-to-end run used during development (mock Anthropic upstream via `WARDEN_UPSTREAM`) showed:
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

A second review covered the five new features (Claude Code, MCP, Changes, test lab, easy setup):
56 findings were confirmed by independent skeptics. All were fixed in six groups, each fix checked by a
separate reviewer, and the reviewers' own objections fixed again. The largest change: MCP servers moved
out of the agent's sandbox into their own, because a hijacked agent could otherwise read a server's
secrets or start it without the guard. Others: AgentWarden never follows a link the agent planted in its
workspace, Undo brings back deleted folders and cannot be pushed out by a flood of junk files, the test
lab never reports "Protected" for a check that failed, and the AI permission proposal can never grant
more than the rules allow. Each feature page ends with an honest list of what is still not covered.

## Known limitations

- File reads and individual access denials are not observable without admin (ETW / minifilter); denials show up in the agent's own output and exit codes.
- Revoking a folder takes effect for new file opens; handles the agent already holds stay valid until closed (terminate for a hard stop).
- The audit log's head checkpoint lives next to the log. Someone who can write AgentWarden's data folder while it is stopped and rewrites both files consistently is detected only by comparing with the fingerprints in the system's own log (written at start, periodically and at shutdown). AgentWarden does that at every start ([record-check.md](docs/features/record-check.md)), as far back as the system's log reaches and where this account may read it. Entries after the newest fingerprint are not covered, and a program running as you can fill the system's log until the older fingerprints are dropped.
- The loopback exemption (needed only for third-party agents that use a TCP proxy) applies to every 127.0.0.1 port. The dashboard API is token-protected and the per-sandbox proxy requires its own credential, but other local services on your machine become reachable from that sandbox.
- DNS: the sandbox has no DNS; the proxy resolves names. Whether Windows' DNS client service could be abused as a side channel from an AppContainer has not been evaluated.
- Node.js inside an AppContainer cannot create stdio pipes for child processes (libuv spins on access denied); the reference agent uses file handles instead. Third-party Node-based agents may hit this.
- GUI agents (desktop apps) are detected but cannot be sandboxed in this build.
- Command-line agents other than Claude Code get the same folder, network and AI-gateway protection, but no per-tool checks (they have no hook for it).
- Git Bash cannot start inside an AppContainer; Claude Code in the sandbox uses its PowerShell tool instead.
- MCP servers over HTTP/SSE are not supported yet; stdio servers are.
