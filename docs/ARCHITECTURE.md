# Architecture

![AgentWarden's parts: AI tools you already use ask the daemon before each step; a sandboxed agent reaches the AI provider and websites only through the daemon; an optional local AI can only make an answer stricter](architecture.svg)

**One daemon decides.** `wardend` holds the rules, the questions, the copies, the activity record and the dashboard. Everything
else asks it or reports to it.

**A tool in Guard mode** starts the small program `warden-guard` before and after each step. It passes the tool's message to
`wardend` and gives the answer back in the tool's own format. Every tool describes its steps differently, so a small adapter for
each tool turns them into one common form, and one set of fixed rules decides: allow, ask or block. The rules read a Bash,
PowerShell or cmd line the way the shell would and decode encoded commands. Other checks (the task plan, security memory, unusual
behaviour, deletes, publish guard, the local AI) each give an opinion. An opinion can only make the answer stricter, and you get
one question with all the reasons, not one question from each ([guard.md](features/guard.md#how-it-works)).

**A sandbox** reaches the daemon only through channels of its own: one for AI calls, one for the web, and on Windows one more for
each connected tool server (not in the picture). They are normally named pipes on Windows and private sockets on Linux and macOS.
Each operating system has its own sandbox behind one common interface, the `Isolator` trait.

**Alerts** come from a separate program outside the sandbox, the security analyst. It treats the events it reads as
untrusted text ([more about alerts](SANDBOX.md#alerts)).

**The local AI** is optional: a model in [Ollama](https://ollama.com) on the same PC. The daemon asks it for an
opinion, and the answer can only make the fixed rules' decision stricter ([localai.md](features/localai.md),
[second-opinion.md](features/second-opinion.md)).

**The dashboard** is served on 127.0.0.1 only. It needs a token that is new for each run, and requests that come from other
websites are refused ([how sign-in works](API.md)).

## What leaves this PC

AgentWarden has no account and sends no usage data. By itself it contacts one address outside this PC, Claude's API, and only when
you have stored an API key. Then Claude gets:

- the AI requests of an agent in a sandbox;
- the record of that agent's steps (programs, file names, websites), to explain alerts. Keys AgentWarden recognises are taken out
  before anything is recorded;
- the task you describe for a new sandbox, with the names of the agent and of the project folder.

What Guard mode sees stays on this PC, and so does everything the local AI reads. An agent in a sandbox can reach the websites you
allow. This version does not look for updates. Once it does, it asks GitHub about once a day, sends nothing about you, and can be
switched off ([updates.md](features/updates.md)).

## Parts

| Part | Role |
|---|---|
| `warden-core` | Event format, activity record chained by hashes, policy, prices, Guard mode's rules, the `Isolator` trait every system implements |
| `warden-platform` | The sandboxes. `windows.rs`: AppContainer, file permissions, Job Object, process monitor, Event Log. `linux/`: namespaces, mount tree, Landlock, seccomp, cgroup v2, journald (`warden-sandbox-init` is each Linux sandbox's PID 1). `macos/`: Seatbelt profile, process group control, limits, Unified Logging |
| `warden-secrets` | API key storage: encrypted with DPAPI on Windows, the login Keychain on macOS, a file only you can read (not encrypted) on Linux |
| `wardend` | The daemon: API, live events, dashboard, sandboxes, proxy, AI gateway, Guard mode, questions, file watching. Rust with tokio, axum and hyper |
| `warden-analyzer` | The security analyst: fixed rules, then Claude's explanation in a fixed JSON form |
| `warden-tray` | The Windows tray icon |
| `warden-try` | Guard mode's rules compiled for the browser, for the page where you can try them <!-- TRY-LINK --> |
| Helpers in `wardend` | `warden-guard` (the check program of Guard mode), `warden-bridge` (inside the sandbox with Claude Code: passes its traffic on and answers its tool checks), `warden-mcp` (relay to a connected tool server, and its host), `warden-verify` (checks an exported record), `warden-release` (signs releases) |
| `agent/` | The built-in agent (Node.js, official Anthropic SDK) and `lab-probe.js` for the test lab |
| `crates/wardend/static` | The dashboard: plain HTML, CSS and JavaScript, no build step |

The API is in [API.md](API.md). What each AI tool's hooks can do was collected from the tools' own documentation, with
sources, in [tool-facts](tool-facts/).
