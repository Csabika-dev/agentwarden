# AgentWarden: Devpost fields (copy and paste)

## Project name
AgentWarden

## Tagline (short description)
See everything an AI agent does on your PC, control where it can go, and stop it the moment it misbehaves.

## Built with
rust, tokio, axum, hyper, windows-appcontainer, win32, javascript, node.js, html, css, anthropic-claude-api, claude-opus, claude-code, model-context-protocol, ffmpeg

## Links
- GitHub: https://github.com/Csabika-dev/agentwarden
- Video: (paste your YouTube or Vimeo link)

---

## Project story (paste into the main description box)

### Timeline (please read first)
**My hackathon entry is the work listed under "Built during the event" below.** AgentWarden itself is my starting point: I built it the weekend before the hackathon, December 11 to 13, 2026, over about two to three days. I told the organisers this before the event. I used AI coding assistance (Claude Code), which the rules allow.

### Built during the event (December 20 to 27)
- (feature 1: what it does, and the dates or commits)
- (feature 2, if there is one)

Git history of the event week: https://github.com/Csabika-dev/agentwarden/compare/pre-event...main

Everything below describes AgentWarden as it was before the event, unless it says otherwise.

### Inspiration
AI agents like Claude Code, Codex and Cursor now run commands, edit files and browse the web on people's own computers, with all of their permissions. They can read your SSH keys, your browser data and your documents, and they can reach any website.

**Prompt injection makes this urgent.** One hidden comment in a README, web page or email can turn a helpful agent into an attacker, and you won't notice because the agent keeps "working". The tools that exist are split up: some only sandbox, some only log, some only watch the network. Ordinary users get no one-click isolation, no readable explanation and no emergency stop. I wanted all of that in one place.

### What it does
AgentWarden runs each agent in a real Windows sandbox, sends all of its traffic through checkpoints you control, records everything in a tamper-evident log, and puts a second AI on watch.

- **One-click sandbox.** Pick an agent, write a task, choose folders and websites, press Start. Each sandbox is a Windows AppContainer with no network and no access to your files, plus a Job Object that caps memory, CPU and process count. You choose which folders it can read or write, and Windows file permissions enforce it.
- **Everything the AI does, live.** Every program it starts, with the full command line and exit code. Every file it creates, changes or deletes, with sensitive files highlighted. Its terminal output, and charts of its CPU and memory use.
- **A network checkpoint it cannot get around.** The sandbox has no network at all. Its only way out is AgentWarden's proxy, through a pipe only that sandbox can open. You set an allowlist, a blocklist or **"ask me"** for websites: "ask me" holds the connection until you click Allow or Block. DNS lookups and byte counts are logged, local and private addresses are blocked, and an emergency disconnect cuts live connections.
- **A separate AI API gateway.** The agent never sees your real Anthropic key, which is encrypted with Windows DPAPI. Instead it gets a throwaway token. The gateway enforces a model allowlist and a dollar budget, tracks tokens and cost, and **removes secrets from prompts** (API keys, AWS keys, private keys) before anything leaves your machine.
- **An independent AI security analyst.** A separate process the agent can't touch watches the event stream. Fixed rules catch credential access, encoded PowerShell, persistence and known data-leak sites. Then Claude explains each alert in plain language: what happened, why it matters, what to do. It can **pause or terminate the agent on its own**. The AI can raise a severity but never lower one, so a prompt-injected agent can't talk its way out.
- **Tamper-evident history.** Every event goes into a hash-chained log, so editing or deleting a line breaks the chain, and a "Verify integrity" button checks it. Checkpoints are also written to the Windows Event Log.
- **Logs a person can read.** Every entry gets a plain-English sentence, for example *"The agent started Command Prompt to read the file …\.ssh\id_rsa (an SSH private key, used to log in to servers)."* Hidden PowerShell is decoded. One click downloads a readable report of everything an agent did.
- **Emergency controls.** Pause, resume, terminate, disconnect, revoke permissions, snapshot and restore, export the forensic log, and **STOP ALL AGENTS**.
- **Claude Code, protected.** Real Claude Code runs in the sandbox with only its project folder writable. Before every tool call (a command, a file edit, a web fetch) a hook asks AgentWarden, which allows it, blocks it or asks you, with presets and rules per tool and per command. A command with invisible characters or text that looks like a secret is blocked instead of being shown cut short.
- **MCP security gateway.** Each MCP tool server runs in a sandbox of its own and the agent only gets a relay, so server secrets never reach the agent. Every tool call is checked against your rules; answers are cleaned of secrets and scanned for prompt injection, and poisoned tool descriptions are flagged.
- **Changes and Undo.** A checkpoint before every run, a list of every file the agent created, changed or deleted with a diff, and one-click undo for one file or everything.
- **Security test lab.** One click runs up to 17 simulated attacks against a hidden copy of your sandbox and reports, in plain words, which protections held.
- **Protect my PC, with task-based permissions.** Describe the task and AgentWarden proposes only the folders, websites and tools it needs, each with a checkbox and a reason. Claude can help write the proposal, but its answer is treated as untrusted and can never grant more than fixed rules allow. Security profiles, and a low-impact mode for gaming.

### The demo
The video runs a scripted "compromised coding agent" against a sample project whose README hides a prompt injection. The agent tries to steal an SSH key, upload to pastebin and an anonymous file-sharing site, smuggle the project's `.env` out through the AI API, and set up hidden PowerShell. **The sandbox, the denials, the blocks and every log line are real.** Only the agent's choices are scripted, so the run can be repeated. It never sends the contents of a real file anywhere.

### How I built it
- **Rust core (5 crates).** The event format, the hash-chained audit log, the policy engine, pricing, and a Windows backend: AppContainer, file permissions, Job Objects, job freeze for pause, named-pipe security and the Event Log.
- **Daemon (`wardend`, Rust with tokio, axum and hyper).** The REST API and live event stream, the network proxy, the AI gateway, approvals, file watching and the sandbox lifecycle.
- **AI security analyst (`warden-analyzer`, a separate Rust process).** Rules first, then Claude (`claude-opus-5-5`) with structured JSON output. Event data is treated as untrusted input to the prompt.
- **Dashboard.** Plain HTML, CSS and JavaScript served on 127.0.0.1 only, behind a per-run token.
- **Reference agent.** Node with the official Anthropic SDK; it can reach the outside only through the sandbox's pipes.
- **Claude Code support.** `warden-bridge` runs inside the sandbox next to Claude Code, forwards its traffic to the sandbox's pipes and answers its tool-check hook. `warden-mcp` relays MCP messages and starts each real server in its own sandbox.
- **AI is used on both sides, on purpose:** as the agent being contained, as the defender that explains and responds, and as a helper that proposes permissions for a task. The defender and the helper run outside the sandbox, and the helper's answer is checked against fixed rules.

### Challenges I ran into
- **Windows sandboxing details.** AppContainers block the network completely, so I had to give the agent a single named-pipe exit to the proxy without opening anything else.
- **Pausing reliably.** Suspending processes one by one lets an agent start a new process in the gap. I switched to freezing the whole Job Object at once, and terminating the agent if that fails.
- **Making revoke really revoke.** A write grant could let an agent keep its own access, so revoke now walks the folder tree and repairs the permissions the sandbox set.
- **Securing the security tool.** I ran a multi-agent review of my own code: 9 reviewers, with 3 independent skeptics checking each finding. It confirmed 53 issues, including the dashboard API being reachable from a sandbox. I fixed all of them before submitting.
- **Reviewing the new features too.** A second review of Claude Code support, the MCP gateway, Undo, the test lab and the easy setup confirmed 56 more issues. The biggest one changed the design: MCP servers first ran inside the agent's sandbox, so a hijacked agent could read their secrets; now each server gets a sandbox of its own. Another: an agent could plant a link in its workspace to get access to a different folder, so AgentWarden now refuses to follow links.
- **Running Claude Code in an AppContainer.** Git Bash cannot start there, Node.js from Program Files cannot be run by a sandbox, and Claude Code refuses paths whose parent folders it cannot examine (a sandbox cannot even look at C:\Users). AgentWarden uses Claude Code's PowerShell tool, its own copy of Node.js, and shows the project as a temporary drive letter.

### Accomplishments I'm proud of
- Real enforcement, not simulation: Windows itself refuses the agent's attempts, and AgentWarden explains them.
- An analyst that can stop an agent without a human, and that a prompt-injected agent can't argue with.
- Logs that a non-expert can read, while the exact records stay available for forensics.

### What I learned
How Windows AppContainers, file permissions and Job Objects fit together; how to build a hash-chained log that survives crashes; and how much security work goes into a tool whose job is security.

### What's next
- Guard mode, MCP server sandboxes and a tray icon on Linux and macOS. The sandbox, the dashboard and a setup script are there; these are still Windows only.
- Logging individual file reads (this needs admin-level tracing).
- Ready-made, signed packages. Today Linux and macOS build from the source code.

### Honest limitations
Windows is the most complete platform; the Linux and macOS sandboxes pass their tests on CI's Ubuntu and Mac but have not been tried on other machines. Per-tool checks work for Claude Code; other command-line agents get folder, network and AI-gateway protection only. MCP servers over HTTP are not supported yet. File reads outside granted folders are blocked but not logged one by one. HTTPS content isn't inspected, by design: only the host, port, bytes and timing are recorded. Third-party agents that use their own proxy settings need a one-time admin step.
