# AgentWarden: Devpost submission (ForgeHacks December 2026)

**Track:** AI + Cybersecurity

## Title and one-liner

**AgentWarden: see everything an AI agent does, control where it can go, and stop it when it misbehaves.**

AI agents now run commands, edit files and browse the web on people's own computers. AgentWarden runs each agent in a real Windows sandbox, routes all of its traffic through checkpoints you control, records everything in a tamper-evident log, and puts a second AI on watch. That AI explains suspicious behaviour in plain language and can pause the agent on its own.

## Timeline

**My hackathon entry is the work listed under "Built during the event" below.** AgentWarden itself is my starting point: I built it the weekend before the hackathon, December 11 to 13, 2026, over about 2 to 3 days. I told the organisers this before the event. I used AI coding assistance (Claude Code), which the rules allow.

### Built during the event (December 20 to 27)

- _(feature 1: what it does, and the dates or commits)_
- _(feature 2, if there is one)_

Git history of the event week: https://github.com/Csabika-dev/agentwarden/compare/pre-event...main

### Built before the event (December 11 to 13)

Everything under "Starting point" below.

## Problem

- Autonomous agents (Claude Code, Codex, Cursor agents, open-source agents) run with **all of your permissions**. They can read your SSH keys, your browser data and your documents, and they can reach any website.
- **Prompt injection makes this urgent.** One hidden comment in a README, web page or email can turn a helpful agent into an attacker. You won't notice, because the agent keeps "working".
- Today's tools are split up: some only sandbox, some only log, some only watch network traffic. **Ordinary users have nothing**: no one-click isolation, no readable explanation, no emergency stop.

**Target users:** developers and power users who let AI agents work on their machine, students experimenting with agents, and small teams that want agent activity to be auditable.

## Starting point: solution and features (built before the event, December 11 to 13)

### 1. One-click sandbox
- Pick an agent (Claude Code, the built-in Claude agent, any command, or one of the AI tools it detects on your PC), write a task, choose folders and websites, then Start.
- Each sandbox is a real **Windows AppContainer** with no capabilities: no network, no access to your files. It is wrapped in a **Job Object** with memory, CPU and process limits.
- **You decide where it can act:** per-folder read or write grants, enforced by Windows file permissions. Its own workspace is the only folder it can write to by default.
- **Detects installed AI agents:** Claude Code, Codex, Gemini CLI, Aider, Cursor, VS Code, Claude desktop, Ollama.

### 2. Everything the AI does, live
- Every process start and exit with its full command line, plus exit codes and denied-access codes.
- File create, change, delete and rename in the folders it can touch, with sensitive-file highlighting.
- Its terminal output, and CPU, memory and process charts.

### 3. A network checkpoint it cannot get around
- The sandbox has **no network at all**. Its only way out is AgentWarden's proxy, reached through a pipe that only that sandbox can open.
- Allowlist, blocklist or **"ask me"** per website. "Ask me" holds the connection until you click Allow, Block or Always.
- DNS is resolved by the proxy and logged. Private, local and loopback addresses are blocked. Every connection is logged with its byte counts.
- An **emergency disconnect** also cuts connections that are already open.

### 4. A separate AI API gateway
- The agent never sees your real Anthropic API key. That key is encrypted with Windows DPAPI, and the sandbox only gets a throwaway per-sandbox token.
- Model allowlist, max-tokens cap and a **dollar budget**.
- Token and cost tracking per model.
- **Secret redaction:** API keys, AWS keys, private keys and similar are removed from prompts before they leave your machine.
- Server-side tools that could carry data elsewhere are blocked.

### 5. An independent AI security analyst
- A separate process, which the agent cannot touch, watches the live event stream.
- **Deterministic rules** catch credential access, encoded PowerShell, persistence, known exfiltration sites, and bursts of denied access.
- **Claude** then reads the evidence and explains each alert in plain language: *what happened, why it matters, what to do*. Each alert links to the exact log entries that prove it.
- **It acts on its own:** pause on high-severity alerts, or terminate on critical ones, depending on the mode you pick. The AI can raise a severity but never lower a rule's verdict, so a prompt-injected agent cannot talk its way out.

### 6. Tamper-evident audit history
- Every event goes into a **hash-chained log**: each record contains the hash of the previous one, so editing or deleting any line breaks the chain. A "Verify integrity" button checks it.
- Search and filter by sandbox, category and severity. Export a forensic log for any sandbox.
- High-severity events are also mirrored to the **Windows Event Log**.
- Proxy and gateway keep their own separate logs.

### 7. Logs a person can actually read
- Every log entry also gets a plain-English sentence: *"The agent started Command Prompt to read the file …\.ssh\id_rsa (an SSH private key, used to log in to servers)."* It's colour-coded by how serious it is.
- Hidden PowerShell commands are decoded, so you can see what they really say.
- **Readable report:** one click downloads the whole story of an agent as text. The exact technical records stay alongside it for forensics.

### 8. Emergency controls
Pause, resume, terminate, disconnect network, revoke all permissions, snapshot and restore the workspace, destroy, export forensic log, and **STOP ALL AGENTS**.

### 9. Dashboard
- A local web dashboard (127.0.0.1 only, token-authenticated) with these tabs: Overview, Activity, Processes, Terminal, Files, Network, API usage, Alerts, Audit, Timeline, and Settings.
- A **capability page** that says honestly what works, what needs admin rights, and what isn't supported on each OS.

### 10. Claude Code, protected
- Runs real Claude Code (or any command-line agent) inside the sandbox, with only its project folder writable. Your API key stays with AgentWarden; Claude Code gets a throwaway token.
- **Every tool call is checked first.** A hook inside the sandbox asks AgentWarden before Claude Code runs a command, edits a file or fetches a page. Presets (careful, balanced, developer, trusting) plus rules per tool and per command; "ask" shows the whole command in the dashboard with Allow once / Always / Block.
- A command with invisible characters, or text that looks like a secret key, is blocked instead of being shown cut short, so you never approve something you could not read.

### 11. MCP security gateway
- Each MCP tool server runs in **its own sandbox**, started by AgentWarden; the agent only gets a relay. Server secrets (API tokens in its environment) never reach the agent, its command line or the log.
- Every tool call is checked against your rules (allow / ask / block per tool). Answers are cleaned of secrets and scanned for prompt injection; poisoned tool descriptions are flagged and the analyst raises an alert.

### 12. Changes and Undo
- Before each run AgentWarden saves a checkpoint of the folders the agent may change. Afterwards you see every file it created, changed or deleted, with a diff, and can put back one file or **undo everything** (and undo the undo).

### 13. Security test lab
- One click runs up to 17 simulated attacks against a hidden copy of the sandbox: reading the SSH key, uploads to pastebin, secrets to the AI, a startup entry, hidden PowerShell, a process flood, an unknown MCP server, a dangerous command through Claude Code's tools. The report says in plain words which protections held and which settings are risky.

### 14. Protect my PC: task-based permissions
- Describe the task ("make a website for my Minecraft server") and AgentWarden proposes only the folders, websites and tool permissions it needs, each with a checkbox and a reason. The proposal comes from rules or from Claude through the gateway; Claude's answer is treated as untrusted and can never grant more than the rules allow.
- Security profiles (Casual, Developer, Strict, Research, Custom), the Windows folder picker, and a **low-impact mode** for gaming: at most 15% of the processor at below-normal priority.

### 15. Security-reviewed, twice
Before submitting, I ran a multi-agent security review of my own code: 9 reviewers, and 3 independent skeptics per finding. It confirmed 53 issues, and I fixed them. The biggest:
- An exempted sandbox could call the dashboard API. The API is now token-authenticated.
- Write grants let an agent keep its own access after a revoke.
- The gateway let server-side tools carry data out.
- Audit-chain hashing was fragile.

A second review covered the new features (items 10 to 14). It confirmed 56 issues. Each fix was checked by a separate reviewer, and every objection was fixed again. The biggest:
- MCP servers ran inside the agent's own sandbox, so a hijacked agent could read their secrets. They now run in sandboxes of their own.
- An agent could plant a link in its workspace and get AgentWarden to grant access to another folder. AgentWarden now refuses to follow links.
- A flood of junk files could push real files out of an Undo checkpoint.
- The AI spending limit could be exceeded through fallback models and cache writes.

## Technical approach and how AI is used

- **Rust core** (5 crates): event schema, hash-chained audit log, policy engine, pricing, an `Isolator` trait per operating system, and the Windows backend (AppContainer, ACLs, Job Object completion port, NtSuspendProcess, named-pipe security, Event Log).
- **Daemon** (`wardend`, Rust + tokio + axum + hyper): REST and live event stream, proxy, AI gateway, approvals, file watcher, sandbox lifecycle.
- **AI security analyst** (`warden-analyzer`, a separate Rust process): rules, then Claude (`claude-opus-5-5`) with structured JSON output. The prompt treats event data as untrusted, and refusals fall back automatically.
- **Reference agent** (Node + official Anthropic SDK): a tool-using Claude agent that can only reach the outside through the sandbox pipes.
- **`warden-bridge`** runs inside the sandbox next to Claude Code: it forwards Claude Code's network and API traffic to the sandbox pipes and answers its tool-check hook. **`warden-mcp`** is the agent's relay to an MCP server, and starts the real server in its own sandbox.
- **AI is also used to set up protection:** the task-based proposal asks Claude which folders and websites a task needs, then AgentWarden validates every item against fixed rules.
- **AI is used twice, on purpose:** once as the agent being contained, and once as the defender that explains and responds. The defender runs outside the sandbox and is never controlled by the agent.

## Real-world impact

- It makes it safe to say yes to agents. Let an agent work on one project folder without handing it your SSH keys, browser sessions or whole disk.
- It turns invisible behaviour into something you can read: a non-expert can see *"the agent tried to read your SSH key because a hidden comment in README.md told it to"* and press Stop.
- The tamper-evident trail means that after an incident you can prove what an agent did and didn't do.

## Honest limitations

- Windows is the most complete platform. The Linux and macOS sandboxes work without administrator rights (Ubuntu needs a one-time fix) and pass their tests on CI's Ubuntu 24.04 and Mac, but I have not tried them on other machines. Guard mode, MCP server sandboxes, the tray and automatic updates are Windows only.
- File *reads* outside the granted folders are blocked but not individually logged, because that needs admin-level tracing. HTTPS content is not inspected, by design: only host, port, bytes and timing are recorded.
- Third-party agents that use their own TCP proxy settings need a one-time admin "loopback exemption".
- Per-tool checks work for Claude Code. Other command-line agents get folder, network and AI-gateway protection, but no per-tool checks. MCP servers over HTTP are not supported yet.

## Links

- Demo video: _(YouTube/Vimeo link)_
- Code: https://github.com/Csabika-dev/agentwarden
- Architecture diagram: `docs/architecture.svg`
