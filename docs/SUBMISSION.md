# AgentWarden: Devpost submission (ForgeHacks December 2026)

**Track:** AI + Cybersecurity

## Title and one-liner

**AgentWarden: see everything an AI agent does, control where it can go, and stop it when it misbehaves.**

AI agents now run commands, edit files and browse the web on people's own computers. AgentWarden protects you on two levels. It can run an agent in a **sandbox** that the operating system enforces: all traffic goes through checkpoints you control, everything is written to a tamper-evident log, and a second AI watches, explains suspicious behaviour in plain language and can pause the agent on its own. And it can check the AI tools you already use, in **Guard mode** (Windows): the tool asks AgentWarden before each step. That helps a lot, but it is not a wall.

## Timeline

**My hackathon entry is the work listed under "Built during the event" below.** AgentWarden itself is my starting point: I built it the weekend before the hackathon, December 11 to 13, 2026, over about 2 to 3 days. I told the organisers this before the event. I vibe coded it with AI coding agents (Claude Code), which the rules allow.

### Built during the event (December 20 to 27)

Before the event AgentWarden could only protect an agent that it started itself, in a Windows sandbox. The largest new part is **Guard mode**: it checks the AI tools a person already uses, where they already use them. The dates are those of the commits. Each link goes to a page that also lists the limits.

**Guard mode, for the AI tools you already use (Windows, December 20 and 21)**
- [Guard mode](features/guard.md): a protected tool asks AgentWarden before each step, through the tool's own hooks. AgentWarden allows it, asks you or blocks it, keeps copies of files for Undo, and looks for hidden instructions in what the tool reads. It is cooperation, not a wall. (Dec 20)
- [Connections to seven tools](features/integrations.md): Claude Code, tried with the real program; Codex, GitHub Copilot, Gemini CLI, Cursor, Antigravity and Grok Build, built from their documentation and not yet tried with the real programs. With a [safety skill](features/safety-skill.md), a short text of careful habits for the AI. (Dec 20)
- [Protection page](features/protection-page.md): one light, one sentence, what needs a decision, and each session with Undo. (Dec 20 and 21)
- [Automatic permissions](features/auto-permissions.md): your request decides which kinds of steps the task needs; a step AgentWarden recognises as outside that plan asks first. (Dec 21)
- [Publish guard](features/publish-guard.md): one question before code goes to a new address, a push is forced, or something is published. (Dec 21)
- [Deletes](features/deletes.md): counts and saves the files a delete command names, and says so when it cannot save them all. (Dec 21)
- [Files that run later](features/runs-later.md): asks before a tool changes a file that a program runs by itself later, such as a git hook, and lists such files afterwards. (Dec 21)
- [Keys and passwords](features/credentials.md): finds keys lying in plain text in a project when you ask, lists which AI tool got which key back, and in Claude Code hides the ones it is sure about before the AI reads them. It knows the usual formats only. (Dec 21)

**Finding trouble**
- [Unusual behaviour](features/behaviour.md): learns what a tool normally does in a project and asks about the rest. (Dec 20)
- [Security memory](features/security-memory.md): warns the next AI tool about a place where hidden instructions were found. (Dec 20)
- [Supply chain check](features/supply-chain.md): reads the MCP servers, skills, hooks and rules files your AI tools load, and names the risky ones. (Dec 20)
- [Network view](features/network.md): which sites each agent contacted, and a question before a protected tool goes to an unusual address. (Dec 20)
- [Decoy keys](features/decoy-keys.md): fake keys that pause the sandbox when one shows up where AgentWarden can see it. (Dec 21)
- [Injection warnings](features/injection.md) for Claude Code in a sandbox. (Dec 20)
- [Local AI](features/localai.md) and [second opinion](features/second-opinion.md): optional, with a model on your own PC in Ollama; they can only make the checks stricter. (Dec 20)

**Reacting and understanding**
- [Emergency lockdown](features/lockdown.md): one click freezes every sandbox and tells the protected AI tools to stop. (Dec 20)
- [Incident report](features/incident.md): what happened, what got through and what to do now, for someone who is not technical. (Dec 20)
- [Trust scores](features/trust.md): 0 to 100, with the reasons. (Dec 20)
- [The record checks itself](features/record-check.md): compares the activity record with fingerprints in the system's own log at every start, and `warden-verify` checks an exported record without AgentWarden. (Dec 21)
- [Attack lab](features/testlab.md), added to the older security test lab: pretend attack messages go through the real hook program and the page shows which were refused, asked about or let through; and four attack stories with a scripted agent that obeys the trap, in a throwaway sandbox. Whether a real AI would have resisted is not measured. (Dec 21)

**Install, and other systems**
- [Tray icon and one-click setup](features/tray-and-setup.md) on Windows. (Dec 20 and 21)
- [Automatic updates](features/updates.md): signed, and back to the old version when the new one does not start. Built and tested against a local server; not in use yet, because no publisher key is set. (Dec 20)
- [A Windows download](features/tray-and-setup.md#the-download): a zip with the finished programs, so that Rust and a compiler are not needed. The programs are not code-signed yet, so Windows will probably warn before Setup starts. (Dec 22)
- [Linux sandbox](features/linux.md) (namespaces, seccomp, Landlock) and [macOS sandbox](features/macos.md) (Seatbelt), both without administrator rights. (Dec 21)
- [`setup.sh`](features/setup-unix.md) for Linux and macOS: build, install, update, remove. (Dec 21)
- Tests on Windows, Ubuntu 24.04 and macOS with GitHub Actions. On December 21 (commit `c1d4271`) 1,137, 1,046 and 1,074 tests passed and none failed; one of the 1,074 on macOS skipped itself. The [README](../README.md#what-ci-proves-and-what-not) says what that proves and what not. (Dec 21)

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
- **It acts on its own:** pause on high-severity alerts, or terminate on critical ones, depending on the mode you pick. The AI can raise a severity but never lower a high or critical one, so a prompt-injected agent cannot talk its way out of a pause.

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

- **Rust workspace** (6 crates; the tray program is new): event schema, hash-chained audit log, policy engine, pricing, and an `Isolator` trait that each operating system implements. Windows: AppContainer, ACLs, Job Object completion port, named-pipe security, Event Log. New during the event: Linux (namespaces, seccomp, Landlock, cgroups) and macOS (Seatbelt).
- **Daemon** (`wardend`, Rust + tokio + axum + hyper): REST and live event stream, proxy, AI gateway, approvals, file watcher, sandbox lifecycle.
- **AI security analyst** (`warden-analyzer`, a separate Rust process): rules, then Claude (`claude-opus-5-5`) with structured JSON output. The prompt treats event data as untrusted, and refusals fall back automatically.
- **Guard mode** (new): each AI tool starts the small program `warden-guard` as its hook; it asks the daemon and passes the answer back. The decision is made by fixed rules in Rust, without an AI. The optional local AI can only add a question or a refusal.
- **Reference agent** (Node + official Anthropic SDK): a tool-using Claude agent that can only reach the outside through the sandbox pipes.
- **`warden-bridge`** runs inside the sandbox next to Claude Code: it forwards Claude Code's network and API traffic to the sandbox pipes and answers its tool-check hook. **`warden-mcp`** is the agent's relay to an MCP server, and starts the real server in its own sandbox.
- **AI is also used to set up protection:** the task-based proposal asks Claude which folders and websites a task needs, then AgentWarden validates every item against fixed rules.
- **AI is used on both sides, on purpose:** as the agent being contained, and as the defender that explains and responds. The defender runs outside the sandbox and is never controlled by the agent.
- **I built it with AI too:** with Claude Code, before and during the event.

## Real-world impact

- It makes it safer to say yes to agents. Let an agent work on one project folder without handing it your SSH keys, browser sessions or whole disk.
- It turns invisible behaviour into something you can read: a non-expert can see *"the agent tried to read your SSH key because a hidden comment in README.md told it to"* and press Stop.
- After an incident you have a record of what the agent did, and the record shows when an entry was changed afterwards.

## Honest limitations

- Guard mode is not a wall. The AI tool asks AgentWarden because its settings tell it to. A script the tool starts is not checked, and a program running as you can switch it off. For work you do not trust, use a sandbox.
- Of the tools Guard mode connects to, only Claude Code was tried with the real program.
- Windows is the most complete platform. The Linux and macOS sandboxes work without administrator rights (Ubuntu needs a one-time fix) and pass their tests on CI's Ubuntu 24.04 and Mac. I have not tried them on other machines, or with a real AI agent. Guard mode, MCP server sandboxes, the tray and automatic updates are Windows only.
- The Windows download is not code-signed, so Windows will probably warn before it starts. On Linux and macOS setup builds from the source code. Automatic updates wait for a publisher key.
- In a sandbox, file *reads* outside the granted folders are blocked but not individually logged, because that needs admin-level tracing. HTTPS content is not inspected, by design: only host, port, bytes and timing are recorded.
- Third-party agents that use their own TCP proxy settings need a one-time admin "loopback exemption".
- In a sandbox, per-tool checks work for Claude Code. Other command-line agents get folder, network and AI-gateway protection, but no per-tool checks. MCP servers over HTTP are not supported yet.

## Links

- Demo video: _(YouTube/Vimeo link)_
- Code: https://github.com/Csabika-dev/agentwarden
- Architecture diagram: `docs/architecture.svg`
