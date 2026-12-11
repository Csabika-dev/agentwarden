# AgentWarden: Devpost submission (ForgeHacks December 2026)

**Track:** AI + Cybersecurity

## Title and one-liner

**AgentWarden: see everything an AI agent does, control where it can go, and stop it when it misbehaves.**

AI agents now run commands, edit files and browse the web on people's own computers. AgentWarden runs each agent in a real Windows sandbox, routes all of its traffic through checkpoints you control, records everything in a tamper-evident log, and puts a second AI on watch. That AI explains suspicious behaviour in plain language and can pause the agent on its own.

## Timeline

I built AgentWarden the weekend before the hackathon, **December 11 to 13, 2026, over about 2 to 3 days**, because I'm away visiting family during the event week (December 20 to 27). The rules ask entrants to say clearly what existed before the event, so I'm stating it here. I used AI coding assistance (Claude Code), which the rules allow.

What I added during the event week:

- _(fill in, or write "nothing beyond the demo video and this write-up")_

## Problem

- Autonomous agents (Claude Code, Codex, Cursor agents, open-source agents) run with **all of your permissions**. They can read your SSH keys, your browser data and your documents, and they can reach any website.
- **Prompt injection makes this urgent.** One hidden comment in a README, web page or email can turn a helpful agent into an attacker. You won't notice, because the agent keeps "working".
- Today's tools are split up: some only sandbox, some only log, some only watch network traffic. **Ordinary users have nothing**: no one-click isolation, no readable explanation, no emergency stop.

**Target users:** developers and power users who let AI agents work on their machine, students experimenting with agents, and small teams that want agent activity to be auditable.

## Solution and features (built December 11 to 13)

### 1. One-click sandbox
- Pick an agent (built-in Claude agent, any command, or one of the AI tools it detects on your PC), write a task, choose folders and websites, then Start.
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

### 10. Security-reviewed
Before submitting, I ran a multi-agent security review of my own code: 9 reviewers, and 3 independent skeptics per finding. It confirmed 53 issues, and I fixed them. The biggest:
- An exempted sandbox could call the dashboard API. The API is now token-authenticated.
- Write grants let an agent keep its own access after a revoke.
- The gateway let server-side tools carry data out.
- Audit-chain hashing was fragile.

## Technical approach and how AI is used

- **Rust core** (5 crates): event schema, hash-chained audit log, policy engine, pricing, an `Isolator` trait per operating system, and the Windows backend (AppContainer, ACLs, Job Object completion port, NtSuspendProcess, named-pipe security, Event Log).
- **Daemon** (`wardend`, Rust + tokio + axum + hyper): REST and live event stream, proxy, AI gateway, approvals, file watcher, sandbox lifecycle.
- **AI security analyst** (`warden-analyzer`, a separate Rust process): rules, then Claude (`claude-opus-5-5`) with structured JSON output. The prompt treats event data as untrusted, and refusals fall back automatically.
- **Reference agent** (Node + official Anthropic SDK): a tool-using Claude agent that can only reach the outside through the sandbox pipes.
- **AI is used twice, on purpose:** once as the agent being contained, and once as the defender that explains and responds. The defender runs outside the sandbox and is never controlled by the agent.

## Real-world impact

- It makes it safe to say yes to agents. Let an agent work on one project folder without handing it your SSH keys, browser sessions or whole disk.
- It turns invisible behaviour into something you can read: a non-expert can see *"the agent tried to read your SSH key because a hidden comment in README.md told it to"* and press Stop.
- The tamper-evident trail means that after an incident you can prove what an agent did and didn't do.

## Honest limitations

- Windows is the working platform. The Linux and macOS backends sit behind the same interface but are not built yet, and the dashboard says so.
- File *reads* outside the granted folders are blocked but not individually logged, because that needs admin-level tracing. HTTPS content is not inspected, by design: only host, port, bytes and timing are recorded.
- Third-party agents that use their own TCP proxy settings need a one-time admin "loopback exemption".

## Links

- Demo video: _(YouTube/Vimeo link)_
- Code: https://github.com/Csabika-dev/agentwarden
- Architecture diagram: `docs/architecture.svg`
