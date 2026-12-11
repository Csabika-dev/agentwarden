# AgentWarden: Devpost fields (copy and paste)

## Project name
AgentWarden

## Tagline (short description)
See everything an AI agent does on your PC, control where it can go, and stop it the moment it misbehaves.

## Built with
rust, tokio, axum, hyper, windows-appcontainer, win32, javascript, node.js, html, css, anthropic-claude-api, claude-opus, ffmpeg

## Links
- GitHub: https://github.com/Csabika-dev/agentwarden
- Video: (paste your YouTube or Vimeo link)

---

## Project story (paste into the main description box)

### Timeline (please read first)
I built AgentWarden the weekend before the hackathon, **December 11 to 13, 2026, over about two to three days**, because I'm away visiting family during the event week (December 20 to 27). The rules ask entrants to say clearly what existed before the event, so I'm saying it up front. I used AI coding assistance (Claude Code), which the rules allow.

What I added during the event week: (fill in, or write "only the demo video and this write-up")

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

### The demo
The video runs a scripted "compromised coding agent" against a sample project whose README hides a prompt injection. The agent tries to steal an SSH key, upload to pastebin and an anonymous file-sharing site, smuggle the project's `.env` out through the AI API, and set up hidden PowerShell. **The sandbox, the denials, the blocks and every log line are real.** Only the agent's choices are scripted, so the run can be repeated. It never sends the contents of a real file anywhere.

### How I built it
- **Rust core (5 crates).** The event format, the hash-chained audit log, the policy engine, pricing, and a Windows backend: AppContainer, file permissions, Job Objects, job freeze for pause, named-pipe security and the Event Log.
- **Daemon (`wardend`, Rust with tokio, axum and hyper).** The REST API and live event stream, the network proxy, the AI gateway, approvals, file watching and the sandbox lifecycle.
- **AI security analyst (`warden-analyzer`, a separate Rust process).** Rules first, then Claude (`claude-opus-5-5`) with structured JSON output. Event data is treated as untrusted input to the prompt.
- **Dashboard.** Plain HTML, CSS and JavaScript served on 127.0.0.1 only, behind a per-run token.
- **Reference agent.** Node with the official Anthropic SDK; it can reach the outside only through the sandbox's pipes.
- **AI is used twice, on purpose:** once as the agent being contained, and once as the defender that explains and responds. The defender runs outside the sandbox.

### Challenges I ran into
- **Windows sandboxing details.** AppContainers block the network completely, so I had to give the agent a single named-pipe exit to the proxy without opening anything else.
- **Pausing reliably.** Suspending processes one by one lets an agent start a new process in the gap. I switched to freezing the whole Job Object at once, and terminating the agent if that fails.
- **Making revoke really revoke.** A write grant could let an agent keep its own access, so revoke now walks the folder tree and repairs the permissions the sandbox set.
- **Securing the security tool.** I ran a multi-agent review of my own code: 9 reviewers, with 3 independent skeptics checking each finding. It confirmed 53 issues, including the dashboard API being reachable from a sandbox. I fixed all of them before submitting.

### Accomplishments I'm proud of
- Real enforcement, not simulation: Windows itself refuses the agent's attempts, and AgentWarden explains them.
- An analyst that can stop an agent without a human, and that a prompt-injected agent can't argue with.
- Logs that a non-expert can read, while the exact records stay available for forensics.

### What I learned
How Windows AppContainers, file permissions and Job Objects fit together; how to build a hash-chained log that survives crashes; and how much security work goes into a tool whose job is security.

### What's next
- Linux and macOS backends. They sit behind the same interface but aren't built yet, and the dashboard says so.
- Logging individual file reads (this needs admin-level tracing).
- Packaging as a one-click installer.

### Honest limitations
Windows is the only working platform. File reads outside granted folders are blocked but not logged one by one. HTTPS content isn't inspected, by design: only the host, port, bytes and timing are recorded. Third-party agents that use their own proxy settings need a one-time admin step.
