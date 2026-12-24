# AgentWarden: Devpost fields (copy and paste)

<!-- Before pasting: settle every "check ..." note in this file and remove all notes like this one. -->

## Project name
AgentWarden

## Tagline (short description)
See everything an AI agent does on your PC, control where it can go, and stop it the moment it misbehaves.

## Built with
rust, tokio, axum, hyper, windows-appcontainer, win32, linux-namespaces, seccomp, landlock, macos-seatbelt, github-actions, powershell, bash, ollama, javascript, node.js, html, css, anthropic-claude-api, claude-opus, claude-code, model-context-protocol, ffmpeg

## Links
- GitHub: https://github.com/Csabika-dev/agentwarden
- Download for Windows: https://github.com/Csabika-dev/agentwarden/releases/latest
- Video: https://youtu.be/Eo_7oKUtc90

---

## Project story (paste into the main description box)

### Timeline (please read first)
**My hackathon entry is the work listed under "Built during the event" below.** AgentWarden itself is my starting point: I built it the weekend before the hackathon, December 11 to 13, 2026, over about two to three days. I told the organisers this before the event. I vibe coded it with AI coding agents (Claude Code), which the rules allow.

### Built during the event (December 20 to 27)
Before the event AgentWarden could only protect an agent that it started itself, in a Windows sandbox. The largest new part is **Guard mode**, which checks the AI tools you already use.

**Guard mode (Windows, December 20 and 21)**
- **Asks before each step.** A protected AI tool asks AgentWarden before it runs a command, changes a file or opens a website. AgentWarden allows it, asks you or blocks it, and keeps copies of files so you can undo. It helps a lot, but it is not a wall: the tool asks because its settings tell it to.
- **Seven tools.** Claude Code, tried with the real program. Codex, GitHub Copilot, Gemini CLI, Cursor, Antigravity and Grok Build are built from their documentation and not yet tried with the real programs.
- **Protection page.** One light, one sentence, what needs your decision, and every session with Undo.
- **Automatic permissions.** Your request decides which kinds of steps the task needs. A step AgentWarden recognises as outside that plan asks first.
- **Publish guard and deletes.** One question before code goes to a new address or something is published. The files a delete command names are counted and saved first.
- **Files that run later.** A question before a tool changes a file that a program runs by itself later, such as a git hook.
- **Keys and passwords.** Finds keys lying in plain text in a project and lists which AI tool got which one, so you know what to replace. In Claude Code, keys in a format AgentWarden is sure about are hidden before the AI reads them.

**Finding trouble (December 20 and 21)**
- **Unusual behaviour**, **security memory** (warns the next AI tool where hidden instructions were found), a **supply chain check** of the add-ons your AI tools load, a **network view**, and **decoy keys** that pause a sandbox when one shows up.
- **Injection warnings** for Claude Code in a sandbox.
- **Local AI and second opinion.** Optional, with a model on your own PC. They can only make the checks stricter.

**Reacting (December 20 and 21)**
- **Emergency lockdown** freezes every sandbox with one click and tells the protected tools to stop.
- **Incident report** for someone who is not technical, and **trust scores** with their reasons.
- **The record checks itself** against fingerprints in the system's own log, and `warden-verify` checks an exported record without AgentWarden.
- **Attack lab.** One button sends pretend attacks through Guard mode's real check and shows which were refused, asked about or let through. Four attack stories play an agent that obeys a trap, in a throwaway sandbox. The agent there is a script, so whether a real AI would have resisted is not measured.

**Install, and other systems (December 20 and 21)**
- **One-click setup and a tray icon** on Windows. **Signed automatic updates** are built and tested against a local server, but not in use yet: there is no publisher key so far.
- **Sandboxes for Linux** (namespaces, seccomp, Landlock) **and macOS** (Seatbelt), without administrator rights, tested on Ubuntu 24.04 and macOS with GitHub Actions.
- **`setup.sh`** for Linux and macOS.

Each feature has a page in the repository that also lists its limits. Git history of the event week: https://github.com/Csabika-dev/agentwarden/compare/pre-event...main

How to read the rest: "Inspiration", "What it does" and "Accomplishments" describe AgentWarden as it was before the event. "How I built it", "Challenges" and "What I learned" have a part for each. "The demo", "What's next" and "Honest limitations" describe it now.

### Inspiration
AI agents like Claude Code, Codex and Cursor now run commands, edit files and browse the web on people's own computers, with all of their permissions. They can read your SSH keys, your browser data and your documents, and they can reach any website.

**Prompt injection makes this urgent.** One hidden comment in a README, web page or email can turn a helpful agent into an attacker, and you won't notice because the agent keeps "working". The tools that exist are split up: some only sandbox, some only log, some only watch the network. Ordinary users get no one-click isolation, no readable explanation and no emergency stop. I wanted all of that in one place.

**Then it happened to me.** On December 24, in the middle of this hackathon, an AI agent that was testing AgentWarden on my PC ran a command with one wrong quote. It was meant to delete a small test folder. Windows read it as "delete the whole drive". 3,375 files of my video editing work were gone, at least 95 GB, about 300 to 400 hours of work. I had not switched AgentWarden on for myself. Its sandbox is made to keep an agent away from such files; its Guard mode alone would not have helped, because the command was inside a script. The accident also showed me that AgentWarden misread this command. Version 0.3.0 will read it correctly, and always block a command that deletes a whole drive. The whole story: https://github.com/Csabika-dev/agentwarden/blob/main/docs/WHY.md

### What it does
AgentWarden runs each agent in a real Windows sandbox, sends all of its traffic through checkpoints you control, records everything in a tamper-evident log, and puts a second AI on watch.

- **One-click sandbox.** Pick an agent, write a task, choose folders and websites, press Start. Each sandbox is a Windows AppContainer with no network and no access to your files, plus a Job Object that caps memory, CPU and process count. You choose which folders it can read or write, and Windows file permissions enforce it.
- **Everything the AI does, live.** Every program it starts, with the full command line and exit code. Every file it creates, changes or deletes, with sensitive files highlighted. Its terminal output, and charts of its CPU and memory use.
- **A network checkpoint it cannot get around.** The sandbox has no network at all. Its only way out is AgentWarden's proxy, through a pipe only that sandbox can open. You set an allowlist, a blocklist or **"ask me"** for websites: "ask me" holds the connection until you click Allow or Block. DNS lookups and byte counts are logged, local and private addresses are blocked, and an emergency disconnect cuts live connections.
- **A separate AI API gateway.** The agent never sees your real Anthropic key, which is encrypted with Windows DPAPI. Instead it gets a throwaway token. The gateway enforces a model allowlist and a dollar budget, tracks tokens and cost, and **removes secrets from prompts** (API keys, AWS keys, private keys) before anything leaves your machine.
- **An independent AI security analyst.** A separate process the agent can't touch watches the event stream. Fixed rules catch credential access, encoded PowerShell, persistence and known data-leak sites. Then Claude explains each alert in plain language: what happened, why it matters, what to do. It can **pause or terminate the agent on its own**. The AI can raise a severity but never lower a high or critical one, so a prompt-injected agent can't talk its way out of a pause.
- **Tamper-evident history.** Every event goes into a hash-chained log, so editing or deleting a line breaks the chain, and a "Verify integrity" button checks it. Checkpoints are also written to the Windows Event Log.
- **Logs a person can read.** Every entry gets a plain-English sentence, for example *"The agent started Command Prompt to read the file …\.ssh\id_rsa (an SSH private key, used to log in to servers)."* Hidden PowerShell is decoded. One click downloads a readable report of everything an agent did.
- **Emergency controls.** Pause, resume, terminate, disconnect, revoke permissions, snapshot and restore, export the forensic log, and **STOP ALL AGENTS**.
- **Claude Code, protected.** Real Claude Code runs in the sandbox with only its project folder writable. Before every tool call (a command, a file edit, a web fetch) a hook asks AgentWarden, which allows it, blocks it or asks you, with presets and rules per tool and per command. A command with invisible characters or text that looks like a secret is blocked instead of being shown cut short.
- **MCP security gateway.** Each MCP tool server runs in a sandbox of its own and the agent only gets a relay, so server secrets never reach the agent. Every tool call is checked against your rules; answers are cleaned of secrets and scanned for prompt injection, and poisoned tool descriptions are flagged.
- **Changes and Undo.** A checkpoint before every run, a list of every file the agent created, changed or deleted with a diff, and one-click undo for one file or everything.
- **Security test lab.** One click runs up to 17 simulated attacks against a hidden copy of your sandbox and reports, in plain words, which protections held.
- **Protect my PC, with task-based permissions.** Describe the task and AgentWarden proposes only the folders, websites and tools it needs, each with a checkbox and a reason. Claude can help write the proposal, but its answer is treated as untrusted and can never grant more than fixed rules allow. Security profiles, and a low-impact mode for gaming.

### The demo
The video starts with the event work: Guard mode checking the real Claude Code. The AI model behind Claude Code is a scripted stand-in, so that every take is the same; the questions, saved copies, warnings and refusals are real. It asks before a delete and puts the files back, finds hidden instructions in a README, and is stopped by a lockdown.

The second part shows the sandbox from before the event. It runs a scripted "compromised coding agent" against a sample project whose README hides a prompt injection. The agent tries to steal an SSH key, upload to pastebin and an anonymous file-sharing site, smuggle the project's `.env` out through the AI API, and set up hidden PowerShell. **The sandbox, the denials, the blocks and every log line are real.** Only the agent's choices are scripted, so the run can be repeated. It never sends the contents of a real file anywhere.

### How I built it
**I vibe coded this, with a team of AI agents.** I decided what to build, what matters and when it ships, and told Claude Code in plain words. It split the work between several coding agents:
- **Builders.** Most of the event features had an agent of their own, each in a separate copy of the repository (a git worktree), so they could work at the same time.
- **Reviewers.** A different agent, which had not written the code, then tried to break it. One played a judge: it installed the Windows download on its own and found that uninstalling failed every time. Another found that running the attack lab about 14 times switched off a check that asks before code is pushed.
- **Fixers.** These problems were fixed, and tests were added so that they do not come back.

Vibe coding does not mean unchecked: more than 1,000 tests run on each of Windows, Ubuntu and macOS, and the features are tried in end-to-end scripts, Guard mode with the real Claude Code.

**During the event**
- **One rule engine, seven tools.** Every AI tool describes its steps in its own format. A small adapter for each tool turns them into one common form, and one set of fixed rules in Rust decides: allow, ask or block. The rules read a Bash, PowerShell or cmd line the way the shell would, and decode hidden commands.
- **A small program in between.** The AI tool starts `warden-guard` before each step. It asks the AgentWarden daemon and passes the answer back in the tool's format.
- **Extra checks can only be stricter.** Automatic permissions, security memory, unusual behaviour, the publish and delete checks and the local AI each give an opinion. None can turn a "block" into a "yes", and you get one question with all the reasons, not one from each.
- **Linux and macOS behind the same interface.** The Windows sandbox already sat behind a common interface in the code, so each new system got its own sandbox behind it.
- **Tested with the real Claude Code.** An end-to-end script runs it with a stand-in for the AI model, so every run gets the same answers. GitHub Actions runs the other tests on three systems.

**Before the event**
- **Rust core (5 crates).** The event format, the hash-chained audit log, the policy engine, pricing, and a Windows backend: AppContainer, file permissions, Job Objects, job freeze for pause, named-pipe security and the Event Log.
- **Daemon (`wardend`, Rust with tokio, axum and hyper).** The REST API and live event stream, the network proxy, the AI gateway, approvals, file watching and the sandbox lifecycle.
- **AI security analyst (`warden-analyzer`, a separate Rust process).** Rules first, then Claude (`claude-opus-5-5`) with structured JSON output. Event data is treated as untrusted input to the prompt.
- **Dashboard.** Plain HTML, CSS and JavaScript served on 127.0.0.1 only, behind a per-run token.
- **Reference agent.** Node with the official Anthropic SDK; it can reach the outside only through the sandbox's pipes.
- **Claude Code support.** `warden-bridge` runs inside the sandbox next to Claude Code, forwards its traffic to the sandbox's pipes and answers its tool-check hook. `warden-mcp` relays MCP messages and starts each real server in its own sandbox.
- **AI is used on both sides, on purpose:** as the agent being contained, as the defender that explains and responds, and as a helper that proposes permissions for a task. The defender and the helper run outside the sandbox, and the helper's answer is checked against fixed rules.

### Challenges I ran into
**During the event**
- **A command is only text.** The same delete can be written in dozens of ways: encoded, with a variable, through a link, after a `cd` that may fail. Reviews kept finding spellings the first version missed. Each gap that was closed became a test, next to a long list of everyday commands that must *not* cause a question.
- **What if AgentWarden itself does not answer?** Refusing everything would make the AI tool unusable; allowing everything would hide the gap. Now work goes on, every unchecked step is counted and shown afterwards, and a step you were being asked about is refused.
- **macOS, only in the cloud.** The macOS sandbox has only run on GitHub's machines so far. There, macOS 26 ended every program that could not list the top folder of the disk; the CI log showed why.

**Before the event**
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
**During the event:** a check that the AI tool asks for itself is cooperation, not a wall. That is why AgentWarden has two levels and says which one you are using. And tests that pass on one system say little about the next: the first runs on Linux and macOS showed how many of my tests quietly assumed Windows.

**Before the event:** how Windows AppContainers, file permissions and Job Objects fit together; how to build a hash-chained log that survives crashes; and how much security work goes into a tool whose job is security.

### What's next
- Trying Guard mode with the real Codex, Copilot, Gemini CLI, Cursor, Antigravity and Grok Build.
- Guard mode, MCP server sandboxes and a tray icon on Linux and macOS. The sandbox, the dashboard and a setup script are there; these are still Windows only.
- Logging individual file reads (this needs admin-level tracing).
- Code-signed programs and a publisher key. Today Windows will probably warn when you start the download's Setup, and automatic updates wait for that key. Linux and macOS build from the source code.

### Honest limitations
Guard mode is not a wall: a script an AI tool starts is not checked, and a program running as you can switch Guard mode off. For work you do not trust, use a sandbox. Only Claude Code was tried with the real program. Windows is the most complete platform; the Linux and macOS sandboxes pass their tests on CI's Ubuntu and Mac but have not been tried on other machines or with a real AI agent. In a sandbox, per-tool checks work for Claude Code; other command-line agents get folder, network and AI-gateway protection only. MCP servers over HTTP are not supported yet. File reads outside granted folders are blocked but not logged one by one. HTTPS content isn't inspected, by design: only the host, port, bytes and timing are recorded. Third-party agents that use their own proxy settings need a one-time admin step.
