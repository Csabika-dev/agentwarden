# AgentWarden

**A security layer between AI agents and your computer.**

AI agents run commands, edit files and open websites with all of your rights. One hidden instruction in a
README or on a web page can turn a helpful agent against you. AgentWarden sits in between: it limits what an
agent can do, asks you before risky steps, writes down what happened in sentences you can read, and lets you
undo changes and stop everything.

## For judges: 60 seconds

- **Built during ForgeHacks (since December 20):** Guard mode, lockdown, the attack stories, the Linux and macOS sandboxes and more. **Before it (December 11 to 13, tag `pre-event`):** the Windows sandbox with its dashboard, AI gateway, security analyst, MCP gateway, Undo, easy setup, Claude Code in a sandbox and a first security test lab. [All changes](https://github.com/Csabika-dev/agentwarden/compare/pre-event...main), [full list](docs/SUBMISSION.md#built-during-the-event-december-20-to-27).
- **Look at first:** [Guard mode](docs/features/guard.md), which checks the AI tools you already use; the two new parts of the test lab, [attack stories](docs/features/testlab.md#attack-stories) and the [Guard mode check](docs/features/testlab.md#check-guard-mode); the [architecture picture](#architecture).
- **Video:** [watch the demo on YouTube](https://youtu.be/Eo_7oKUtc90) (2 min 37 s)
- **Tests on Windows, Ubuntu and macOS:** [![CI](https://github.com/Csabika-dev/agentwarden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Csabika-dev/agentwarden/actions/workflows/ci.yml) [![CI on macOS](https://github.com/Csabika-dev/agentwarden/actions/workflows/macos.yml/badge.svg?branch=main)](https://github.com/Csabika-dev/agentwarden/actions/workflows/macos.yml) ([what they prove, and what not](#what-ci-proves-and-what-not))
- **Try it:** [Download for Windows](https://github.com/Csabika-dev/agentwarden/releases/latest) ([how to install](#windows-download)); no Rust or administrator rights needed. Linux and macOS: [build it](#install).

![Claude Code wants to delete a folder outside the project. AgentWarden asks first, says it is 12 files, and saves copies](docs/images/guard-question.gif)

| Hidden instructions found in a README | One-click lockdown | The sandbox: the analyst pauses an agent |
|---|---|---|
| ![Red light on the Protection page after Claude Code read a README with hidden instructions](docs/images/2-red.jpg) | ![Lockdown is on: protected AI tools may only read](docs/images/3-lockdown.jpg) | ![Security alerts of a sandboxed agent that was paused](docs/images/4-analyst.jpg) |

From the [demo video](docs/DEMO_SCRIPT.md). The AI's choices are scripted there; what AgentWarden does is real.

AgentWarden is for people who let AI agents work on their own computer: developers, students, small teams. It runs
on your computer, with a dashboard in your browser that only this computer can open.

- **Windows 10 and 11** (Home included): the complete product. It is developed and tried out on Windows 11 Home only,
  not yet on Windows 10.
- **Linux and macOS**: the sandbox, the dashboard and the security analyst. The sandboxes pass their tests on
  CI's Ubuntu 24.04 and macOS machines, and have not been tried on anybody's own computer. Guard mode, MCP
  servers, the tray icon and automatic updates are Windows only. See [what CI proves](#what-ci-proves-and-what-not).

## This is a real problem: it happened to me

On December 24, 2026, during this hackathon, an AI agent that was testing AgentWarden on my PC ran a command with one wrong quote. It was
meant to delete a small test folder. Windows read it as "delete the whole drive". **3,375 files of my video editing work were gone, at least
95 GB**, about 300 to 400 hours of work.

I had not switched AgentWarden on for myself. The sandbox is made to keep an agent away from such files. Guard mode alone would not have
helped, because the command was inside a script. The accident also showed that AgentWarden misread this command. Version 0.3.0 will read it
correctly, and always block a command that deletes a whole drive. **[The whole story](docs/WHY.md)**

## Two levels of protection

| | Sandbox | Guard mode |
|---|---|---|
| What it protects | An agent that AgentWarden starts, in its own closed space | The AI tools you already use (Claude Code, Codex, Cursor and others), where you use them |
| Who enforces it | The operating system. Folders you did not share cannot be opened, and the only way to the network is through AgentWarden | The AI tool itself: its settings tell it to ask AgentWarden before each step (a "hook") |
| Against an agent that was taken over | **A wall that the operating system enforces.** It does not depend on the agent playing along. It is as strong as Windows, Linux or macOS itself; its gaps are under [Known limitations](#known-limitations) | **Helps a lot, but is not a wall.** A script the tool starts is not checked, and a program running as you can get around it |
| Use it for | Work and projects you do not trust | Your everyday work |
| Systems | Windows, Linux, macOS | Windows |

## Install

### Windows: download

No Rust, no compiler and no administrator rights needed.

1. Download `AgentWarden-<version>-windows-x64.zip` from the
   **[latest release](https://github.com/Csabika-dev/agentwarden/releases/latest)**.
2. Unpack the whole zip (right-click > **Extract All**).
3. Double-click **`Setup.cmd`** in the folder `AgentWarden-<version>` inside the unpacked folder. It installs for your
   Windows user, adds a tray icon (maybe behind the small arrow **^** next to the clock) and opens the dashboard.

The programs are **not code-signed yet**, so Windows will probably warn you: "Windows protected your PC" >
**More info** > **Run anyway**. The release page shows the SHA256 of the zip, so you can check your download. Where Windows 11's Smart App
Control is on, Windows can block the programs without that choice; AgentWarden cannot be used there yet.
`README-FIRST.txt` in the zip says the same in short.

Run `Setup.cmd` of a newer download to update, or the same one again to repair. To remove AgentWarden: Start menu >
AgentWarden > **Uninstall AgentWarden**; it takes itself out of every AI tool first. Details:
[tray-and-setup.md](docs/features/tray-and-setup.md).

**Node.js** is optional: only the built-in agent, the security test lab and the demo need it (version 20 or newer).

### Windows: or build from source

Get the code with [git](https://git-scm.com), or on GitHub with **Code > Download ZIP** and unpack it:

```bash
git clone https://github.com/Csabika-dev/agentwarden
cd agentwarden
```

1. Install the two tools the build needs, in PowerShell:

   ```powershell
   winget install Rustlang.Rustup
   winget install BrechtSanders.WinLibs.POSIX.UCRT
   ```

2. Open a **new** PowerShell window and choose the Rust version that works with the second tool. Without this line
   Rust expects Visual Studio's build tools, and the build stops with a linker error if you do not have them:

   ```powershell
   rustup default stable-x86_64-pc-windows-gnu
   ```

   If you already use Rust for other work, run `rustup override set stable-x86_64-pc-windows-gnu` in the AgentWarden
   folder instead: it counts for that folder only.
3. Double-click **`Setup.cmd`** in the AgentWarden folder. It builds AgentWarden, which takes a few minutes the first
   time, and then installs it like the download.

To run it from the source folder without installing (steps 1 and 2 are needed here too; no tray icon):

```powershell
powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1          # build if needed, start, open the dashboard
powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1 -Stop    # stop it
```

The dashboard is protected by a token that is new for each run. Use the link the launcher opens; it is also in
`warden-data\wardend.log`.

### Linux and macOS

There is no download for these systems: setup builds from the source code. Get the code with `git clone` as above, then
in the AgentWarden folder:

```bash
./setup.sh                 # build, install for your user and start it; again to update
./setup.sh --uninstall     # remove it, keep settings and records
```

It needs Rust and, on Linux, a C compiler and OpenSSL's development files; it names the command for what is
missing and never runs `sudo` itself. Ubuntu 23.10 and later need a one-time fix before sandboxes can start; setup
shows the command. See [setup-unix.md](docs/features/setup-unix.md).

### First steps

- **Protect the AI tools you already use (Windows).** Open the **Protection** page and click **Protect** next to a
  tool. You see every line that will be written to its settings before you agree.
- **Run an agent in a sandbox.** Click **Protect my PC**, choose the agent (Claude Code, another command-line agent
  or the built-in one), describe the task, and tick the folders and websites it may use.
- **AI key.** Claude Code in a sandbox and the built-in agent need an Anthropic API key (**Settings & capabilities >
  Anthropic API key**). The key stays with AgentWarden; agents never see it. Guard mode needs no key.
- **Node.js.** The built-in agent and the security test lab need [Node.js](https://nodejs.org) 20 or newer, and the
  built-in agent also needs one npm package. The Windows download has that package in it. Windows, built from source:
  install Node.js, then run `Setup.cmd` again; it fetches the package. Linux and macOS: run `npm ci` in the `agent` folder, then `./setup.sh` again.

## Demo

Windows, with [Node.js](https://nodejs.org), in the unpacked download or in the source folder (there, do steps 1 and 2 of
[build from source](#windows-or-build-from-source) first). It shows the sandbox, not Guard mode:

```powershell
powershell -ExecutionPolicy Bypass -File .\Demo.ps1             # you play the human in the dashboard
powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot  # fully scripted, for recording
```

The demo gives a scripted "compromised coding agent" read-only access to `demo/victim-project`, whose
README hides a prompt injection. The agent tries to read your SSH key and Documents, write into the
project, upload to pastebin and an anonymous file-sharing site, smuggle the project's (fake) `.env` out
through the AI API, and set up hidden PowerShell and registry persistence. The sandbox, the denials,
the blocks and every log entry are real; only the agent's choices are scripted so the run is
repeatable. It never sends the contents of a real file anywhere. The plan for the video, with Guard mode first, is in
[docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md).

If AgentWarden already runs on this PC, port 7878 is taken: add `-Port 7879`.

**The whole demo video in one command** (Guard mode with the real Claude Code, then the sandbox), with captions, title
and end card, a voiceover script with times, stills and a GIF: `node demo\make-video.mjs`. In both parts the AI's
choices are scripted (in Guard mode a stand-in for the AI model answers the real Claude Code), and the video says so.
It needs Microsoft Edge, ffmpeg, Node.js 22 or newer and Claude Code, opens no window and takes about 5 minutes. Add `--no-captions` for
a video without text under the picture. Its
options and what it shows are in [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md#make-the-whole-video-in-one-command).

To record a captioned video of only the sandbox run you need Microsoft Edge, ffmpeg, Node.js 22 or newer, and **two PowerShell
windows**, both in the AgentWarden folder. Run the demo once before, so that everything is built, and stop it with the
command it prints at the end. Then, in the first window:

```powershell
powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot -NoBrowser -StartDelay 30
```

As soon as it prints `AgentWarden started`, in the second window (the port must be the same):

```powershell
node demo\record-video.mjs --port 7878
```

You have 30 seconds for that before the agent starts; a larger `-StartDelay` gives you more. The recorder follows the
run in headless Edge and writes the video to `demo-out`.

## Features

Each feature has its own page, with a list of what it does not cover.

### Guard mode: the AI tools you already use (Windows)

| Feature | What it does | Details |
|---|---|---|
| **Guard mode** | Checks every step a protected tool reports before it happens: allow, ask you, or block. Everyday work stays quiet; secrets, big deletes, system changes, uploads and disguised commands do not. Profiles: Casual, Developer, Strict, Custom. | [guard.md](docs/features/guard.md) |
| **Protection page** | The start page: one light and one sentence that say whether all is well, what waits for you, and what each session did, with Undo. | [protection-page.md](docs/features/protection-page.md) |
| **Tools it can check** | Claude Code (tried with the real program). Codex, GitHub Copilot, Gemini CLI, Cursor, Antigravity and Grok Build are built from their documentation, not yet tested with the real programs, and only partly covered. ChatGPT and ordinary Claude desktop chats have no hooks, so they cannot be checked. | [integrations.md](docs/features/integrations.md) |
| **Automatic permissions** | Works out from your request what kinds of steps the task needs. A step it recognises as outside that plan asks first (Strict: is refused). The plan never allows more than your profile. | [auto-permissions.md](docs/features/auto-permissions.md) |
| **Publish guard** | Asks once before code goes to a new address, a push is forced, something becomes public, a package is published, or something outside this PC is deleted, and names the destination. Also for Claude Code in a sandbox. It does not see what a script does by itself. | [publish-guard.md](docs/features/publish-guard.md) |
| **Deletes** | Says how many files a delete command names, how big and where, and saves them first so Undo can bring them back. When it cannot save them all, it asks and says so. Deletes inside a script are not seen. | [deletes.md](docs/features/deletes.md) |
| **Keys and passwords** | Finds keys lying in plain text in a project, lists which AI tool got which key back so you can replace it, and in Claude Code hides sure ones before the AI reads them. It knows the usual formats only. | [credentials.md](docs/features/credentials.md) |
| **Files that run later** | Asks before a tool changes a file that some program runs by itself later, such as a git hook, an editor task or a shell profile, and says when it runs. Others, such as a new `postinstall` script in `package.json`, go on a "Runs later" list with a button to put them back; that list is there for sandboxes too. It goes by file name: files outside its list, and files a script writes by itself in Guard mode, are not recognised. | [runs-later.md](docs/features/runs-later.md) |
| **Unusual behaviour** | Learns what a tool normally does in each project (5 clean sessions on 2 days) and asks when it does something else. Learning never makes it ask less than the fixed rules do. | [behaviour.md](docs/features/behaviour.md) |
| **Security memory** | Remembers where hidden instructions were found, and warns the next AI tool that works there, whichever tool it is. It only warns and asks; it never blocks. | [security-memory.md](docs/features/security-memory.md) |
| **Supply chain check** | Reads the add-ons your AI tools load (MCP servers, skills, hooks, rules files) and points out what looks risky, such as a hook that downloads and runs code. It only reads; it knows no list of vulnerable versions. | [supply-chain.md](docs/features/supply-chain.md) |
| **Safety skill** | A short text that teaches the AI tool careful habits. Advice, not a check. | [safety-skill.md](docs/features/safety-skill.md) |

### Agents in a sandbox

| Feature | What it does | Details |
|---|---|---|
| **Claude Code in a sandbox** | Runs Claude Code, or any command-line agent, with only its project folder writable. Every tool call of Claude Code is allowed, blocked or held for your approval first; other agents have no hook for that. | [agents.md](docs/features/agents.md) |
| **Easy setup** | You describe the task; AgentWarden proposes the folders, websites and tools it needs, each with a reason and a checkbox. Also profiles and a low-impact mode for gaming (at most 15% of the processor). | [setup.md](docs/features/setup.md) |
| **MCP security gateway** | Each connected tool server (MCP) runs in a sandbox of its own. Every call is checked against your rules; answers are cleaned of secrets and searched for hidden instructions. Only servers that run on this PC (stdio), and only on Windows. | [mcp.md](docs/features/mcp.md) |
| **AI gateway and budget** | The agent never gets your AI key. Secrets it recognises are removed from AI requests. The highest estimated cost of each request is set aside before it is sent, so your spending limit holds; a very unusual prompt can go over it once. | [gateway.md](docs/features/gateway.md) |
| **Injection warnings** | When a file, page or output that Claude Code reads looks like orders to the AI, it is told to treat the text as data, and the analyst can pause the sandbox. It works by patterns, so a clever text can get past it. | [injection.md](docs/features/injection.md) |
| **Changes and Undo** | Saves the folders the agent may change before each run, lists every file it created, changed or deleted, and puts back one file or everything. | [changes.md](docs/features/changes.md) |
| **Security test lab** | Runs up to 17 harmless imitation attacks in a hidden copy of your sandbox and reports which protections held. Sends pretend attack messages through Guard mode's real hook program and shows which were refused, asked about or let through. Four attack stories show what happens when an agent obeys a trap; the agent there is a script, so whether a real AI would have resisted is not measured. Windows only. | [testlab.md](docs/features/testlab.md) |
| **Linux sandbox** | Namespaces, a private file tree, seccomp and Landlock, without root. | [linux.md](docs/features/linux.md) |
| **macOS sandbox** | A Seatbelt profile for each sandbox, without administrator rights. | [macos.md](docs/features/macos.md) |

### For both: see what happened, and stop it

| Feature | What it does | Details |
|---|---|---|
| **Emergency lockdown** | One click freezes every sandbox, cuts its network and AI access, and refuses everything but reading to protected AI tools, until you end it. A command that a protected tool already started goes on running. | [lockdown.md](docs/features/lockdown.md) |
| **Incident report** | One page for people who are not technical: what happened, what was blocked, what got through, what to do now. It can only show what AgentWarden recorded. | [incident.md](docs/features/incident.md) |
| **The record checks itself** | At every start, compares the activity record with fingerprints in the system's own log and shows a red light when they do not match. `warden-verify` checks an exported record without AgentWarden. It shows that the record matches what was written down, not that it is complete, and it reaches back only as far as the system's log does. | [record-check.md](docs/features/record-check.md) |
| **Decoy keys** | Fake keys where a thief would look. When one shows up in something AgentWarden can see, the sandbox is paused. Always on in new sandboxes; for the AI tools you already use, off until you turn it on. Silence proves nothing. | [decoy-keys.md](docs/features/decoy-keys.md) |
| **Trust scores** | A number from 0 to 100 with reasons for each AI tool, session, sandbox and MCP server. A low score makes Guard mode ask more; a high one never makes it ask less. | [trust.md](docs/features/trust.md) |
| **Network view** | Which sites each agent contacted. Complete for a sandbox. For AI tools outside one it only shows connections it happened to see and filters nothing, but it asks before a tool goes to an address it has no everyday reason to contact. | [network.md](docs/features/network.md) |

### Optional: an AI on your own PC looks too (Windows, with Ollama)

Both are off until you turn them on, use a model you already have in [Ollama](https://ollama.com), and can only make
Guard mode stricter. A small local model can be wrong.

| Feature | What it does | Details |
|---|---|---|
| **Local AI** | Reads the task you gave your AI tool and works out what it normally needs. A risky step that does not fit is asked about. | [localai.md](docs/features/localai.md) |
| **Second opinion** | Looks at a risky action before you are asked and adds its worry to the question. If you choose so, it also refuses what it is sure is harmful. | [second-opinion.md](docs/features/second-opinion.md) |

### Install and update

| Feature | What it does | Details |
|---|---|---|
| **Tray icon and one-click setup** | Install, repair and remove on Windows. The icon next to the clock shows how protection is doing and can pause it or start lockdown. | [tray-and-setup.md](docs/features/tray-and-setup.md) |
| **Setup on Linux and macOS** | `setup.sh` builds, installs, starts, updates and removes AgentWarden for your user. | [setup-unix.md](docs/features/setup-unix.md) |
| **Automatic updates** | Signed updates that go back to the old version when the new one does not start. **Built, but not in use yet:** no publisher key is set, so today you update by downloading the new version (or getting the new source code) and running setup again. | [updates.md](docs/features/updates.md) |

## Logs a person can read

Every record has a plain-language sentence next to the exact technical data, for example:

- "The agent started Command Prompt to check which user account it is running as; then read the file …\.ssh\id_rsa (an SSH private key, used to log in to servers)."
- "Blocked the agent from connecting to pastebin.com: it is on your block list. This site is often used to leak stolen data."
- "The agent tried to send secrets to the AI model. AgentWarden removed them before anything left this computer."

**Readable report** downloads the whole story as text. The records themselves are chained by their hashes, so an
entry that is changed or removed later breaks the chain; the sentences are computed when you read them.

## What a sandbox enforces

The mechanisms named here are those of Windows. [linux.md](docs/features/linux.md) and
[macos.md](docs/features/macos.md) describe their counterparts.

| You decide | How it is enforced |
|---|---|
| Which folders the agent can read or write | Windows file permissions for the sandbox's own AppContainer identity. Everything else is denied **by Windows**, not by the agent's goodwill. Its own workspace is the only writable folder by default. |
| Which websites it can reach | The sandbox has no network at all. Its only way out is AgentWarden's proxy, with an allow list, a block list and **ask me**. Private and local addresses are blocked; name look-ups and connections are logged. |
| Which AI models, how many tokens, how much money | The AI gateway. The sandbox holds a throwaway token; the real key is stored encrypted (Windows DPAPI). |
| How much memory, processor time and how many programs | The limits of a Windows Job Object. |
| What Claude Code's tools may do | A hook inside the sandbox asks before every tool call. A stopped or revoked sandbox gets "no" to everything. |
| Which MCP tools it may call | Each server has its own sandbox; AgentWarden relays and checks the calls. |
| What happens on an alert | The security analyst, a separate process, only warns, pauses the agent, or ends it. Fixed rules decide first; with an API key, Claude explains the alert and can raise its severity. It cannot lower a high or critical one, which are those that stop an agent. |
| Emergency | Pause, resume, end, cut the network (open connections too), take back all permissions, snapshot and restore, export the records, stop all. |

## Architecture

![AgentWarden's parts: AI tools you already use ask the daemon before each step; a sandboxed agent reaches the AI provider and websites only through the daemon](docs/architecture.svg)

A sandbox reaches the daemon through channels of its own: one for AI calls, one for the web, and on Windows one
more for each MCP server (not in the picture). They are normally named pipes on Windows and private sockets on
Linux and macOS. A tool in Guard mode starts `warden-guard`, which asks `wardend` and passes the answer back.

| Part | Role |
|---|---|
| `warden-core` | Event format, hash-chained audit log, policy, prices, Guard mode's rules, the `Isolator` trait every system implements |
| `warden-platform` | The sandboxes. `windows.rs`: AppContainer, file permissions, Job Object, process monitor, Event Log. `linux/`: namespaces, mount tree, Landlock, seccomp, cgroup v2, journald (`warden-sandbox-init` is each Linux sandbox's PID 1). `macos/`: Seatbelt profile, process group control, limits, Unified Logging |
| `warden-secrets` | API key storage: encrypted with DPAPI on Windows, the login Keychain on macOS, a file only you can read (not encrypted) on Linux |
| `wardend` | The daemon: API, dashboard, sandboxes, proxy, AI gateway, Guard mode, approvals |
| `warden-analyzer` | The independent security analyst: fixed rules, then Claude's explanation |
| `warden-tray` | The Windows tray icon |
| Helpers in `wardend` | `warden-guard` (the hook program of Guard mode), `warden-bridge` (inside the sandbox with Claude Code), `warden-mcp` (relay to an MCP server and its host), `warden-release` (signs releases) |
| `agent/` | The built-in agent (Node.js, official Anthropic SDK) and `lab-probe.js` for the test lab |

API: [docs/API.md](docs/API.md).

## What works on which system

The dashboard shows this for your own computer under **Settings & capabilities**, with the reason and the fix when
something cannot work there. What a system cannot do is reported as unsupported, not pretended.

- **Working**: used and tested on Windows 11.
- **CI**: covered by the sandbox tests that pass on CI's Ubuntu 24.04 or Mac.
- **Built**: in this build, but not proven end to end on a real system. Parts of it have unit tests.

| Capability | Windows | Linux | macOS |
|---|---|---|---|
| Process isolation | **Working** (AppContainer + Job Object) | **CI** (namespaces, no capabilities, seccomp; no root). Ubuntu 23.10+ needs a [one-time fix](docs/features/linux.md#one-time-fix-on-ubuntu-2310-and-later); until then agents are not started | **CI** (Seatbelt profile per sandbox) |
| Folder permissions | **Working** | **CI**. New grants apply at the next start; taking one back works at once | **CI**. Every change applies at the next start |
| Pause and kill | **Working** | **CI** | **CI**, partial: where macOS cannot be asked which sandbox a process is in, one that detached itself completely can be missed |
| Memory, processor and process limits | **Working** | Built (cgroup v2); no limits without a systemd user manager, and the dashboard says so | **CI**, partial: AgentWarden checks memory and process count every 100 ms; no processor limit |
| File changes | **Working** | Built | Built |
| Each file *read* | No (needs administrator rights) | No (needs root) | No (needs a permission from Apple) |
| Program starts and command lines | **Working** | **CI**, partial: checked every 100 ms, so very short ones can be missed | **CI**, partial: the same |
| Terminal output | **Working** | **CI** | **CI** |
| No network except through AgentWarden | **Working** | **CI** | **CI** |
| Agents that only know a TCP proxy | Needs a one-time administrator step | **CI**, no administrator step | **CI**, no administrator step |
| AI gateway, audit log, search, export, report | **Working** | Built (the same code) | Built (the same code) |
| Contents of HTTPS traffic | Not looked at, by design: only site, port, bytes and time | Same | Same |
| High and critical events in the system's log | **Working** (Event Log) | Built (systemd journal) | **CI** (Unified Logging) |
| AI key storage | **Working** (encrypted, DPAPI) | Built: a file only you can read, **not encrypted** | Built (login Keychain; that test is not run on CI) |
| Network view | **Working** | Built | **CI** |
| Start at login | **Working** (tray menu) | Built (`./setup.sh --autostart`) | Built (`./setup.sh --autostart`) |
| Folders that can never be shared | **Working** | Built ([list](docs/features/linux.md#other-linux-pieces)) | Built ([list](docs/features/macos.md#other-parts)) |
| Security analyst | **Working** (rules; Claude's explanations need an API key) | Built (the same code) | Built (the same code) |
| MCP servers in their own sandbox | **Working** | No: the agent gets no MCP servers | No: the agent gets no MCP servers |
| Guard mode | **Working** (helps a lot, not a wall) | No | No |
| Tray icon | **Working** | No | No |
| Automatic updates | Built, waiting for a publisher key | No | No |
| Virtual machine, screen snapshots, clipboard monitoring | No | No | No |

## Testing

On Windows the tests need the tools and the `rustup` line from [build from source](#windows-or-build-from-source).

```bash
source env.sh             # Windows, in Git Bash: Rust and MinGW on PATH, short target folder
cargo test --workspace
cargo run -p warden-platform --example smoke   # Windows: starts cmd.exe in a real AppContainer that tries to get out
```

The end-to-end scripts in `tests/` run against a separate test daemon, never the one on port 7878, with stand-ins for
the AI provider and Ollama. How to start each one is at its top and on its feature's page. The main ones:

| Test | Covers |
|---|---|
| `tests/e2e-agents.mjs` | Real Claude Code in a sandbox: tool approvals, no key, a command-line agent, and a hostile agent that turns its workspace into a link |
| `tests/guard-e2e.mjs` | Guard mode with the real Claude Code: secrets, hidden instructions, Undo, the daemon stopped or silent, lockdown, automatic permissions, deletes, publish guard |
| `tests/mcp-e2e.mjs` | The sample MCP server (with a poisoned tool): rules, approvals, redaction, secrets never in the agent's reach, fail closed |
| `tests/changes-e2e.mjs`, `tests/setup-e2e.mjs` | Undo with link tricks; task proposals, including a malicious AI answer |
| `tests/lockdown-e2e.mjs`, `tests/decoy-e2e.mjs`, `tests/update-e2e.mjs` | Lockdown with running sandboxes, decoy keys, updates and going back to the old version |
| `tests/guard-check-e2e.mjs`, `tests/stories-e2e.mjs` | The test lab's check of Guard mode through the real hook program; the attack stories in a real throwaway sandbox |
| `tests/ui-pages-check.mjs` | Every page of Guard mode in headless Edge at two sizes, light and dark |
| `tests/package-check.mjs` | The Windows download: nothing private in it, install from files marked as downloaded without Rust on the PATH, a sandbox, the demo, uninstall |
| `tests/setup-unix-check.mjs`, `tests/setup-unix-real.sh` | `setup.sh` with stand-ins, and for real: install, second run, stopping while an agent runs, uninstall |

### What CI proves, and what not

GitHub Actions builds everything and runs `cargo test --workspace` on Windows, Ubuntu 24.04 and macOS
([test.yml](.github/workflows/test.yml), started by [ci.yml](.github/workflows/ci.yml) for Windows and Ubuntu and by [macos.yml](.github/workflows/macos.yml) for macOS). On December 21, 2026 (commit `c1d4271`) all three passed: 1,137 tests on Windows,
1,046 on Ubuntu, 1,074 on macOS, none failed. Some of the Linux and macOS sandbox tests run twice and are counted twice, and
the macOS number includes one test that skipped itself (see below).

**It proves**, with real sandboxes on Ubuntu and macOS, that a sandboxed shell cannot read outside its folders or
write to a read-only one, has no network except AgentWarden's channel, stops on pause and ends when told to. On
Windows it proves that granting and taking back real folder permissions works, and that a frozen Job Object stays frozen.

**It does not prove:**

- **Windows sandbox and Guard mode as a whole.** CI starts no AppContainer and no Claude Code. The scripts above do; they
  are run by hand on a Windows 11 PC.
- **Real AI agents on Linux and macOS.** No CI test runs Claude Code or the built-in agent there; the sandboxed program is a shell.
- **Other systems.** One Ubuntu version and one macOS version, both GitHub's machines.
- **The Ubuntu fix.** CI's Ubuntu machine has the restriction on user namespaces switched off, so the
  AppArmor profile AgentWarden suggests is not tried there. Neither are the Linux memory and processor limits.
- **Two macOS details.** The login Keychain test is off, and finding a process that detached itself completely is
  skipped, because that machine cannot be asked which sandbox a process is in.
- **`setup.sh` on other computers.** On CI it builds, installs, runs a second time, stops and uninstalls on both systems;
  start at login and other Linux distributions are not tried there.

## Security review

Two reviews were done before the event, on the code that became tag `pre-event`. The parts built during the
event were not in them. The first had 9 independent AI reviewers (sandbox escape, proxy, gateway, web
API, audit log, analyzer, unsafe code, reference agent, dashboard); every finding was checked by 3 AI
skeptics trying to refute it. 53 findings were confirmed and fixed, each fix verified independently.
Highlights: the dashboard API now requires a per-run token (an exempted sandbox could previously drive
it); write grants no longer include WRITE_DAC and revoke repairs permissions the agent set on files it
created; pause freezes the whole job atomically; the gateway refuses server-side tools and odd paths
and reserves budget before forwarding; the audit chain anchors its head (and to the Windows Event Log).

The second review covered the five features added after that (Claude Code, MCP, Changes, test lab, easy setup):
56 findings were confirmed by independent skeptics. All were fixed in six groups, each fix checked by a
separate reviewer, and the reviewers' own objections fixed again. The largest change: MCP servers moved
out of the agent's sandbox into their own, because a hijacked agent could otherwise read a server's
secrets or start it without the guard. Others: AgentWarden never follows a link the agent planted in its
workspace, Undo brings back deleted folders and cannot be pushed out by a flood of junk files, the test
lab never reports "Protected" for a check that failed, and the AI permission proposal can never grant
more than the rules allow.

## Known limitations

The feature pages have the full lists. The most important ones:

- **Guard mode is cooperation, not a wall.** A tool decides itself whether it runs its hooks. Scripts and programs the tool starts are not checked. While AgentWarden is not running, tools go on unchecked; for Claude Code you can choose to have risky steps blocked then, for the other tools you cannot ([guard.md](docs/features/guard.md#honest-limits)).
- Only Claude Code was tried with the real program in Guard mode. The other tools' connections come from their documentation and may be wrong in details.
- Hidden instructions and disguised commands are found by patterns. New wordings can slip through.
- On macOS nothing in the system ends a sandbox's programs when AgentWarden crashes or is killed: an agent can go on running, still held by its Seatbelt profile but unwatched. On Windows and Linux it ends with AgentWarden.
- File reads and single refusals are not visible without administrator rights; refusals show up in the agent's own output and exit codes.
- Revoking a folder takes effect for new file opens; handles the agent already holds stay valid until closed (terminate for a hard stop).
- The audit log's head checkpoint lives next to the log. Someone who can write AgentWarden's data folder while it is stopped and rewrites both files consistently is detected only by comparing with the fingerprints in the system's own log (written at start, periodically and at shutdown). AgentWarden does that at every start ([record-check.md](docs/features/record-check.md)), as far back as the system's log reaches and where this account may read it. Entries after the newest fingerprint are not covered, and a program running as you can fill the system's log until the older fingerprints are dropped.
- Windows: the loopback exemption (needed only for third-party agents that use a TCP proxy) applies to every 127.0.0.1 port. The dashboard API is token-protected and the per-sandbox proxy requires its own credential, but other local services on your machine become reachable from that sandbox.
- Windows: the sandbox has no DNS; the proxy resolves names. Whether Windows' DNS client service could be abused as a side channel from an AppContainer has not been evaluated.
- Windows: Node.js inside an AppContainer cannot create stdio pipes for child processes (libuv spins on access denied); the reference agent uses file handles instead. Third-party Node-based agents may hit this.
- Desktop apps are detected but cannot run in a sandbox. Guard mode covers some of them in part (Cursor, the Codex app).
- In a sandbox, command-line agents other than Claude Code get the same folder, network and AI-gateway protection, but no per-tool checks (they have no hook for it).
- Windows: Git Bash cannot start inside an AppContainer; Claude Code in the sandbox uses its PowerShell tool instead.
- MCP servers over HTTP/SSE are not supported yet; stdio servers are.
