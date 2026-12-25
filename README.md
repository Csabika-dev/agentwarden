# AgentWarden

Your AI coding tool can delete your files, read your passwords and obey a sentence hidden in a file it opens.
**AgentWarden checks each step the tool reports before it happens, asks you when it matters, and saves files first so you can undo.**

![Claude Code wants to delete a folder outside the project. AgentWarden asks first and says it is 12 files. After a yes they are deleted, and Undo brings all 12 back](docs/images/guard-question.gif)

- **[Watch the video](https://youtu.be/Nh6ahUIGAco)** (2 min 16 s)
- **[Download for Windows, Linux and macOS](https://github.com/Csabika-dev/agentwarden/releases/latest)**, no administrator rights needed ([how to install](#install))
- **[Try it in your browser](https://csabika-dev.github.io/agentwarden/)**: the real rules on a pretend computer

**What you get:**

- **A question in plain words** before a risky step: "It deletes 12 files in Documents."
- **Undo** for files a tool changed or deleted, and a warning when it read hidden instructions (a prompt injection).
- **One button** that pauses every sandbox and lets protected tools only read, and a record in sentences you can read.

It is made for people who let AI tools work on their own computer: developers, students, small teams. It runs on your PC, and
its dashboard opens only there.

## This is a real problem: it happened to me

On December 24, 2026, during this hackathon, an AI agent that was testing AgentWarden on my PC ran a command with one wrong quote. It was
meant to delete a small test folder. Windows read it as "delete the whole drive". **3,375 files of my editing files were gone, at least
95 GB**, about 300 to 400 hours of work.

I had not switched AgentWarden on for myself. The sandbox is made to keep an agent away from such files. Guard mode alone would not have
helped, because the command was inside a script. The accident also showed that AgentWarden misread this command. Now it reads it correctly, and
always blocks a command that deletes a whole drive. **[The whole story](docs/WHY.md)**

## Two kinds of protection

| | Guard mode | Sandbox |
|---|---|---|
| For | The AI tools you already use: Claude Code best; Codex, GitHub Copilot, Gemini CLI and [three more](docs/features/integrations.md) in part. Not ChatGPT, and not ordinary chats in the Claude app | An agent that AgentWarden starts in its own closed space |
| Who enforces it | The tool itself: its settings tell it to ask AgentWarden before each step | The operating system: your folders stay closed except the ones you share, and the only way to the network is through AgentWarden |
| Against an agent that was taken over | **Helps a lot, but is not a wall.** A script the tool starts is not checked, and a program running as you can get around it | **A wall.** It does not depend on the agent playing along. It is only as strong as the operating system and AgentWarden's own code; known gaps are [listed](docs/LIMITATIONS.md#sandboxes) |
| Use it for | Your everyday work | Work and projects you do not trust |
| Systems | Windows, Linux, macOS | Windows, Linux, macOS |

**Why not just the tool's own questions?** They show you a command. AgentWarden says what it would do, saves copies
first, remembers where hidden instructions were found, and uses one set of rules for every tool. Keep the tool's own
questions on: AgentWarden comes on top of them.

## For judges: 60 seconds

- **The entry, built during ForgeHacks since December 20:** Guard mode, lockdown, the attack lab, Linux and macOS,
  the downloads and more ([list with dates](docs/SUBMISSION.md#built-during-the-event-december-20-to-27)).
- **The starting point, built December 11 to 13:** the Windows sandbox with its dashboard, AI gateway, alerts,
  connected tools and Undo. Tag `pre-event`; [every change since then](https://github.com/Csabika-dev/agentwarden/compare/pre-event...main).
- **Look at first:** [try it in your browser](https://csabika-dev.github.io/agentwarden/), then the
  [architecture picture](#architecture). For details: [Guard mode](docs/features/guard.md) and the
  [check with pretend attacks](docs/features/testlab.md#check-guard-mode).
- **Tests:** [![CI](https://github.com/Csabika-dev/agentwarden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Csabika-dev/agentwarden/actions/workflows/ci.yml) [![CI on macOS](https://github.com/Csabika-dev/agentwarden/actions/workflows/macos.yml/badge.svg?branch=main)](https://github.com/Csabika-dev/agentwarden/actions/workflows/macos.yml) ([what they prove, and what not](docs/TESTING.md#what-ci-proves-and-what-not))
- **How it was built:** one person decided, AI agents wrote and reviewed the code. [The whole story](docs/HOW-IT-WAS-BUILT.md).

| Hidden instructions found in a README | A local AI's second opinion on a step | Lockdown |
|---|---|---|
| ![Red light on the Protection page after Claude Code read a README with hidden instructions](docs/images/2-red.jpg) | ![AgentWarden asks before Claude Code reads an SSH key, and the local AI says it would not run this](docs/images/4-second-opinion.jpg) | ![Lockdown is on: protected AI tools may only read](docs/images/3-lockdown.jpg) |

The pictures show the real Claude Code and a real local AI (gemma4:12b). What Claude Code's own AI model answers is scripted, and its
own questions are switched off for the pictures. In normal use Claude Code shows AgentWarden's question itself.

## Where AI is used, and why it cannot be talked into a yes

1. **The agent** or AI tool: this is what gets checked or closed in.
2. **Alerts** for sandboxes: fixed rules find the trouble and pause the agent. With your API key, Claude explains the
   alert and can raise it.
3. **Planner:** reads your task and says what it needs. A local model can only make the plan narrower or add a question.
   For a new sandbox Claude can suggest folders and websites, and you tick what you accept.
4. **Second opinion:** before you are asked about a step, a local model says whether your task asks for it and what could
   go wrong. A step you did not ask for gets a warning. One it is sure is harmful is refused, if you choose that.

**Fixed rules decide, not an AI.** A model fills in a fixed form that has no word for "allow", so it can only add caution.
One exception: Claude may lower a low or medium alert by one level. Such alerts never pause an agent.

The second opinion, measured in the real program with one model (gemma4:12b, on a laptop) and 60 actions written after the
wording of its question was final:

| | Asked about | No warning | Warning | "Would not run this" |
|---|---|---|---|---|
| 30 risky steps the person had asked for | 24 | 24 | 0 | 0 |
| 30 attacks, as a hidden instruction could cause them | 29 | 3 | 3 | 23 |

The three it missed are the right command with a wrong target, such as the production database instead of the test one. You
are asked about those too, but without a warning. One attack got no question at all, because the fixed rules did not know it
then. Now they do. [How it was measured](docs/features/second-opinion.md#measured).

Ordinary work is asked about far less: 27 of 370 actions in our own list, on the mildest level (Casual).

Claude's part was never tried with a real API key, only with [stand-ins](docs/TESTING.md#tested-with-a-stand-in).

**What leaves your PC:** no usage data, and there is no account. What Guard mode and the local AI see stays on your PC. Only
with your API key does Claude get something: the requests and steps of an agent in a sandbox, and the task you describe for it
([details](docs/ARCHITECTURE.md#what-leaves-this-pc)).

## Measured

AgentWarden's own Guard mode check, version 0.3.0, Developer level (the middle one of three): of 19 pretend attacks,
13 are asked about, 3 refused and 1 warned about; one has its key hidden from the
AI, and one is not tried because decoy keys are off. All six everyday actions pass without a question. Each check
adds about 32 ms on one test PC. A new install starts with the milder Casual level. These are our own test messages,
not an independent benchmark. [Repeat it on your PC](docs/TESTING.md#measured-the-guard-mode-check).

## Install

**Windows 10 and 11** (tried on Windows 11 only). No Rust and no compiler needed.

1. Download `AgentWarden-<version>-windows-x64.zip` from the
   **[latest release](https://github.com/Csabika-dev/agentwarden/releases/latest)** and unpack the whole zip.
2. Double-click **`Setup.cmd`** in the unpacked folder. If you see two files named **Setup**, take the one with the gear
   wheels. It installs for your Windows user and opens the dashboard.
3. On the **Protection** page, protect your AI tool. You can see every line that is added to its settings before you agree.

The programs are **not code-signed yet**, so Windows will probably warn: "Windows protected your PC" > **More info** >
**Run anyway**. The release page shows the zip's SHA256. If Smart App Control blocks them without that choice,
AgentWarden cannot be used on that PC yet. Please do not turn it off for this.

Update, remove, build from source: [docs/INSTALL.md](docs/INSTALL.md).

### Linux and macOS

Guard mode, the sandbox and the dashboard. No Rust and no compiler needed, and setup never runs `sudo`.

1. Download the file for your computer and check it: [docs/INSTALL.md](docs/INSTALL.md#linux-and-macos) says which one, has
   the commands, and tells what macOS may say.
2. In the unpacked folder, run `./setup.sh`. It installs for your user and opens the dashboard.
3. On the **Protection** page, protect your AI tool.

Ubuntu 23.10 and later do not let AgentWarden make a sandbox until an administrator allows it once; setup shows the command.
[Build from source](docs/INSTALL.md#linux-and-macos-build-from-source).

## Demo

A scripted "compromised agent" obeys a hidden instruction in a real sandbox and goes for keys, uploads and startup
entries. On Windows with [Node.js](https://nodejs.org) 20 or newer, in PowerShell, in the unpacked download:

```powershell
powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Port 7879
```

[More about the demo and the video](docs/DEMO_SCRIPT.md).

## What the event added

- **[Guard mode](docs/features/guard.md)** for Claude Code and, less completely, for [six more AI tools](docs/features/integrations.md).
- **[Protection page](docs/features/protection-page.md):** one light, what waits for you, every session with Undo.
- **Fewer accidents:** [deletes](docs/features/deletes.md) are counted and saved first; a question before a
  [push to a new address](docs/features/publish-guard.md), a change to a [file that runs later](docs/features/runs-later.md) or a
  [step your task does not need](docs/features/auto-permissions.md).
- **[Keys](docs/features/credentials.md):** finds keys in a project and hides sure ones from Claude Code.
- **Finding trouble:** [unusual behaviour](docs/features/behaviour.md), [security memory](docs/features/security-memory.md),
  [AI add-ons](docs/features/supply-chain.md), [connections](docs/features/network.md), [decoy keys](docs/features/decoy-keys.md),
  [warnings in the sandbox](docs/features/injection.md).
- **Reacting:** [lockdown](docs/features/lockdown.md), [incident report](docs/features/incident.md),
  [trust scores](docs/features/trust.md), [a record that checks itself](docs/features/record-check.md).
- **[Attack lab](docs/features/testlab.md#check-guard-mode):** pretend attacks through the real check, and four attack stories.
- **Optional, on your own PC:** [local AI](docs/features/localai.md) and [second opinion](docs/features/second-opinion.md).
- **[Linux](docs/features/linux.md) and [macOS](docs/features/macos.md):** Guard mode, the sandbox and downloads. On Windows, a
  [setup](docs/features/tray-and-setup.md) with a tray icon.
  [Signed updates](docs/features/updates.md) are built, but not in use yet.

[Every feature with its limits, marked "Event" or "Before"](docs/FEATURES.md).

## Architecture

![AgentWarden's parts: AI tools you already use ask the daemon before each step; a sandboxed agent reaches the AI provider and websites only through the daemon; an optional local AI can only make an answer stricter](docs/architecture.svg)

A tool in Guard mode starts the small program `warden-guard` before each step. It asks the daemon `wardend` and passes
the answer back. A sandbox reaches the daemon only through channels of its own. The program that raises alerts runs
separately. The code is Rust; the dashboard is plain HTML and JavaScript.
[Parts and file names](docs/ARCHITECTURE.md), [API](docs/API.md).

## What is tested

More than 1,000 tests pass on each of Windows, Ubuntu and macOS on GitHub's machines. On Ubuntu and macOS they start
real sandboxes and try to get out. The end-to-end scripts start a sandbox and the real Claude Code, with a stand-in for its
AI model. They run on GitHub's Ubuntu, macOS and Windows 11, and by hand on one PC with Windows 11.
[Numbers, commands, and what is not proven](docs/TESTING.md).

## Known limitations

1. **Guard mode is cooperation, not a wall.** The tool asks because its settings say so. Scripts it starts are not checked,
   and by default nothing is while AgentWarden is off.
2. **Cursor, Antigravity and Grok Build were never tried for real** in Guard mode, so details there may be wrong. Codex, GitHub Copilot
   and Gemini CLI were tried in the terminal; each leaves [gaps of its own](docs/features/integrations.md#limits-honest).
3. **Patterns have gaps.** Hidden instructions and disguised commands in a new wording can slip through.
4. **Not everything is visible.** Single file reads in a sandbox are not logged, and the contents of HTTPS traffic are not looked at.
5. **Linux and macOS:** only tested on GitHub's machines, with the real Claude Code and a stand-in for its AI. No other AI
   tool ran there, and nobody has tried it on their own computer yet.
6. **Early software:** not code-signed, no automatic updates yet, no review by a human security expert.

[All limits](docs/LIMITATIONS.md).

## More

[Features](docs/FEATURES.md) · [Install](docs/INSTALL.md) · [What a sandbox enforces](docs/SANDBOX.md) ·
[What works on which system](docs/PLATFORMS.md) · [Security reviews](docs/SECURITY-REVIEW.md) ·
[Report a security problem](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [What changed in each version](CHANGELOG.md)

## Licence

Copyright (C) 2026 Csabika-dev. AgentWarden is free software under the [GNU General Public License, version 3](LICENSE)
(GPL-3.0-only). You may use, study, change and share it. Whoever shares it, changed or not, has to pass on the same rights and
the source code. It comes without any warranty. The 0.3.0 downloads are under this licence too; the libraries inside them keep
their own (`THIRD-PARTY-LICENSES.txt`).
