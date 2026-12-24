# What was built when

AgentWarden is my entry for ForgeHacks, December 2026, in the track AI + Cybersecurity. **The entry is the work under "Built during the
event".** The second list is my starting point, which I built the weekend before. I told the organisers this before the event.

- Every change since the event started: [compare `pre-event` with `main`](https://github.com/Csabika-dev/agentwarden/compare/pre-event...main)
- The code as it was before: [tag `pre-event`](https://github.com/Csabika-dev/agentwarden/tree/pre-event)
- Video: <https://youtu.be/Eo_7oKUtc90>
- The project text: [DEVPOST.md](DEVPOST.md). The way it was made: [HOW-IT-WAS-BUILT.md](HOW-IT-WAS-BUILT.md)

## Built during the event (December 20 to 27)

The dates are those of the commits. Each link goes to a page that also lists the limits.

**Guard mode, for the AI tools you already use**

- [Guard mode](features/guard.md): a protected tool asks AgentWarden before each step. AgentWarden allows it, asks you or blocks it, saves
  copies of files for Undo, and looks for hidden instructions in what the tool reads. (Dec 20)
- [Connections to seven tools](features/integrations.md): Claude Code, Codex, GitHub Copilot and Gemini CLI, tried with the real
  programs (the last three in the last round, below), and Cursor, Antigravity and Grok Build, built from their documentation. With a
  [safety skill](features/safety-skill.md), a short text of careful habits for the AI. (Dec 20)
- [Protection page](features/protection-page.md): one light, one sentence, what needs a decision, each session with Undo. (Dec 20 and 21)
- [Automatic permissions](features/auto-permissions.md): your request decides which kinds of steps the task needs; a step outside
  that plan asks first. (Dec 21)
- [Publish guard](features/publish-guard.md): a question before code goes to a new address, a push is forced or something is
  published. (Dec 21)
- [Deletes](features/deletes.md): counts and saves the files a delete command names, and says so when it cannot save them all. (Dec 21)
- [Files that run later](features/runs-later.md): asks before a tool changes a file that runs by itself later, such as a git hook. (Dec 21)
- [Keys and passwords](features/credentials.md): finds keys in plain text in a project, lists which AI tool got which one, and hides the
  ones it is sure about from Claude Code. (Dec 21)

**Finding trouble**

- [Unusual behaviour](features/behaviour.md): learns what a tool normally does in a project and asks about the rest. (Dec 20)
- [Security memory](features/security-memory.md): warns the next AI tool where hidden instructions were found. (Dec 20)
- [Supply chain check](features/supply-chain.md): reads the add-ons your AI tools load and names the risky ones. (Dec 20)
- [Network view](features/network.md): which sites each tool contacted, and a question before an unusual address. (Dec 20)
- [Decoy keys](features/decoy-keys.md): fake keys that pause a sandbox when one shows up where AgentWarden can see it. (Dec 21)
- [Warnings about hidden instructions](features/injection.md) for Claude Code in a sandbox. (Dec 20)
- [Local AI](features/localai.md) and [second opinion](features/second-opinion.md): optional, with a model on your own PC. They can only
  make the checks stricter. (Dec 20)

**Reacting and understanding**

- [Lockdown](features/lockdown.md): one click pauses every sandbox and lets protected tools only read. (Dec 20)
- [Incident report](features/incident.md): what happened and what to do now, for someone who is not technical. (Dec 20)
- [Trust scores](features/trust.md): 0 to 100, with the reasons. (Dec 20)
- [The record checks itself](features/record-check.md) against fingerprints in the system's own log, and `warden-verify` checks an
  exported record without AgentWarden. (Dec 21)
- [Attack lab](features/testlab.md#check-guard-mode): pretend attacks through the real hook program, and four attack stories with a
  scripted agent that obeys the trap. (Dec 21)

**Install, and other systems**

- [Tray icon and one-click setup](features/tray-and-setup.md) on Windows. (Dec 20 and 21)
- [Automatic updates](features/updates.md): signed, and back to the old version when the new one does not start. Not in use yet, because
  there is no publisher key. (Dec 20)
- [Linux sandbox](features/linux.md) and [macOS sandbox](features/macos.md), both without administrator rights, except for one step on
  newer Ubuntu. (Dec 21)
- Guard mode on [Linux](features/linux.md) and [macOS](features/macos.md), tried with the real Claude Code. (Dec 23)
- [`setup.sh`](features/setup-unix.md) for Linux and macOS: build, install, update, remove. (Dec 21)
- [Tests on Windows, Ubuntu and macOS](TESTING.md#what-ci-proves-and-what-not) with GitHub Actions. (Dec 21)
- [A Windows download](features/tray-and-setup.md#the-download), so that Rust and a compiler are not needed. (Dec 22)
- [Downloads for Linux and macOS](INSTALL.md#linux-and-macos), built on GitHub's machines. Each one is installed, updated and
  removed there, without Rust, before it is published. (Dec 23)
- The [video](https://youtu.be/Eo_7oKUtc90), made by [one command](DEMO_SCRIPT.md#make-the-whole-video-in-one-command). (Dec 22)
- Version 0.2.1: Undo appears as soon as a delete has finished. (Dec 22 and 23)

<!-- POLISH-ROUND: check against what was really merged -->
**The last round (Dec 23 and 24)**

An audit of the finished product, and checks of what was repaired after it ([how it was done](HOW-IT-WAS-BUILT.md#the-audit-on-december-23)), led to
these changes:

- **Several ways past the check are closed** ([the list](../CHANGELOG.md)): half an emoji in a message, settings that cannot be read, and
  a strange program on AgentWarden's port. AgentWarden now has to prove who it is before the helper program tells it anything. A project
  can still switch the checks off, but now the light turns yellow and names it.
- **Rules:** keys and files behind a shell variable are found. Ordinary work causes less than a third of the questions it did before,
  and the list of everyday and risky actions is now a test (`tests/guard-day.mjs`).
- **Packages:** a name that only looks like a well-known package is always asked about. Well-known packages are not.
- **Only your own words** widen what a task may do. Notes and prompts that the AI tool writes to itself no longer count.
- **Questions** say the action first and the reasons below. The buttons do nothing for the first 0.7 seconds.
- **Undo:** when AgentWarden cannot save the files, it asks before a delete. All copies together are limited to 2 GB.
- **Off is not silent:** AgentWarden starts with Windows, puts missing hook files back, and Claude Code says when AgentWarden is not
  running.
- **The record:** checking it no longer holds up a question. A damaged sandbox file is kept and reported.
- **The spending limit of a sandbox** (the gateway is from before the event): text that calls itself a picture no longer gets past it,
  and a conversation with fallback models, summaries or a PDF gets much further with the same budget.
- **Second opinion:** the local AI first says whether you asked for this step, and warns only when you did not.
- **Connections** show the name of a site first, with the address beside it.
- **The dashboard:** one header message instead of five, decisions right under the light, one page for the local AI, and shorter pages.
  Better contrast, and better use by keyboard and screen reader.
- **STOP ALL AGENTS** also offers a lockdown when AI tools are protected.
- **Claude Code in a sandbox** gets through a first task on all three systems. Its own start, `npm`, `git` and `make` no longer look like
  an attack to the alert watcher.
- **[Try it in your browser](https://csabika-dev.github.io/agentwarden/):** the real rules on a pretend computer. <!-- TRY-LINK -->
- **Real programs:** Guard mode was tried with the real Codex, GitHub Copilot and Gemini CLI, with a script in the place of their AI.
- **Tests:** one command for all end-to-end tests, which run on Ubuntu and on both kinds of Mac, and an upgrade test.

What changed in each version: [CHANGELOG.md](../CHANGELOG.md).
<!-- /POLISH-ROUND -->

## Built before the event (December 11 to 13)

- **Windows sandbox:** no network and no access to your files, except the folders you choose; limits for memory, processor and programs.
- **What the agent does, live:** programs with their command lines, changed files and terminal output. Single file reads are not visible.
- **One way out, through a checkpoint:** lists of allowed and blocked websites, or a question for each new one.
- **[AI gateway](features/gateway.md):** keeps your AI key, sets a spending limit, and removes the secrets it recognises.
- **Alerts:** a separate program finds trouble with fixed rules and can pause or stop the agent. Claude can explain an alert.
- **Activity record:** each entry is chained to the one before, so a later change shows.
- **Sentences a person can read** for each entry, and a readable report of a whole run.
- **Emergency controls:** pause, stop, cut the network, take back permissions, snapshots, STOP ALL AGENTS.
- **Dashboard** on this PC only, behind a token, with a table that says what works here and what does not.
- **[Claude Code in a sandbox](features/agents.md):** every tool call is checked first, with rules per tool and command.
- **[Connected tools (MCP)](features/mcp.md):** each server in a sandbox of its own, with rules per tool.
- **[Changes and Undo](features/changes.md)** in the folders of a sandbox.
- **[Security test](features/testlab.md):** up to 17 imitation attacks against a hidden copy of a sandbox.
- **[Easy setup](features/setup.md):** describe a task and tick the permissions it needs.
- **[Two security reviews](SECURITY-REVIEW.md)** by AI agents, with 53 and 56 confirmed findings, all fixed.
