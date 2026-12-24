# What is tested, and what is not

## Test numbers

Version {{VERSION}}, on GitHub's machines: **{{TESTS_WINDOWS}}** tests passed on Windows, **{{TESTS_LINUX}}** on Ubuntu 24.04 and
**{{TESTS_MAC}}** on macOS. None failed. The few that a run counts as "ignored" are helpers that another test starts, and one that
prints questions for a person to read. Some of the Linux and macOS sandbox tests run twice and are counted twice, and the macOS number
includes one test that skipped itself ([see below](#what-ci-proves-and-what-not)).

The newest runs of the unit tests: [Windows and Ubuntu](https://github.com/Csabika-dev/agentwarden/actions/workflows/ci.yml),
[macOS](https://github.com/Csabika-dev/agentwarden/actions/workflows/macos.yml). Of the end-to-end tests:
[Windows 11](https://github.com/Csabika-dev/agentwarden/actions/workflows/e2e-windows.yml),
[Ubuntu](https://github.com/Csabika-dev/agentwarden/actions/workflows/e2e.yml),
[macOS](https://github.com/Csabika-dev/agentwarden/actions/workflows/e2e-macos.yml). Each run ends with a summary of its counts. GitHub
often has no free Mac. Such a run is marked as failed before its first step has started. It says nothing about the code, and it is
started again.

## What CI proves, and what not

GitHub Actions builds everything and runs three kinds of tests.

**The unit tests**, `cargo test --workspace`, run on Windows, Ubuntu 24.04 and macOS ([test.yml](../.github/workflows/test.yml), started
by [ci.yml](../.github/workflows/ci.yml) for Windows and Ubuntu and by [macos.yml](../.github/workflows/macos.yml) for macOS, on a
Mac with an Apple chip and one with an Intel chip). With real sandboxes on Ubuntu and macOS they prove: a sandboxed shell cannot read outside its folders or write to a read-only one. It has no
network except AgentWarden's channel. It stops on pause and ends when told to. On Windows they prove that granting and taking back
real folder permissions works, and that a frozen Job Object stays frozen.

**The [end-to-end tests](#end-to-end-scripts)** run on three systems. They start AgentWarden's own programs, the real Claude Code in Guard mode
and in a sandbox, the built-in agent and the dashboard in a browser. The AI models are [stand-ins](#tested-with-a-stand-in).

- **Windows 11** ([e2e-windows.yml](../.github/workflows/e2e-windows.yml)), for each release. GitHub's Windows 11 has an ARM processor. Windows
  runs our x64 programs there in its emulation. The real Codex, GitHub Copilot and Gemini CLI run in Guard mode too.
- **Ubuntu 24.04** ([e2e.yml](../.github/workflows/e2e.yml)), for each change.
- **macOS** ([e2e-macos.yml](../.github/workflows/e2e-macos.yml)), for each change, on a Mac with an Apple chip and one with an Intel chip.

The page of each run shows a table of all tests. These are skipped:

| Test | Not on | Why |
|---|---|---|
| `mcp`, `stories` | Ubuntu, macOS | Connected tools get a sandbox of their own on Windows only |
| `real-codex`, `real-copilot`, `real-gemini` | Ubuntu, macOS | The tests with these real programs are written for Windows so far |
| `setup-decoys` | Ubuntu, macOS | It tests the setup for Windows |
| `signout` | Ubuntu, macOS | It tests what Windows does at a sign-out |
| `setup-unix` | Windows | It tests the setup for Linux and macOS |
| `mac-key` | Ubuntu, Windows | It tests how the AI key is kept on a Mac |
| `record-load` | All three | It measures a release build, by hand |

**The downloads for Linux and macOS** are made by [packages.yml](../.github/workflows/packages.yml). Each one is installed on the machine that
made it, with Rust out of reach: it updates an older version, runs an agent in a sandbox that cannot read the person's file, and is
removed again. The Linux downloads are made on Ubuntu 22.04 and tried on Ubuntu 24.04 too, with the one-time fix that setup shows.
A download that fails is not published. (If GitHub has no free Mac with an Apple chip, an Intel Mac can make that download. It
cannot start the programs, so only the files are checked, and the download's `README-FIRST.txt` says so.)

**All this does not prove:**

- **Windows on other PCs.** On GitHub's Windows 11 the tests start a debug build, as an administrator, on an ARM processor. A release build,
  the finished download, an account without administrator rights and an Intel or AMD processor were tried by hand, on one PC with
  Windows 11. Windows 10, and what SmartScreen says about the download, were not tried.
- **Real AI models.** See [below](#tested-with-a-stand-in).
- **Other computers.** Ubuntu is the only Linux that was tried. GitHub's Macs have a part of macOS's own protection switched off
  (System Integrity Protection). Nobody has used AgentWarden on a Linux computer or a Mac of their own yet.
- **Windows of the system.** No test sees a notification, or what macOS asks in a window about a downloaded program.
- **A real sign-out or shutdown of Windows.** The test sends the messages of one to AgentWarden's tray only.
- **Linux limits.** Whether a sandbox is stopped at its memory and processor limits is not tried.
- **One macOS detail.** Finding a process that detached itself completely is skipped, because GitHub's Macs cannot be asked which
  sandbox a process is in.
- **Start at login** on Linux and macOS. These tests check only its files. `tests/login-check.mjs` was run by hand on GitHub's machines and
  it worked: on Ubuntu 22.04 and 24.04 a user logged in, out and in again; on a Mac with an Intel chip launchd was asked to load the login
  item, as it does at a log-in. AgentWarden ran after that and found Node.js, came back after a crash, stayed off after `--stop`, and left
  nothing behind when removed.
  No computer was restarted, nobody logged out of a Mac, and no desktop was involved.

## Tested with a stand-in

No Anthropic API key was used while AgentWarden was built. Where an AI or a server is involved, a script on the same PC
stands in for it. This is what that leaves open:

| Part | What answered in the tests | Never tried |
|---|---|---|
| Claude Code in Guard mode and in a sandbox (the real program) | A script that plays Claude's API (`tests/mock-anthropic.mjs`) and always asks for the same steps | How the real model words its commands |
| AI gateway: budget, removed keys, token | The same script | A real request to Anthropic |
| Claude's suggestions for a new sandbox | A script with a hostile answer on purpose (`tests/setup-mock-ai.mjs`) | Whether the real suggestions are good |
| Claude's explanation of alerts | Made-up answers in unit tests | The request itself: it was never sent |
| Local AI, reading the task | A stand-in for Ollama (`tests/mock-ollama.mjs`), and 12 requests to a real local model ([measured](features/localai.md#measured)) | Other models |
| Second opinion | The same stand-in; and the whole path with one real local model, 172 actions ([measured](features/second-opinion.md#measured)) | Other models |
| Automatic updates | A local server that answers like GitHub's downloads | An update from GitHub |
| Codex CLI (0.180.0), GitHub Copilot CLI (1.0.129) and Gemini CLI (0.74.1) in Guard mode, the real programs on Windows | A script that plays the AI model. Each test prints what does not work yet <!-- REAL-TOOLS --> | How the real models word their commands; Codex's desktop app; Copilot in VS Code |
| Cursor, Antigravity and Grok Build in Guard mode | Messages written from their documentation <!-- REAL-TOOLS --> | The real programs |

## Measured: the Guard mode check

The [README](../README.md#measured) quotes the check that is built into AgentWarden. To repeat it on your PC, click
**Test your protection** on the Protection page, then **Start the test**. It takes a few seconds. Nothing is carried out,
and no AI tool and no model is started. The numbers are for the Developer level with decoy keys off. A new install starts with
Casual, which allows more; Strict refuses more. Decoy keys are off until you turn them on.

As a script, in all three levels, with folders of its own:

```bash
node tests/guard-check-e2e.mjs <folder with wardend and warden-guard>
```

What is sent, and what the check cannot show, is in [testlab.md](features/testlab.md#check-guard-mode). The messages are our own.
A good result says that these protections answer. It does not say that every other attack is stopped.

The time for one check is the median of repeated `git status` checks on one Windows 11 PC, from the start of
`warden-guard.exe` to its answer.

## Run the tests

The tests need the tools from "build from source" ([Windows](INSTALL.md#windows-build-from-source),
[Linux and macOS](INSTALL.md#linux-and-macos-build-from-source)) and Node.js 22 or newer.

| Command | What it does |
|---|---|
| `source env.sh` | Windows only, in Git Bash, before the others: Rust and MinGW on the PATH, a short target folder |
| `cargo test --workspace` | The unit tests |
| `cargo build`, then `node tests/all.mjs <folder with wardend>` | The end-to-end tests, about 10 minutes. The folder is `target/debug`, or the one that `env.sh` names |
| `cargo run -p warden-platform --example smoke` | Windows: starts `cmd.exe` in a real AppContainer that tries to get out |

## End-to-end scripts

`tests/all.mjs` runs them, several at a time, and prints one table. Each test gets a data folder, a home folder and ports of its own
and, where it needs one, its own service. Your AgentWarden, your AI tools and their settings are not touched. `--list` shows the
tests, `--only guard,mcp` picks some, `--skip docs` leaves some out.

- The tests with the real Claude Code are skipped, and the table says so, when it is not installed.
- The tests with the real Codex, GitHub Copilot and Gemini CLI run when `AW_CODEX`, `AW_COPILOT` and `AW_GEMINI` give the path of
  the program. Otherwise they are skipped, and the table says so. Their versions are in `tests/ai-tools`, and
  [e2e-windows.yml](../.github/workflows/e2e-windows.yml) shows how to get them.
- The large Guard mode test needs a debug build of `warden-guard` (`cargo build`). With a release build it is skipped too.
- The test of the built-in agent (`built-in-agent`) needs the agent's npm package: run `npm ci` in the folder `agent` once. Without
  it the test is skipped, and the table says so. GitHub's machines install it.
- Not part of it, because they need finished packages or builds of two versions: `package-check`, `package-unix-check`,
  `upgrade-check`, `update-e2e`.

To run one script alone, see the lines at its top and its feature's page. The main ones:

| Test | Covers |
|---|---|
| `tests/guard-e2e.mjs` | Guard mode with the real Claude Code: keys, hidden instructions, Undo, the daemon stopped or silent, lockdown, automatic permissions, deletes, publish guard |
| `tests/codex-real-e2e.mjs`, `tests/copilot-real-e2e.mjs`, `tests/gemini-real-e2e.mjs` | Guard mode with the real Codex, GitHub Copilot and Gemini CLI. You give the path of the installed program; no account is needed |
| `tests/own-words-e2e.mjs` | Only the person's own words change what a task may do: the real Claude Code passes on its notes and a prompt the AI scheduled for itself |
| `tests/claude-first-run.mjs` | A first run of the real Claude Code in a sandbox with the default settings, with and without a project folder: it works, nothing is reported, and Undo works; a hidden script still pauses it |
| `tests/e2e-agents.mjs` | Real Claude Code in a sandbox: tool questions, no key, no project folder, a command-line agent, and a hostile agent that turns its workspace into a link |
| `tests/guard-check-e2e.mjs`, `tests/stories-e2e.mjs` | The test lab's check of Guard mode through the real hook program; the attack stories in a real throwaway sandbox |
| `tests/mcp-e2e.mjs` | The sample tool server (with a poisoned tool): rules, questions, removed keys, keys never in the agent's reach, "no" when something fails |
| `tests/changes-e2e.mjs`, `tests/setup-e2e.mjs` | Undo with link tricks; task proposals, including a malicious AI answer |
| `tests/injection-e2e.mjs`, `tests/incident-e2e.mjs` | Warnings about hidden instructions in a sandbox; the incident report of a scripted agent |
| `tests/gateway-e2e.mjs` | The AI gateway with a pretend provider: a model newer than the price table, unknown feature names, server tools, a key in a conversation that goes on, the cost of cached text |
| `tests/lockdown-e2e.mjs`, `tests/decoy-e2e.mjs`, `tests/update-e2e.mjs` | Lockdown with running sandboxes, decoy keys, updates and going back to the old version |
| `tests/signout-e2e.mjs` | Windows signs out, without a sign-out: the tray gets the messages that Windows sends then, and the activity record ends in order |
| `tests/localai-e2e.mjs`, `tests/review-e2e.mjs` | Local AI and second opinion against the stand-in for Ollama |
| `tests/second-opinion-bench.mjs` | How good the second opinion is, with a real model in Ollama: does it stay quiet about steps you asked for, and warn about the others? |
| `tests/ui-pages-check.mjs` | Every page of Guard mode in headless Edge at two sizes, light and dark |
| `tests/docs-check.mjs` | Links, anchors and pictures of these documents |
| `tests/site-check.mjs` | The page to try in the browser: every story, on a wide screen and a phone's. GitHub runs it on Ubuntu. On Windows it can also compare the page with the real program, answer by answer |
| `tests/package-check.mjs`, `tests/upgrade-check.mjs` | The Windows download: nothing private in it, Windows Defender finds nothing in it, install from files marked as downloaded without Rust on the PATH, a sandbox, the demo, uninstall; installing a newer version over a running older one |
| `tests/mac-key-e2e.mjs` | macOS: the AI key in a Keychain of its own, for the service only; what the page says when macOS does not let AgentWarden read it |
| `tests/setup-unix-check.mjs`, `tests/setup-unix-real.sh` | `setup.sh` with stand-ins, and for real: install, second run, stopping while an agent runs, uninstall |
| `tests/package-unix-check.mjs` | A download for Linux or macOS, without Rust on the PATH: nothing private in it, install, update, an agent in a sandbox, remove. With `--apple-chip`, on an Intel Mac: what can be checked about a download for Apple chips without starting it |
