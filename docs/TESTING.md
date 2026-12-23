# What is tested, and what is not

## Test numbers

Version {{VERSION}}, on GitHub's machines: **{{TESTS_WINDOWS}}** tests passed on Windows, **{{TESTS_LINUX}}** on Ubuntu 24.04 and
**{{TESTS_MAC}}** on macOS. None failed, and two are switched off on each system. Some of the Linux and macOS sandbox tests run twice
and are counted twice, and the macOS number includes one test that skipped itself
([see below](#what-ci-proves-and-what-not)).

The newest runs: [Windows and Ubuntu](https://github.com/Csabika-dev/agentwarden/actions/workflows/ci.yml),
[macOS](https://github.com/Csabika-dev/agentwarden/actions/workflows/macos.yml). Each run ends with a summary of its counts. GitHub often has no
free Mac. Such a run is marked as failed before its first step has started. It says nothing about the code, and it is started again.

## What CI proves, and what not

GitHub Actions builds everything and runs `cargo test --workspace` on Windows, Ubuntu 24.04 and macOS
([test.yml](../.github/workflows/test.yml), started by [ci.yml](../.github/workflows/ci.yml) for Windows and Ubuntu and by
[macos.yml](../.github/workflows/macos.yml) for macOS).

**It proves**, with real sandboxes on Ubuntu and macOS: a sandboxed shell cannot read outside its folders or write to a
read-only one. It has no network except AgentWarden's channel. It stops on pause and ends when told to. On Windows it
proves that granting and taking back real folder permissions works, and that a frozen Job Object stays frozen.

**It does not prove:**

- **Windows sandbox and Guard mode as a whole.** CI starts no AppContainer and no Claude Code. The [scripts below](#end-to-end-scripts)
  do; they are run by hand on one Windows 11 PC.
- **Real AI agents on Linux and macOS.** No CI test runs Claude Code or the built-in agent there; the sandboxed program is a shell.
- **Other systems.** One Ubuntu version and one macOS version, both GitHub's machines.
- **The Ubuntu fix.** CI's Ubuntu machine has the restriction on user namespaces switched off, so the
  AppArmor profile AgentWarden suggests is not tried there. Neither are the Linux memory and processor limits.
- **Two macOS details.** The login Keychain test is off, and finding a process that detached itself completely is
  skipped, because that machine cannot be asked which sandbox a process is in.
- **`setup.sh` on other computers.** On CI it builds, installs, runs a second time, stops and uninstalls on both systems;
  start at login and other Linux distributions are not tried there.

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
node tests/guard-check-e2e.mjs <folder with wardend.exe and warden-guard.exe>
```

What is sent, and what the check cannot show, is in [testlab.md](features/testlab.md#check-guard-mode). The messages are our own.
A good result says that these protections answer. It does not say that every other attack is stopped.

The time for one check is the median of repeated `git status` checks on one Windows 11 PC, from the start of
`warden-guard.exe` to its answer.

## Run the tests

On Windows the tests need the tools and the `rustup` line from [build from source](INSTALL.md#windows-build-from-source).

```bash
source env.sh                                  # Windows, in Git Bash: Rust and MinGW on PATH, short target folder
cargo test --workspace                         # the unit tests
node tests/all.mjs <folder with wardend.exe>   # the end-to-end tests, about 5 minutes
cargo run -p warden-platform --example smoke   # Windows: starts cmd.exe in a real AppContainer that tries to get out
```

## End-to-end scripts

`tests/all.mjs` runs them, several at a time, and prints one table. Each test gets a data folder, a home folder and ports of its own
and, where it needs one, its own service. Your AgentWarden, your AI tools and their settings are not touched. `--list` shows the
tests, `--only guard,mcp` picks some.

- The tests with the real Claude Code are skipped, and the table says so, when it is not installed.
- The tests with the real Codex, GitHub Copilot and Gemini CLI run when `AW_CODEX`, `AW_COPILOT` and `AW_GEMINI` give the path of
  the program. Otherwise they are skipped, and the table says so.
- The large Guard mode test needs a debug build of `warden-guard.exe` (`cargo build`). With a release build it is skipped too.
- Not part of it, because they need finished packages or builds of two versions: `package-check`, `upgrade-check`, `update-e2e`.

To run one script alone, see the lines at its top and its feature's page. The main ones:

| Test | Covers |
|---|---|
| `tests/guard-e2e.mjs` | Guard mode with the real Claude Code: keys, hidden instructions, Undo, the daemon stopped or silent, lockdown, automatic permissions, deletes, publish guard |
| `tests/codex-real-e2e.mjs`, `tests/copilot-real-e2e.mjs`, `tests/gemini-real-e2e.mjs` | Guard mode with the real Codex, GitHub Copilot and Gemini CLI. You give the path of the installed program; no account is needed |
| `tests/own-words-e2e.mjs` | Only the person's own words change what a task may do: the real Claude Code passes on its notes and a prompt the AI scheduled for itself |
| `tests/e2e-agents.mjs` | Real Claude Code in a sandbox: tool questions, no key, a command-line agent, and a hostile agent that turns its workspace into a link |
| `tests/guard-check-e2e.mjs`, `tests/stories-e2e.mjs` | The test lab's check of Guard mode through the real hook program; the attack stories in a real throwaway sandbox |
| `tests/mcp-e2e.mjs` | The sample tool server (with a poisoned tool): rules, questions, removed keys, keys never in the agent's reach, "no" when something fails |
| `tests/changes-e2e.mjs`, `tests/setup-e2e.mjs` | Undo with link tricks; task proposals, including a malicious AI answer |
| `tests/injection-e2e.mjs`, `tests/incident-e2e.mjs` | Warnings about hidden instructions in a sandbox; the incident report of a scripted agent |
| `tests/gateway-e2e.mjs` | The AI gateway with a pretend provider: a model newer than the price table, unknown feature names, server tools, a key in a conversation that goes on, the cost of cached text |
| `tests/lockdown-e2e.mjs`, `tests/decoy-e2e.mjs`, `tests/update-e2e.mjs` | Lockdown with running sandboxes, decoy keys, updates and going back to the old version |
| `tests/localai-e2e.mjs`, `tests/review-e2e.mjs` | Local AI and second opinion against the stand-in for Ollama |
| `tests/second-opinion-bench.mjs` | How good the second opinion is, with a real model in Ollama: does it stay quiet about steps you asked for, and warn about the others? |
| `tests/ui-pages-check.mjs` | Every page of Guard mode in headless Edge at two sizes, light and dark |
| `tests/docs-check.mjs` | Links, anchors and pictures of these documents |
| `tests/package-check.mjs`, `tests/upgrade-check.mjs` | The Windows download: nothing private in it, Windows Defender finds nothing in it, install from files marked as downloaded without Rust on the PATH, a sandbox, the demo, uninstall; installing a newer version over a running older one |
| `tests/setup-unix-check.mjs`, `tests/setup-unix-real.sh` | `setup.sh` with stand-ins, and for real: install, second run, stopping while an agent runs, uninstall |
