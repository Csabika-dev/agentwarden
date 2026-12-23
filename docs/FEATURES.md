# Features

Every feature has a page of its own, with a list of what it does not cover.

**Built: "Event" = built December 20 to 27, 2026. "Before" = built December 11 to 13, not part of the hackathon entry.**
The dates are in [What was built when](SUBMISSION.md).

## Guard mode: the AI tools you already use

| Feature | What it does | Built | Details |
|---|---|---|---|
| **Guard mode** | Checks every step a protected tool reports before it happens: allow, ask you, or block. Most everyday work passes without a question; keys, big deletes, system changes, uploads and disguised commands do not. Levels: Casual, Developer, Strict, Custom. | Event | [guard.md](features/guard.md) |
| **Protection page** | The start page: one light and one sentence that say whether all is well, what waits for you, and what each session did, with Undo. | Event | [protection-page.md](features/protection-page.md) |
| **Tools it can check** | Claude Code best. Codex, GitHub Copilot, Gemini CLI, Cursor, Antigravity and Grok Build only in part ([which ones were tried with the real program](TESTING.md#tested-with-a-stand-in)). ChatGPT and ordinary Claude desktop chats have no hooks, so they cannot be checked. | Event | [integrations.md](features/integrations.md) |
| **Automatic permissions** | Works out from your request what kinds of steps the task needs. A step it recognises as outside that plan asks first (Strict: is refused). The plan never allows more than your level. | Event | [auto-permissions.md](features/auto-permissions.md) |
| **Publish guard** | Asks once before code goes to a new address, a push is forced, something becomes public, a package is published, or something outside this PC is deleted, and names the destination. Also for Claude Code in a sandbox. It does not see what a script does by itself. | Event | [publish-guard.md](features/publish-guard.md) |
| **Deletes** | Says how many files a delete command names, how big and where, and saves them first so Undo can bring them back. When it cannot save them all, it asks and says so. Deletes inside a script are not seen. | Event | [deletes.md](features/deletes.md) |
| **Keys and passwords** | Finds keys lying in plain text in a project. Lists which AI tool got which key back, so you can replace it. In Claude Code, hides the ones it is sure about before the AI reads them. It knows the usual formats only. | Event | [credentials.md](features/credentials.md) |
| **Files that run later** | Asks before a tool changes a file that some program runs by itself later, such as a git hook, an editor task or a shell profile, and says when it runs. Others, such as a new `postinstall` script in `package.json`, go on a "Runs later" list with a button to put them back; that list is there for sandboxes too. It goes by file name: files outside its list, and files a script writes by itself in Guard mode, are not recognised. | Event | [runs-later.md](features/runs-later.md) |
| **Unusual behaviour** | Learns what a tool normally does in each project (5 clean sessions on 2 days) and asks when it does something else. Learning never makes it ask less than the fixed rules do. | Event | [behaviour.md](features/behaviour.md) |
| **Security memory** | Remembers where hidden instructions were found, and warns the next AI tool that works there, whichever tool it is. It only warns and asks; it never blocks. | Event | [security-memory.md](features/security-memory.md) |
| **AI add-ons (supply chain check)** | Reads the add-ons your AI tools load (connected tools, skills, hooks, rules files) and points out what looks risky, such as a hook that downloads and runs code. It only reads; it knows no list of vulnerable versions. | Event | [supply-chain.md](features/supply-chain.md) |
| **Safety skill** | A short text that teaches the AI tool careful habits. Advice, not a check. | Event | [safety-skill.md](features/safety-skill.md) |
| **Guard mode check** | Sends pretend attacks through Guard mode's real helper program and shows which were refused, asked about or let through. No AI tool and no model is started. | Event | [testlab.md](features/testlab.md#check-guard-mode) |

## Agents in a sandbox

| Feature | What it does | Built | Details |
|---|---|---|---|
| **Windows sandbox** | Runs an agent in a closed space that Windows enforces: of your folders only the ones you share, no network of its own, limits on memory, processor and programs. | Before | [SANDBOX.md](SANDBOX.md) |
| **Linux sandbox** | Namespaces, a private file tree, seccomp and Landlock, without root. | Event | [linux.md](features/linux.md) |
| **macOS sandbox** | A Seatbelt profile for each sandbox, without administrator rights. | Event | [macos.md](features/macos.md) |
| **Network checkpoint** | The one way out: an allow list, a block list, or a question to you. Every connection is logged. | Before | [SANDBOX.md](SANDBOX.md) |
| **AI gateway and budget** | The agent never gets your AI key. Keys and passwords it recognises are removed from AI requests. The highest estimated cost of each request is set aside before it is sent, so your spending limit holds. With a very unusual prompt, the requests that are on their way at that moment can go over it. | Before | [gateway.md](features/gateway.md) |
| **Alerts** | A separate program watches the sandboxes with fixed rules and can warn, pause the agent or stop it. With your API key, Claude explains the alert. | Before | [SANDBOX.md](SANDBOX.md#alerts) |
| **Claude Code in a sandbox** | Runs Claude Code, or any command-line agent, with only its project folder writable. Every tool call of Claude Code is allowed, blocked or held for your answer first; other agents have no hook for that. | Before | [agents.md](features/agents.md) |
| **Easy setup** | You describe the task; AgentWarden proposes the folders, websites and tools it needs, each with a reason and a checkbox. Also levels, and a low-impact mode for gaming (at most 15% of the processor). | Before | [setup.md](features/setup.md) |
| **Connected tools (MCP gateway)** | Each connected tool server (MCP) runs in a sandbox of its own. Every call is checked against your rules; answers are cleaned of keys and searched for hidden instructions. Only servers that run on this PC (stdio), and only on Windows. | Before | [mcp.md](features/mcp.md) |
| **Changes and Undo** | Saves the folders the agent may change before each run, lists every file it created, changed or deleted, and puts back one file or everything. | Before | [changes.md](features/changes.md) |
| **Warnings about hidden instructions** | When a file, page or output looks like orders to the AI, Claude Code is told to treat the text as data. An alert can pause the sandbox. It works by patterns, so a clever text can get past it. | Event | [injection.md](features/injection.md) |
| **Sandbox test** | Runs up to 17 harmless imitation attacks in a hidden copy of your sandbox and reports which protections held. | Before | [testlab.md](features/testlab.md#what-is-tested) |
| **Attack stories** | Four stories show what happens when an agent obeys a trap. The agent there is a script, so whether a real AI would have resisted is not measured. Windows only. | Event | [testlab.md](features/testlab.md#attack-stories) |

## For both: see what happened, and stop it

| Feature | What it does | Built | Details |
|---|---|---|---|
| **Activity record** | What AgentWarden saw, each entry with a sentence a person can read next to the exact technical data. An entry that is changed or removed later breaks the chain. | Before | [SANDBOX.md](SANDBOX.md#the-activity-record) |
| **The record checks itself** | At every start, compares the activity record with fingerprints in the system's own log and shows a red light when they do not match. `warden-verify` checks an exported record without AgentWarden. It shows that the record matches what was written down, not that it is complete, and it reaches back only as far as the system's log does. | Event | [record-check.md](features/record-check.md) |
| **Lockdown** | One click pauses every sandbox, cuts its network and AI access, and refuses everything but reading to protected AI tools, until you end it. A command that a protected tool already started goes on running. | Event | [lockdown.md](features/lockdown.md) |
| **Incident report** | One page for people who are not technical: what happened, what was blocked, what was not, what to do now. It can only show what AgentWarden recorded. | Event | [incident.md](features/incident.md) |
| **Decoy keys** | Fake keys where a thief would look. When one shows up in something AgentWarden can see, the sandbox is paused. Always on in new sandboxes; for the AI tools you already use, off until you turn it on. Silence proves nothing. | Event | [decoy-keys.md](features/decoy-keys.md) |
| **Trust scores** | A number from 0 to 100 with reasons for each AI tool, session, sandbox and connected tool. A low score makes Guard mode ask more; a high one never makes it ask less. | Event | [trust.md](features/trust.md) |
| **Connections (network view)** | Which sites each agent contacted. Complete for a sandbox. For AI tools outside one it only shows connections it happened to see, and filters nothing. But it asks before a tool goes to an address it has no everyday reason to contact. | Event | [network.md](features/network.md) |

## Optional: an AI on your own PC looks too (with Ollama)

Both are off until you turn them on, use a model you already have in [Ollama](https://ollama.com), and can only make
Guard mode stricter. A small local model can be wrong. On Linux and macOS both ran with a stand-in for Ollama only.

| Feature | What it does | Built | Details |
|---|---|---|---|
| **Local AI** | Reads the task you gave your AI tool and works out what it normally needs. A risky step that does not fit is asked about. | Event | [localai.md](features/localai.md) |
| **Second opinion** | Looks at a risky action before you are asked and adds its worry to the question. If you choose so, it also refuses what it is sure is harmful. | Event | [second-opinion.md](features/second-opinion.md) |

## Install and update

| Feature | What it does | Built | Details |
|---|---|---|---|
| **Windows download, setup and tray icon** | Install, repair and remove without Rust. The icon next to the clock shows how protection is doing and can pause it or start lockdown. | Event | [tray-and-setup.md](features/tray-and-setup.md) |
| **Downloads and setup on Linux and macOS** | `setup.sh` installs the download, or builds from the source code first. It also starts, updates and removes AgentWarden for your user. | Event | [setup-unix.md](features/setup-unix.md) |
| **Automatic updates** | Signed updates that go back to the old version when the new one does not start. **Built, but not in use yet:** no publisher key is set, so today you [update by hand](INSTALL.md#update-repair-remove). | Event | [updates.md](features/updates.md) |
| **Try it in your browser** | [A web page](https://csabika-dev.github.io/agentwarden/) where Guard mode's real rules, compiled for the browser, judge what you type. The computer and the AI there are pretend. <!-- TRY-LINK --> | Event | |
