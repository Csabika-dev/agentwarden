# What a sandbox enforces

A sandbox is a closed space for one agent. AgentWarden starts the agent in it, and the operating system keeps the
agent inside. Start one with **Run an agent in a sandbox** in the dashboard: choose the agent, describe the task, and tick
the folders and websites it may use ([easy setup](features/setup.md)).

You can run Claude Code, the built-in agent (Claude, with your API key), any command-line agent, or any other program.
AgentWarden looks for the AI programs on your PC and says which of them can run in a sandbox. Desktop apps cannot.

The mechanisms named here are those of Windows. [linux.md](features/linux.md) and [macos.md](features/macos.md) describe
their counterparts, and [PLATFORMS.md](PLATFORMS.md) shows what works where.

| You decide | How it is enforced |
|---|---|
| Which folders the agent can read or change | Windows file permissions for the sandbox's own identity (an AppContainer). Your other folders are refused **by Windows**, not by the agent's goodwill. Its own workspace is the only folder it can change by default. System folders such as `C:\Windows` can be read, because programs need them. |
| Which websites it can reach | The sandbox has no network at all. Its only way out is AgentWarden's proxy, with an allow list, a block list and **ask me**, which holds the connection until you answer. This PC's own addresses are always blocked, home-network addresses unless you allow them. |
| Which AI models, how many tokens, how much money | The AI gateway. The sandbox holds a throwaway token; the real key is stored encrypted (Windows DPAPI). Tools that would run on the AI provider's side are refused, because they could carry data out ([gateway.md](features/gateway.md)). |
| How much memory, processor time and how many programs | The limits of a Windows Job Object. |
| What Claude Code's tools may do | A hook inside the sandbox asks before every tool call. A sandbox that was stopped, or whose permissions were taken back, gets "no" to everything ([agents.md](features/agents.md)). |
| Which connected tools (MCP) it may call | Each tool server has its own sandbox; AgentWarden passes the calls on and checks them ([mcp.md](features/mcp.md)). |
| What happens on an alert | See [Alerts](#alerts). |
| When it ends | Pause, resume, stop, cut the network (open connections too), take back all permissions, save and restore the workspace, export the records, stop all. |

## What you can see

What the agent does, live:

- every program it starts and ends, with the full command line and the exit code;
- every file it creates, changes, renames or deletes in the folders it can use, with sensitive files marked;
- its terminal output, and its use of processor, memory and programs;
- every name look-up and connection, with the number of bytes;
- every AI request, with tokens and cost for each model.

**What you cannot see:** single file reads, because that needs administrator rights. A read outside the shared folders is
refused, and the refusal shows up only in the agent's own output and exit codes. The contents of HTTPS traffic are not
looked at, by design.

## Alerts

A separate program, the alert watcher (`warden-analyzer`), reads the activity record while the agent works. The agent
cannot touch it. **Fixed rules** notice, for example, when a key file is opened, a PowerShell command is encoded or a program
is set to start with Windows. (Claude Code encodes a script of its own, too; the watcher reads it and knows it.) They
also notice contact with a site often used for leaks, and many refused attempts in a row.
Each alert links to the records it is based on.

You choose what an alert may do: only warn; pause the agent on a high or critical alert (the default); or pause it on a high
alert and stop it on a critical one.

With your API key, **Claude** then explains the alert in plain words: what happened, why it matters, what to do. It works
on text that an attacker may have written, so its power is limited:

- The fixed rules act first. Claude is asked afterwards.
- Claude can raise an alert. From time to time it also looks at the record by itself, and what it finds can pause or stop the
  agent in the same way.
- It cannot lower a high or critical alert, which are the ones that pause or stop an agent. It can lower a low or medium
  one by one level.

Without a key you get the fixed rules' own explanation.

## The activity record

Every record has a sentence a person can read next to the exact technical data, for example:

- "The agent started Command Prompt to check which user account it is running as; then read the file …\.ssh\id_rsa (an SSH private key, used to log in to servers)."
- "Blocked the agent from connecting to pastebin.com: it is on your block list. This site is often used to leak stolen data."
- "The agent tried to send secrets to the AI model. AgentWarden removed them before anything left this computer."

Encoded PowerShell commands are decoded, so you see what they really say. You can search the record, filter it by
sandbox, kind and severity, and export it. **Readable report** downloads the whole story as text.

When an agent does the same thing again and again, those entries of the same five minutes share one row. It says how often
and opens to show each of them. What was blocked, asked about or noticed, and what you did yourself, always has a row of its
own. The record and its export are not changed by this.

Each record holds the fingerprint (hash) of the one before it, so an entry that is changed or removed later breaks the
chain. The sentences are not stored; they are worked out when you read them. How AgentWarden checks the record against the
system's own log, and what that cannot show, is in [record-check.md](features/record-check.md).
