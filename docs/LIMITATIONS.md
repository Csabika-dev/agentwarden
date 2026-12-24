# Known limitations

A list of what AgentWarden cannot do, or was not shown to do. The feature pages have more detail for each part.

## Guard mode

- **It is cooperation, not a wall.** A tool decides itself whether it runs its hooks. Scripts and programs the tool starts are not
  checked, and a program running as you can switch Guard mode off ([guard.md](features/guard.md#honest-limits)). For work you do not
  trust, use a sandbox.
- **While AgentWarden is not running, tools go on unchecked.** For Claude Code you can choose to have risky steps blocked then; for
  the other tools you cannot.
- **A project can make Claude Code work without AgentWarden.** Its settings can switch all hooks off, and AgentWarden cannot prevent
  that. The light turns yellow and names the project. After a first start in a new folder it does so only when Claude Code has begun
  to write that session down, so the first steps may be over by then. Start options such as `--bare` and an organization's settings can
  do the same, and AgentWarden does not see them ([integrations.md](features/integrations.md#limits-honest)).
- **Not every AI tool was tried with the real program** ([which ones were](TESTING.md#tested-with-a-stand-in)). The connections of the
  others come from their documentation and may be wrong in details. What each tool leaves open is in
  [integrations.md](features/integrations.md#limits-honest).
- **It goes by patterns.** Hidden instructions, disguised commands and keys in a form it does not know can slip through. It also asks
  about some harmless steps.
- **Copies for Undo are a convenience, not a backup.** They cover what a command or an edit names, up to a limit in size and number,
  and old ones are removed ([deletes.md](features/deletes.md#limits-honest)).
- ChatGPT and ordinary Claude desktop chats have no hooks, so they cannot be checked.
- **On Linux and macOS only Claude Code was tried with the real program** ([linux.md](features/linux.md#guard-mode-on-linux),
  [macos.md](features/macos.md#guard-mode-on-macos)).
- An AI tool in a container, in WSL or on another computer does not reach AgentWarden, so it is not checked.

## Sandboxes

- **Single file reads and single refusals are not visible** without administrator rights. Refusals show up in the agent's own output
  and exit codes.
- The contents of HTTPS traffic are not looked at, by design: only site, port, bytes and time.
- An agent that rewrites 30 or more of your files within ten seconds with a tool that renames them, such as `sed -i`, is paused:
  ransomware looks the same. Resume it if you asked for that. An agent that writes over many files under their own names is not
  noticed, because `git checkout` does the same. Neither is one that deletes the single objects in a `.git` folder behind a made-up
  pack, because `git gc` deletes them behind a real one. What it changed can be [undone](features/changes.md).
- An agent can read the system's own folders, such as `C:\Windows`, `/usr` or `/etc`, because programs need them. Your own folders stay closed.
- A folder you take back is closed for new file opens. A file the agent already has open stays usable until it is closed; stop the
  agent for a hard end.
- **The spending limit rests on an estimate of how long a prompt is.** It is generous for ordinary text. A program that fills its
  prompts with random characters can spend more than the limit, but at most about twice what was left of it: the next request is
  refused. The smaller exceptions are listed in [gateway.md](features/gateway.md#limits-honest).
- Command-line agents other than Claude Code get the same folder, network and AI-gateway protection, but no checks per tool call: they
  have no hook for it.
- Desktop apps are detected but cannot run in a sandbox. Guard mode covers some of them in part (Cursor, the Codex app).
- Connected tool servers (MCP) over HTTP/SSE are not supported yet; those that run on this PC (stdio) are.

### Windows

- Some agents only know a TCP proxy. They need a one-time administrator step, the loopback exemption, which applies to every 127.0.0.1
  port. The dashboard needs its token and the sandbox's proxy its own password, but other local services on your PC become reachable
  from that sandbox.
- The sandbox has no DNS; the proxy looks names up. Whether Windows' DNS client service could be abused as a side channel from an
  AppContainer has not been evaluated.
- Node.js inside an AppContainer cannot create pipes for the programs it starts (it hangs on "access denied"). The built-in agent uses files
  instead. Other agents built on Node.js may hit this.
- Git Bash cannot start inside an AppContainer; Claude Code in the sandbox uses its PowerShell tool instead. PowerShell finds Windows' own
  modules there and those in `Program Files\WindowsPowerShell\Modules`, not those that other programs keep elsewhere.
- **On Windows Server, Claude Code and the built-in agent cannot run commands in a sandbox**: no program in a sandbox may open Windows'
  `NUL` device there, and both need it for every command. The commands fail, so nothing runs unchecked. Guard mode is not affected.
- Not tried on Windows 10. It was developed on one PC with Windows 11 Home. The end-to-end tests also pass on GitHub's Windows 11
  (Enterprise, on an ARM processor), but nobody has used the download there.

### Linux and macOS

[What is not the same as on Windows](PLATFORMS.md#what-is-not-the-same-as-on-windows) has every difference in one line. What matters
most for your safety:

- **AgentWarden does not start when you log in until you run `./setup.sh --autostart`.** On Windows the first setup turns that on.
  While it is not running, nothing your AI tools do is checked. After a crash it starts again by itself only with that switched on.
  Started that way it does not find Node.js from Homebrew, nodejs.org or nvm, so the built-in agent and the security test do not
  start; Guard mode does ([how to get them back](features/setup-unix.md#limits)).
- Tested on GitHub's Ubuntu 24.04 and macOS machines, not on anybody's own computer. The real Claude Code runs there, with a script in the
  place of the AI.
- **A network disk that stopped answering can stop every check.** AgentWarden looks at a file before a tool changes it. On such a
  disk (a storage box that went to sleep, a laptop that left the network) this can take minutes, and the other tools and the
  dashboard then wait too: Claude Code asks you about deletes and risky steps, the other tools are refused these, and harmless
  steps go on unchecked. Reconnect or unmount the disk, and start AgentWarden again if it does not come back
  (`./setup.sh --stop`, then `./setup.sh --open`). On Windows, network drives are left alone.
- **On macOS nothing in the system ends a sandbox's programs when AgentWarden crashes or is killed:** an agent can go on
  running, still held by its Seatbelt profile but unwatched. On Windows and Linux it ends with AgentWarden.
- On Linux and macOS the alert watcher looks at a sandbox's programs ten times a second. **What a command-line agent runs for less
  than a tenth of a second can end unseen, and is then not reported.** Claude Code's own commands are checked for suspicious ones
  in any case, because Claude Code reports each one before it runs (of a command longer than 4,000 characters, the start and the end).
- On Linux the AI key is stored in a file only you can read, not encrypted.
- Ubuntu 23.10 and later need a one-time fix by an administrator before a sandbox can start.

## The activity record

- The newest fingerprint of the record lies next to the record. Someone who can write AgentWarden's data folder while it is stopped and
  rewrites both consistently is noticed only by comparing with the fingerprints in the system's own log. AgentWarden does that at every
  start ([record-check.md](features/record-check.md)), as far back as the system's log reaches and where this account may read it.
- Entries after the newest fingerprint are not covered, and a program running as you can fill the system's log until the older
  fingerprints are dropped.
- Keys and passwords in an unusual form stay in the record as they were typed.
- The record is never shortened, and most entries have no limit: every line that a program in a sandbox prints, every file it changes,
  every connection that the rules allow and every tool call it reports is one. A program that does this without a pause makes the record
  grow by several megabytes a second. Only refused connections, names that lead nowhere and requests to the AI that cost nothing are summed up
  ([gateway.md](features/gateway.md)).

## The AI parts

- Claude's part was never tried with a real API key ([what stood in for it](TESTING.md#tested-with-a-stand-in)).
- A small local model can be wrong about anything. That is why it can only add caution, and why it is off until you turn it on.

## The programs

- The Windows programs are not code-signed, so Windows will probably warn before they start, and Smart App Control can block them.
- Automatic updates wait for a publisher key. Until then you update by hand.
- While AgentWarden is off, a program that takes its port, even one of another user, can catch the dashboard's old key and make an open
  dashboard or the tray icon show something false. The key opens nothing once AgentWarden runs again; only an automatic update will
  keep it ([guard.md](features/guard.md#how-it-works)).
- The Linux and macOS programs are not signed either. macOS may refuse to start programs from a file that a browser saved;
  [INSTALL.md](INSTALL.md#linux-and-macos) says what to do.
- No human security expert has reviewed the code ([reviews so far](SECURITY-REVIEW.md)).
