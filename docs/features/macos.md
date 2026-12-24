# AgentWarden on macOS

You get [Guard mode](#guard-mode-on-macos), the [sandbox](#the-sandbox), the dashboard and the alerts. What is missing
is [near the end](#not-on-macos-in-this-build). Install it with [`setup.sh`](setup-unix.md). Nothing needs administrator
rights, and everything is per user.

Status: **works on GitHub's Macs**, where the tests run. The real Claude Code runs in them, in Guard mode and in a
sandbox, with a script in the place of the AI. Nobody has tried AgentWarden on their own Mac yet. One sandbox test does
not count there: the one that finds a process which detached itself completely is skipped, because GitHub's Mac cannot be
asked which sandbox a process is in. The saved AI key was tried with a Keychain made for the test, not with a person's.

## Guard mode on macOS

[Guard mode](guard.md) checks the AI tools you already use: before each step it allows it, asks you or refuses it.
The rules, the pages and the [limits](guard.md#honest-limits) are the same as on Windows. This was shown on a Mac with an
Intel chip and macOS 15:

| What | Shown by |
|---|---|
| The **real Claude Code** (2.1.337) is checked before and after each step. Keys are not read, hidden instructions are noticed, changed and deleted files come back with Undo, a lockdown holds | `tests/guard-e2e.mjs` |
| While AgentWarden is stopped, Claude Code goes on without the check, or has risky steps refused if you chose that | the same test |
| 19 pretend attacks and 6 everyday steps get the right answers, in the message formats of Claude Code, Codex, Copilot, Gemini CLI, Cursor and Grok | `tests/guard-check-e2e.mjs` |
| **Protect** and **Remove protection** give every settings file back byte for byte | `tests/integrations-e2e.mjs` |
| `setup.sh --uninstall` gives a protected Claude Code its settings back byte for byte, also while AgentWarden is stopped | `tests/setup-unix-real.sh` |
| The command in a tool's settings starts the check through sh, bash and zsh, from folders with spaces, quotes, `$` or `ü` in their names | `integrations/hooktest/unix.rs` |
| Decoy keys, lockdown, the second opinion and the incident report work | `tests/{decoy,lockdown,review,incident}-e2e.mjs` |
| One check takes about 20 ms, most of it to start a program at all | `tests/guard-e2e.mjs`: 18.7 ms, the median of 200 |

All of this passed on a Mac with an **Apple chip** (macOS 26) too. The time of one check was not looked at there.

**No other AI tool was run on a Mac.** Codex, Copilot CLI and Gemini CLI were tried with the real programs on Windows
only, and the page says so for each tool. What is written into their settings on macOS follows their source code and
documentation ([integrations.md](integrations.md#the-command-line)). Cursor's terminal program (`cursor-agent`) is reported to
run no checks at all from the settings in your home folder on a Mac; its card says so.

What is different on macOS:

- **Finding the tools.** AgentWarden looks where their installers put them: the tools' settings folders, `/Applications`,
  `~/Applications`, `~/.local/bin`, Homebrew, and npm's folders, also those of nvm, fnm, volta, mise, asdf, nodenv, pnpm,
  Yarn and Bun. It never starts a tool to ask.
- **Capital letters and accents.** Where the disk takes `Read Me.txt` and `READ ME.TXT` for one file, as Macs' disks usually
  do, Undo does too, and puts the file back under its own name. The two ways to write an accented letter are the same to it,
  also in a pattern (`rm Übung*.txt`).
- **Links.** `/tmp`, `/var` and `/etc` are macOS's own links into `/private`; AgentWarden knows both names. A file that a
  tool opens through a link is judged by where the link leads, also when nothing is there yet. What is changed through a
  link is saved where it leads. In a command, a link counts by its own name ([limits](guard.md#honest-limits)).
- **Undo** gives a file its rights and its date back, and saves files with names that Windows does not allow (`aux.c`,
  `what?.txt`) too. A file you locked in the Finder comes back unlocked. Access lists, Finder tags and other extended
  attributes may be lost.
- **What starts AgentWarden at login** (`~/Library/LaunchAgents/dev.agentwarden.daemon.plist`) is protected like its other
  files: a tool that wants to remove it is refused.
- **A question that waits in the dashboard** is announced with a notification, at most one every ten seconds. It names
  the AI tool and says in one sentence what it wants, never the command. You can switch it off under **Settings**. The text
  goes to macOS's own program `osascript` as a plain value, so nothing in it can run as a script (tested on a Mac). Nothing
  else is announced: a blocked step or hidden instructions are seen in the dashboard. (On Windows the icon next to the
  clock announces them.)
- **Starting.** AgentWarden does not start when you log in until you run `./setup.sh --autostart`. (On Windows the first setup
  turns that on.) While it is not running, nothing is checked. After a crash macOS starts it again only when that is set up.
- **Network disks** that are mounted are treated like any other disk. (On Windows, network drives are left alone.) One
  that stops answering can stop the checks too ([what to do](../LIMITATIONS.md#linux-and-macos)).
- **An AI tool in a container** (Docker, a dev container) does not reach AgentWarden, so it is not checked.

Not tried, because GitHub's Macs have nobody in front of them:

- How the notification looks. macOS may list it under **Script Editor**, the program that `osascript` belongs to.
- What macOS itself asks, for example whether AgentWarden may look into your Documents, Desktop or Downloads. If you say no
  there, AgentWarden cannot save files in these folders. Its question before a delete then says that it cannot undo it.
  And it does not see a project there that [switches Claude Code's checks off](integrations.md#claude-code-without-agentwarden).

## The sandbox

This part describes the sandbox itself (`warden-platform`), and how the service `wardend` connects an agent in it: the
proxy and the AI gateway on Unix sockets and on ports of their own.

On macOS an agent runs as **your own macOS user**, inside a **Seatbelt** sandbox that
AgentWarden generates for that sandbox alone. Seatbelt is the sandbox built into macOS (the
kernel checks every file open, network connection and process start against a profile). Nothing
needs administrator rights, nothing is installed system-wide, and nothing is changed outside
your user account.

### What the sandbox may do

Each start gets a fresh profile (`crates/warden-platform/src/macos/profile.rs`):

| | Allowed | Refused |
|---|---|---|
| Files | read: macOS system folders (`/System`, `/usr`, `/bin`, `/sbin`, Xcode and its command-line tools, the file that says which Xcode licence was agreed to, Homebrew in `/opt/homebrew`, `/private/etc`, ...); read or read/write: the workspace and the folders you grant | everything else, including the rest of your home folder. The folders on the way to a grant show only their name and dates (so programs can find their way), never what is in them |
| Inside a granted folder | reading, writing, creating, deleting, `chmod` | changing permission flags (`chflags`), set-user-id bits, owners; writing to `~/Library/LaunchAgents`, `~/.ssh`, shell start files (`.zshrc`, `.bash_profile`, ...) and `~/.gitconfig` even when a grant covers them |
| Network | connecting to this sandbox's own AgentWarden channels: its Unix sockets (by exact path) and, when turned on, its own two AgentWarden ports on 127.0.0.1 | the internet, your local network, every other program on this Mac (127.0.0.1), DNS lookups |
| Programs | starting programs it can read | `sudo`, `su`, `login`, `osascript`, `security`; Apple Events; starting launchd jobs; the Keychain; the clipboard |

The fixed rules come last in the profile, so a grant can never loosen them. Paths reach the
profile only as parameters (`sandbox-exec -DNAME=value`), never as text, so a folder name cannot
add a rule.

**About `sandbox-exec`.** Apple marks the `sandbox-exec` command as deprecated, but it ships in
every macOS, Apple's own services use the same mechanism, and other AI command-line tools use it
for the same purpose. If it stops working on a future macOS, AgentWarden's start-up check fails,
the dashboard shows the sandbox as **unsupported** with the reason, and agents are refused rather
than run without it.

**The start-up check.** The first time the backend is used, it compiles a profile that uses every
rule a real start can use, runs a short program under it and checks it really ran confined. If
that fails (for example because `wardend` itself runs inside another sandbox or a container), the
capability list says so in plain words and every start is refused.

### How an agent reaches AgentWarden

The sandbox cannot use the network, so the daemon gives each sandbox two **Unix sockets**, the
counterpart of the Windows named pipes: one for the network proxy, one for the AI gateway.

- **Where they are**: `$TMPDIR/aw/<sandbox>/proxy.sock` and `gateway.sock` (your per-user
  temporary folder, `/private/var/folders/.../T/`, with its links resolved), or
  `/private/tmp/aw-<your uid>/<sandbox>/` when that path would be too long. macOS allows at most
  104 bytes for a socket path, and AgentWarden checks the length before it uses a folder
  (`crates/warden-platform/src/macos/sockets.rs`). Each folder is made 0700, must belong to you
  and must not be a link (checked through a handle opened without following links, right before
  the daemon binds); the sockets are 0600. These folders, and every folder that contains one (so
  also your temporary folder itself), can never be granted to a sandbox.
- **Who may connect**: the sandbox's profile allows exactly its own two socket paths. Any program
  running as you could open them too, so the proxy socket asks for the sandbox's own credential
  (`HTTP_PROXY` carries it) and the gateway checks the sandbox's token, as on Linux.
- **Agents that only speak TCP** (Claude Code, command-line agents): their `HTTP_PROXY`,
  `HTTPS_PROXY` and `ANTHROPIC_BASE_URL` point at the daemon's own proxy and AI gateway ports
  for this sandbox on 127.0.0.1. Those listen outside the sandbox and ask for the sandbox's
  credential and token. The daemon names them in `WARDEN_SANDBOX_PORTS`, and the profile lets the
  sandbox connect to exactly those two ports. A profile never lets a sandbox listen on a port
  or accept a connection, because a listening sandbox could be reached by any program on this
  Mac without going through the proxy. `warden-bridge` only starts the agent and makes its output
  readable, as on Linux.
- **The built-in agent** talks to the sockets directly.
- **Another program** (a script or command of your own) has no bridge: its `HTTP_PROXY` names the daemon's own two
  ports, which the profile allows only after you click **Allow** on the sandbox's page: **Technical details**, "Local network
  for other programs". No administrator is needed. It counts from the next start of that sandbox, and **AgentWarden does not
  save it**: after AgentWarden itself was restarted (an update, a restart of the Mac) you allow it again. Until then the
  program has no network.

The agent's command line runs with `/bin/sh -c` and is quoted the POSIX way; its `PATH` is
`/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin` (plus Node.js's folder), `HOME`
and `TMPDIR` are in its workspace. Claude Code wants its temporary folder in `/tmp`, where a sandbox may
not write; `CLAUDE_CODE_TMPDIR` names the one in the workspace. Homebrew's Node.js runs from where it is,
with `npm` and `npx`; of one in your home folder (nvm, fnm, volta) the sandbox gets a copy of `node` only.

### Processes, pause and stop

Every start gets its own session and process group. AgentWarden treats a process as part of the
sandbox when it is in that group, when its parent is part of the sandbox (a child that left the
group with `setsid` or `setpgid`), or when Seatbelt itself says it runs under this start's
profile. The last check finds a process that detached completely (its parent is gone) and is
proved at start-up: where it does not work, Pause / resume / terminate is shown as **Partial**
with the reason.

- **Pause** stops every process of the sandbox (`SIGSTOP`) and checks each one really is
  stopped. While it is paused AgentWarden keeps checking: if any process runs again (something
  else sent it `SIGCONT`, or a process shows up that the pause missed), the sandbox is
  **terminated** (fail closed). If the pause itself cannot be completed, the sandbox is terminated
  instead, as on Windows.
- **Resume** continues every process.
- **Terminate** kills every process of the sandbox, including the ones that left its group.
- A process that left the group shows up in the log as a medium-severity event: in its start
  (`process.start` with `left_group`), or as `process.left_group` when it left after it was seen.

**Process monitoring** reports starts (also a program replacing itself, `exec`) and exits with
path, parent and full command line, from kqueue process events and a scan every 100 ms
(libproc and `sysctl`, no administrator rights). Limits: a process that starts and ends between
two scans can be missed (the alert watcher therefore judges Claude Code's commands when its hook
reports them, before they run), and exit codes are known for the first process and for processes seen
before their parent collected them. Seeing every single process needs Endpoint Security, which
requires an entitlement from Apple.

**Terminal output**: the agent writes to a pseudo-terminal; AgentWarden reads it line by line and
removes colour and cursor codes. The sandbox may use only that terminal, never your own Terminal
windows.

### Limits

| Limit | macOS |
|---|---|
| Memory | enforced by AgentWarden on each 100 ms scan: over the limit, the largest process of the sandbox is stopped. macOS gives ordinary users no kernel limit for a group of processes |
| Process count | enforced the same way: over the limit, the newest processes are stopped. A short burst can exceed the limit before the next scan |
| CPU | **not available**: macOS has no CPU cap for a group of processes without administrator rights |
| Low-impact mode | the sandbox runs at lower priority (`nice` 10) |
| Core dumps | off, so a crash cannot write the agent's memory to disk |

### Granting and taking back

A grant adds a rule to the sandbox's profile from its **next start**; a grant never follows a
link and the whole disk cannot be granted. A running sandbox keeps the rules it started with
(macOS cannot change them while it runs): revoking a folder while the agent runs is reported as
**not finished** ("the running agent keeps this access until it stops"), the dashboard keeps
showing the grant, and the next start does not have it. Stop the agent for a hard stop.

Revoke and repair also give you back access the sandbox took from you: files it made unreadable
to you (`chmod 000`) or locked with an access list are opened again. Read-only files that are
normal in projects (git objects, Go's module cache) are left as they are when a folder of yours
is revoked; the sandbox's own workspace is fully unlocked before it is wiped. Files that every
user of the Mac can change, and files of other users, are reported and left unchanged.

## Other parts

- **AI API key**: kept in your login Keychain as a generic password (service `AgentWarden`),
  written through Security.framework, so the key never appears on a command line. The data
  folder holds only the item's random account name. Sandboxes cannot reach the Keychain.
  macOS gives a saved key without a question only to the very program that saved it. So only
  `wardend` reads it, once, and keeps it in memory; the alert watcher gets it through a pipe that
  only these two hold. **After an update macOS asks you in a window** whether the new `wardend` may read
  it: choose **Always Allow**. Until then everything that needs no key works, and the pages say
  what they wait for. If you choose Deny, or do not want to answer, save the key again under Settings;
  that works while the window is still open.
- **macOS log**: high and critical events go to Unified Logging through `syslog`. See them in
  Console, or with `log show --predicate 'process == "wardend"' --last 1h`.
- **Connections view**: programs from libproc, TCP connections from `lsof` (part of macOS). No
  administrator rights; connections of other users' programs are not visible.
- **Start at login**: `wardend --data DIR --port 7878 --install-autostart` writes the LaunchAgent
  `~/Library/LaunchAgents/dev.agentwarden.daemon.plist` (it starts `wardend` with those arguments
  when you log in, and again if it crashes; its output goes to `DIR/wardend-login.log`) and loads
  it with `launchctl bootstrap`, which also starts it now. Running it again (for example with
  another `--port`) first stops the login item that is loaded and then loads the new one. If a
  daemon is already running (it holds the data folder or answers on the port), the file is
  written but launchd is not asked to start a second copy now, and the command says so. If launchd
  refuses the file, it is removed again and the command fails. `wardend --uninstall-autostart`
  unloads the login item, even when its file is already gone, and removes the file. It
  never removes a file of that name that AgentWarden did not write, or one that starts another copy of it
  (`crates/wardend/src/autostart.rs`, `crates/warden-platform/src/macos/launchd.rs`). `./setup.sh
  --autostart` does this for you; there is no tray on macOS.
- **Folders that can never be granted** (and so never be a Claude Code project): `/`, `/System`,
  `/Library`, `/usr`, `/bin`, `/sbin`, `/private/etc` and the other system folders, the folders
  that hold far more than a project (`/Users`, `/Applications`, `/Volumes`, `/private`, `/var`,
  `/opt` themselves; folders inside them are fine), your home folder and every folder above it,
  `~/.ssh`, `~/.gnupg`, shell start files, `~/Library/LaunchAgents`, `~/Library/Keychains`,
  programs' settings and saved logins in `~/Library` (`Application Support`, `Preferences`,
  `Cookies`, `HTTPStorages`, `Mail`, `Messages`, `Safari`, `Containers`, `Group Containers`,
  `Accounts`), folders with programs that run outside the sandbox (`/opt/homebrew`,
  `/opt/local`, `/usr/local`, `~/.local/bin`, `~/.cargo/bin`, `~/bin`, `~/go/bin`,
  `~/.config/git`, `~/.oh-my-zsh`, and every folder on the daemon's `PATH`), AgentWarden's own
  data and install folders and its socket folders, or a folder that contains one of them. A
  folder whose name cannot be checked (control characters, too long, not UTF-8) is refused too. Names are compared without case, as
  macOS disks do by default (`fsafe::refused_folder`). The setup wizard's folder check uses the
  same list.
- **Paths a tool reported** (`crates/wardend/src/fsafe.rs`): only absolute paths, never `..`, never
  `/dev`; a link is never followed, except macOS's own `/var`, `/tmp` and `/etc` (links into
  `/private` that belong to root); a file is opened so that a link or a named pipe cannot redirect
  or hold the daemon.
- **File changes**: the daemon's file watcher uses FSEvents on macOS. FSEvents may report several
  quick changes to one file as one.
- **Undo in a sandbox's Changes tab** leaves out files with a name that Windows does not allow, such as `aux.c`, `notes:2026.txt` or
  `what?.txt`. The tab lists them under "Not covered by Undo".

## When AgentWarden ends

macOS has no counterpart to a Windows job or a Linux process namespace: nothing in the system ends a sandbox's
processes together with `wardend`. So `wardend` ends every running agent itself, with a record, when it is asked
to stop (Ctrl+C, `setup.sh`, launchd). If it crashes or is killed, an agent can go on running. Seatbelt still
holds it to its profile, but nothing watches, pauses or limits it any more, and AgentWarden does not find it again
after a restart.

## Not on macOS in this build

- **MCP servers in their own sandbox**: an agent gets no MCP servers, and the log says why ("MCP
  servers can only be protected on Windows in this build"). The Windows host relays each server over its own named pipe
  with an AppContainer access list; the Unix version of that relay is not built.
- **The attack stories** of the test lab: they need a tool server in a sandbox of its own. The
  [check of Guard mode](testlab.md#check-guard-mode) with pretend attacks works.
- **The icon next to the clock**: `./setup.sh --open` opens the dashboard.
- **The window to choose a folder**: you type the path.
- **Finding other agents than Claude Code** for a sandbox: choose **Another program** and type the command. Claude Code is found
  in `~/.local/bin`, in the folders of the service's `PATH` and in Homebrew's. It has to be the program itself: a script, or a link to the
  program of Volta or mise, is shown as found but cannot be chosen, and the page says what helps (`claude install`). A
  sandbox stays with the version of Claude Code it was made with; when Claude Code has removed that after an update, the
  start says so, and you make a new sandbox.
- **Site names** on the [Connections](network.md#which-site-an-address-belongs-to) page from what this Mac looked up. Only a
  site that a tool named itself, and Anthropic's own addresses, have a name.
- **Automatic updates**: get the new download or the new source code, and run its `./setup.sh`.
- **`python3 -m venv` in a sandbox** ends with "Operation not permitted": Python copies pip with all its file flags, and a
  sandbox may not set any. Make the virtual environment yourself in the Terminal, or without pip:
  `python3 -m venv --without-pip .venv`.
- **File read monitoring**: needs Endpoint Security (an Apple entitlement and administrator
  approval).
- **A separate user account or a virtual machine per sandbox**: needs administrator rights or a
  signed app.
- **Reading Seatbelt's own denial log**: macOS records each refusal in the system log; AgentWarden
  does not read it yet, so a refusal shows only when the agent reports it ("Operation not
  permitted").

## Tests

Guard mode and the whole program: `node tests/all.mjs FOLDER` ([end to end](../TESTING.md#end-to-end-scripts), on GitHub's Macs by
[e2e-macos.yml](../../.github/workflows/e2e-macos.yml)), and `cargo test -p warden-core -p wardend`. Written for Linux and
macOS: `guard/tests/disk.rs` (copies and Undo), `integrations/hooktest/unix.rs` (each tool's command, through the shells),
`integrations/places.rs` (where the tools are), `notify.rs` (the notification) and `tests/hook_program.rs` (the helper program).

The sandbox: `cargo test -p warden-platform` on a Mac runs, in temporary folders only:

- a sandboxed shell cannot read a file outside its grants, cannot list the folder its grants are
  in, and cannot write to a read-only grant;
- it cannot open a TCP connection to 127.0.0.1 or reach the internet (a control connection
  without the sandbox proves the test port works);
- it reaches its own channel socket and not another socket;
- its own AgentWarden port on 127.0.0.1 is reachable only after loopback is turned on, other
  ports never;
- pause freezes the group and a child that left the group (files they write stop growing),
  resume continues them, terminate kills every one of them;
- a child that leaves the group a second after its start is reported once;
- a process continued behind a pause ends the sandbox;
- an orphan that detached with a double fork is found and stopped (when the start-up check
  proved Seatbelt's sandbox check works);
- process starts carry command lines and the first process's exit code;
- revoke while running is reported until the agent stops, and the next start has no access;
- memory and process-count limits stop processes;
- repair gives the owner back access; the macOS log and the connections view work.

The pure parts (profile text, launch helpers, `lsof` parsing, the LaunchAgent file, the socket
layout and its length check, the daemon's LaunchAgent install and removal with a stand-in for
`launchctl`, the folder refusal list) are tested on every OS. On CI (`.github/workflows/test.yml`)
the end-to-end tests run in a step of their own on `macos-latest`, one at a time and with their
output (`cargo test -p warden-platform --lib macos:: -- --nocapture --test-threads=1`). The Keychain test writes to the real login Keychain and runs only with
`WARDEN_TEST_KEYCHAIN=1`. `tests/mac-key-e2e.mjs` does the same with the real programs and a Keychain of its own,
on CI's Mac: save, replace and remove the key, restart, and the window after an update. Nobody answers that window there.
