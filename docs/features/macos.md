# The macOS sandbox

> Status: **built, proven on CI only once CI runs.** The code was written and cross-checked on
> Windows (it compiles and passes clippy for `aarch64-apple-darwin` and `x86_64-apple-darwin`).
> No Mac was available while it was built, so nothing here has run on macOS yet. The end-to-end
> tests in `crates/warden-platform/src/macos/tests.rs` prove it the first time CI runs them on
> `macos-latest`. Until then, treat every "works" on this page as "designed to, and tested only
> by CI".
>
> This page describes the **sandbox backend** (`warden-platform`) and the Keychain storage
> (`warden-secrets`). The daemon `wardend` does not build for macOS yet: its Windows-only parts
> (the named-pipe proxy and bridge, setup and autostart, the tray, updates) still need their macOS
> versions, so AgentWarden as a whole does not run on a Mac in this build.

On macOS an agent runs as **your own macOS user**, inside a **Seatbelt** sandbox that
AgentWarden generates for that sandbox alone. Seatbelt is the sandbox built into macOS (the
kernel checks every file open, network connection and process start against a profile). Nothing
needs administrator rights, nothing is installed system-wide, and nothing is changed outside
your user account.

## What the sandbox may do

Each start gets a fresh profile (`crates/warden-platform/src/macos/profile.rs`):

| | Allowed | Refused |
|---|---|---|
| Files | read: macOS system folders (`/System`, `/usr`, `/bin`, `/sbin`, Xcode's command-line tools, Homebrew in `/opt/homebrew`, `/private/etc`, ...); read or read/write: the workspace and the folders you grant | everything else, including the rest of your home folder. The folders on the way to a grant show only their name and dates (so programs can find their way), never what is in them |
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

## Processes, pause and stop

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
- A process that left the group shows up in the log as a medium-severity event.

**Process monitoring** reports starts (also a program replacing itself, `exec`) and exits with
path, parent and full command line, from kqueue process events and a scan every 100 ms
(libproc and `sysctl`, no administrator rights). Limits: a process that starts and ends between
two scans can be missed, and exit codes are known for the first process and for processes seen
before their parent collected them. Seeing every single process needs Endpoint Security, which
requires an entitlement from Apple.

**Terminal output**: the agent writes to a pseudo-terminal; AgentWarden reads it line by line and
removes colour and cursor codes. The sandbox may use only that terminal, never your own Terminal
windows.

## Limits

| Limit | macOS |
|---|---|
| Memory | enforced by AgentWarden on each 100 ms scan: over the limit, the largest process of the sandbox is stopped. macOS gives ordinary users no kernel limit for a group of processes |
| Process count | enforced the same way: over the limit, the newest processes are stopped. A short burst can exceed the limit before the next scan |
| CPU | **not available**: macOS has no CPU cap for a group of processes without administrator rights |
| Low-impact mode | the sandbox runs at lower priority (`nice` 10) |
| Core dumps | off, so a crash cannot write the agent's memory to disk |

## Granting and taking back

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
- **macOS log**: high and critical events go to Unified Logging through `syslog`. See them in
  Console, or with `log show --predicate 'process == "wardend"' --last 1h`.
- **Connections view**: programs from libproc, TCP connections from `lsof` (part of macOS). No
  administrator rights; connections of other users' programs are not visible.
- **Start at login**: a per-user LaunchAgent in `~/Library/LaunchAgents`
  (`crates/warden-platform/src/macos/launchd.rs`): write, check and remove the file, load and
  unload it with `launchctl`. Removing never touches a file AgentWarden did not write. Not yet
  wired to the tray's "start with macOS" switch.
- **File changes**: the daemon's file watcher uses FSEvents on macOS. FSEvents may report several
  quick changes to one file as one.

## Not on macOS in this build

- **File read monitoring**: needs Endpoint Security (an Apple entitlement and administrator
  approval).
- **A separate user account or a virtual machine per sandbox**: needs administrator rights or a
  signed app.
- **Reading Seatbelt's own denial log**: macOS records each refusal in the system log; AgentWarden
  does not read it yet, so a refusal shows only when the agent reports it ("Operation not
  permitted").

## Tests (run on CI, macOS only)

`cargo test -p warden-platform` on a Mac runs, in temporary folders only:

- a sandboxed shell cannot read a file outside its grants, cannot list the folder its grants are
  in, and cannot write to a read-only grant;
- it cannot open a TCP connection to 127.0.0.1 or reach the internet (a control connection
  without the sandbox proves the test port works);
- it reaches its own channel socket and not another socket;
- its own AgentWarden port on 127.0.0.1 is reachable only after loopback is turned on, other
  ports never;
- pause freezes the group and a child that left the group (files they write stop growing),
  resume continues them, terminate kills every one of them;
- a process continued behind a pause ends the sandbox;
- an orphan that detached with a double fork is found and stopped (when the start-up check
  proved Seatbelt's sandbox check works);
- process starts carry command lines and the first process's exit code;
- revoke while running is reported until the agent stops, and the next start has no access;
- memory and process-count limits stop processes;
- repair gives the owner back access; the macOS log and the connections view work.

The pure parts (profile text, launch helpers, `lsof` parsing, the LaunchAgent file) are tested on
every OS. The Keychain test writes to the real login Keychain and runs only with
`WARDEN_TEST_KEYCHAIN=1`.
