# AgentWarden on Linux

You get [Guard mode](#guard-mode-on-linux), the [sandbox](#the-sandbox), the dashboard and the alerts.
What is missing is [at the end](#not-in-this-build-on-linux). Install it with [`setup.sh`](setup-unix.md). No root is
needed and nothing system-wide is changed. Everything is per user.

Status: **works on GitHub's Ubuntu 24.04 machine**, where the tests run. The real Claude Code runs in them, in
Guard mode and in a sandbox, with a script in the place of the AI. Nobody has tried AgentWarden on their own Linux
computer yet, or on another distribution or kernel. See [Tests](#tests) for what else is not proven.

## Guard mode on Linux

[Guard mode](guard.md) checks the AI tools you already use: before each step it allows it, asks you or refuses it.
The rules, the pages and the [limits](guard.md#honest-limits) are the same as on Windows. This was shown on Ubuntu 24.04:

| What | Shown by |
|---|---|
| The **real Claude Code** (2.1.337) is checked before and after each step. Keys are not read, hidden instructions are noticed, changed and deleted files come back with Undo, a lockdown holds | `tests/guard-e2e.mjs` |
| While AgentWarden is stopped, Claude Code goes on without the check, or has risky steps refused if you chose that | the same test |
| 19 pretend attacks and 6 everyday steps get the right answers, in the message formats of Claude Code, Codex, Copilot, Gemini CLI, Cursor and Grok | `tests/guard-check-e2e.mjs` |
| **Protect** and **Remove protection** give every settings file back byte for byte | `tests/integrations-e2e.mjs` |
| `setup.sh --uninstall` gives a protected Claude Code its settings back byte for byte, also while AgentWarden is stopped | `tests/setup-unix-real.sh` |
| The command in a tool's settings starts the check through sh, bash, zsh, dash and fish, from folders with spaces, quotes, `$` or `ü` in their names | `integrations/hooktest/unix.rs` |
| Decoy keys, lockdown, the second opinion and the incident report work | `tests/{decoy,lockdown,review,incident}-e2e.mjs` |
| One check takes about 10 ms, most of it to start a program at all | `tests/guard-e2e.mjs`: 8.3 ms, the median of 200 |

**No other AI tool was run on Linux.** Codex, Copilot CLI and Gemini CLI were tried with the real programs on Windows
only, and the page says so for each tool. What is written into their settings on Linux follows their source code and
documentation ([integrations.md](integrations.md#the-command-line)).

What is different on Linux:

- **Finding the tools.** AgentWarden looks where their installers put them: the tools' settings folders, `~/.local/bin`,
  `~/bin`, Homebrew, and npm's folders, also those of nvm, fnm, volta, mise, asdf, nodenv, pnpm, Yarn and Bun. It never
  starts a tool to ask.
- **Capital letters.** `README` and `readme` are two files, and Undo puts both back. The rules for protected places do
  not look at capital letters: `~/.SSH` is asked about like `~/.ssh`.
- **Links.** A file that a tool opens through a link is judged by where the link leads, also when nothing is there yet.
  What is changed through a link is saved where it leads. In a command, a link counts by its own name
  ([limits](guard.md#honest-limits)).
- **Undo** gives a file its rights and its date back, and saves files with any name, also one that is not valid text or that
  Windows does not allow (`aux.c`, `what?.txt`). Access lists (ACLs) and extended attributes are not kept. A file that
  belonged to another group belongs to yours afterwards.
- **What starts AgentWarden at login** is protected like its other files: a tool that wants to remove it is refused.
- **A question that waits in the dashboard** is announced with a notification, at most one every ten seconds. It names
  the AI tool and says in one sentence what it wants, never the command. It needs a desktop and the program `notify-send`
  (Ubuntu and Debian: package `libnotify-bin`; Fedora: `libnotify`). You can switch it off under **Settings**. The tests
  show that the text reaches that program unchanged; whether a desktop shows it was not tried. Nothing else is announced:
  a blocked step or hidden instructions are seen in the dashboard. (On Windows the icon next to the clock announces them.)
- **Starting.** AgentWarden does not start when you log in until you run `./setup.sh --autostart`. (On Windows the first setup
  turns that on.) While it is not running, nothing is checked. After a crash it is started again only by the systemd service
  that `--autostart` sets up.
- **Network disks** that are mounted are treated like any other disk. (On Windows, network drives are left alone.) One
  that stops answering can stop the checks too ([what to do](../LIMITATIONS.md#linux-and-macos)).
- **A folder with another disk mounted inside it** cannot be shared with a sandbox. The start says which one it is. Share
  the folders you need one by one.
- **An AI tool in a container** (Docker, a dev container) does not reach AgentWarden, so it is not checked.

## The sandbox

An agent you start in AgentWarden runs in a closed space of its own. What follows is about that, up to
[Tests](#tests).

### What a sandboxed agent gets

Each start runs `warden-sandbox-init` (next to `wardend`), which builds the sandbox in three steps:

1. **Namespaces.** One `unshare` creates new user, mount, PID, network, IPC, UTS and cgroup
   namespaces. Your user id becomes root of that user namespace only, which gives no power
   outside it.
2. **The sandbox's PID 1** builds a private file tree and switches to it (`pivot_root`):
   - system folders read-only: `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/opt`, `/nix`, with the disks mounted inside them;
   - the folders you granted at their own paths, read-only or read/write;
   - a private `/tmp` and `/var/tmp` in memory;
   - a minimal `/dev` (null, zero, full, random, urandom, tty, its own pts) and a `/proc` that shows
     only the sandbox's processes;
   - the folder with this sandbox's two AgentWarden sockets, read-only.

   It does not include your home folder (apart from what you granted), `/run` (D-Bus, Docker, the
   display), `/var`, `/sys` or `/root`. A grant never goes through a symbolic link: the path is
   opened with `O_NOFOLLOW` and the mount uses that open file. The root itself is read-only.
3. **The agent** runs in its own session on a terminal (pty) that AgentWarden reads. It runs in a
   nested user namespace as your own uid, so it has no capabilities at all, not even over the
   sandbox's mounts. It also runs under:
   - `no_new_privs`;
   - **Landlock** on kernel 5.19 or later, as a second layer with the same folders and rights;
   - a **seccomp** filter.

The seccomp filter refuses:
- new namespaces (`unshare`, `setns`, `clone` with namespace flags; `clone3` reports "not
  available", so libraries fall back to `clone`);
- mounting and `pivot_root`/`chroot`;
- kernel modules, kexec and reboot;
- keyrings, `bpf`, perf events, `userfaultfd` and `io_uring`;
- `open_by_handle_at`;
- ptrace attach;
- typing into terminals (`TIOCSTI`, `TIOCLINUX`);
- sockets of any other kind than IPv4, IPv6, Unix and netlink, among them `AF_VSOCK`, over which a program in a virtual
  machine reaches the computer it runs on;
- the clock and swap calls, and the other architecture's system calls (x32).

**Network.** The network namespace contains only loopback, so there is no route anywhere. The PID 1
listens on 127.0.0.1 at the proxy and gateway ports that `HTTP_PROXY` and `ANTHROPIC_BASE_URL`
name. It passes each connection on to the daemon's Unix sockets in
`$XDG_RUNTIME_DIR/agentwarden/s/<sandbox>/` (folder mode 0700, sockets 0600). These sockets are
the counterpart of the Windows named pipes. Any program of yours could connect to them, so the
proxy socket asks for the sandbox's own credential, as the TCP port does (`HTTP_PROXY` carries it),
and the gateway checks the sandbox token as always. Unlike Windows, no loopback exemption and no
administrator step is needed for third-party agents.

**Limits, pause, kill.** If your systemd user manager runs, each start runs in a transient scope
`agentwarden-<daemon pid>-<sandbox>-<nonce>.scope`, created with `systemd-run --user --scope -p
Delegate=yes`:

| What | How it works with the scope |
|---|---|
| Pause | `cgroup.freeze`, confirmed by the kernel (`frozen 1`) within 3 s; otherwise the sandbox is terminated (fail closed). |
| Terminate | `cgroup.kill`, or killing the sandbox's PID 1, which ends every process in its PID namespace. |
| Memory | `memory.max`, no swap. A process that goes over it is stopped by the kernel, where Windows refuses the allocation. |
| CPU | `cpu.max`. |
| Low-impact mode | `cpu.weight` and nice 10. |
| Processes | `pids.max`. Linux counts threads, so the limit is 16 tasks per allowed process plus 32. |

Scopes of a daemon that is no longer running are killed when the next daemon starts. This also
covers a paused sandbox, which cannot notice that its daemon is gone.

**Without a systemd user manager** (no systemd, or a user without a login session and without
lingering), the dashboard reports these as degraded:
- Pause stops every process of the sandbox with SIGSTOP. It then checks twice that all of them are
  stopped and that none of them used CPU in between; if that fails, the sandbox is terminated.
- Memory, CPU and process limits are not applied.

**If the daemon goes away** without stopping the sandbox, the sandbox is killed. Stage 1 of the
helper holds a pipe from the daemon, and the end of that pipe kills the sandbox, the way Windows
kills a job whose last handle is closed.

### Monitoring

- **Process start and exit:** read from the scope's `cgroup.procs` (or the sandbox's PID namespace)
  and `/proc` every 100 ms, with path, parent and full command line. A program that takes the place of
  another in the same process (`exec` in a shell) has an entry of its own. A process that lives less than
  100 ms can be missed; the alert watcher therefore judges Claude Code's commands when its hook reports
  them, before they run. Linux tells only a process's parent its exit code, so exit codes are known
  for the agent's main program only. Rated Partial.
- **Terminal output:** read line by line from the pty; colour codes are removed; `TERM=dumb`.
- **File changes:** reported with inotify, as on Windows (the `notify` crate).
- **Limits that were hit:** `pids.events` and `memory.events` (an OOM kill) become `policy.limit`
  events.
- **OS log:** high and critical events go to the systemd journal over its native socket
  (`journalctl -t agentwarden`).
- **The network view:** reads `/proc/net/tcp` and `tcp6`, and finds each socket's owner through
  `/proc/<pid>/fd`.

### Grants while an agent runs

The mount tree of a running sandbox cannot be widened from outside without giving the agent new
mounts it could misuse:

| What happens | Result |
|---|---|
| A new or widened grant | Refused with a message; it takes effect at the next start. |
| Write narrowed to read | Applied at once (remounted read-only inside the sandbox). |
| Revoke | Unmounts the folder inside the running sandbox at once. A failure is reported as incomplete, never as done. |

### One-time fix on Ubuntu 23.10 and later

Ubuntu 23.10 and later refuse unprivileged user namespaces unless an AppArmor profile allows them
(`kernel.apparmor_restrict_unprivileged_userns=1`). AgentWarden detects this, shows "Needs admin"
in the capability list with the exact commands, and starts no agent until it is fixed. The fix is a
profile for `warden-sandbox-init` only:

```
sudo tee /etc/apparmor.d/agentwarden-sandbox <<'EOF'
abi <abi/4.0>,
include <tunables/global>
profile agentwarden-sandbox "/path/to/warden-sandbox-init" flags=(unconfined) {
  userns,
  include if exists <local/agentwarden-sandbox>
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/agentwarden-sandbox
```

The dashboard shows this with the real path of your helper, and also the system-wide alternative
(`sysctl kernel.apparmor_restrict_unprivileged_userns=0`). Other distributions that switch user
namespaces off (`kernel.unprivileged_userns_clone=0`, `user.max_user_namespaces=0`) get the
matching `sysctl.d` fix.

### Agents on Linux

- **Built-in agent and custom commands:** run with `/bin/sh -c` inside the sandbox. PATH is
  `/usr/local/bin:/usr/bin:/bin` plus Node.js's folder.
- **Claude Code** is found in `~/.local/bin`, in the folders of the service's `PATH` and in Homebrew's. It has to be the program
  itself (an ELF file): a script, or a link to the program of Volta, mise or snap, is shown as found but cannot be
  chosen, and the page says what helps (`claude install`). No other agent is looked for: choose **Another program** and
  type its command. Claude Code keeps each version in a file of its own and removes old ones after updates. A sandbox stays with
  the version it was made with; when that is gone, its start says so, and you make a new one.
- **How Claude Code runs:** AgentWarden passes it the hooks,
  model and MCP configuration on the command line, as on Windows. The hooks reach the daemon over
  the gateway socket. Claude Code's Bash tool stays on, because `/bin/bash` is in the sandbox; on
  Windows it is replaced by its PowerShell tool. No drive letter is mapped: the project is mounted
  at its own path.
- **Node.js:** one under `/usr` or `/opt` runs from there, with `npm` and `npx`. Of one in your home
  folder (nvm, fnm, volta) the sandbox gets a copy of the `node` program. `npm` and `npx` do not work then
  in this build: they are links into `lib/node_modules`, which is not copied.

## Other Linux pieces

- **API key:** stored in `data/secrets/anthropic.key` with mode 0600, in a 0700 folder. It is
  written privately and made private again on load. This is **not encrypted**: any program running
  as you can read it. Sandboxed agents cannot read it, because it is not in their file tree, and
  they never receive it. The dashboard and the audit log say so.
- **Start at login:** `./setup.sh --autostart`, or by hand: `wardend --data DIR --port 7878 --install-autostart` writes
  `~/.config/systemd/user/agentwarden.service` and enables it. Where no systemd user manager runs,
  it writes `~/.config/autostart/agentwarden.desktop` instead (never both).
  `wardend --uninstall-autostart` removes either one, unless it starts another copy of AgentWarden.
- **`--open`** uses `xdg-open`, with an address that signs in once and only for 60 seconds.
- **Folders that can never be granted** (and so never be a Claude Code project), checked by the
  daemon before the sandbox's own check (`fsafe::refused_folder`): `/`; the system folders `/usr`,
  `/bin`, `/sbin`, `/lib*`, `/etc`, `/boot`, `/dev`, `/proc`, `/sys`, `/run`, `/root`, `/snap` and
  the system parts of `/var` (`/var/lib`, `/var/log`, `/var/cache`, ...), and everything in them;
  `/opt`, `/var`, `/tmp`, `/var/tmp`, `/home`, `/mnt`, `/media`, `/srv` themselves (a folder inside
  them is fine); your home folder and every folder above it; `~/.ssh`, `~/.gnupg`, shell start
  files (`.bashrc`, `.profile`, `.zshrc`, ...), `~/.config/autostart`, `~/.config/systemd`;
  folders with programs that run outside the sandbox later (`/home/linuxbrew`, `/opt/homebrew`,
  `/opt/local`, `/usr/local`, `~/.local/bin`, `~/.cargo/bin`, `~/bin`, `~/go/bin`,
  `~/.config/git`, `~/.oh-my-zsh`, and every folder on the daemon's `PATH`); and AgentWarden's
  own data and install folders; also any folder that contains one of these. A folder whose name
  cannot be checked (control characters, too long, not UTF-8) is refused too. The setup wizard's
  folder check uses the same list. The sandbox's own grant check still refuses `/`,
  `/tmp`, `/var/tmp`, `/dev`, `/proc` and `/sys`.
- **Paths a tool reported** (`crates/wardend/src/fsafe.rs`): only absolute paths, never `..`, never
  `/dev`, `/proc` or `/sys`; a link is never followed, except the system's own links at the top of
  the disk (`/bin`, `/lib`, ... into `/usr`, owned by root); a file is opened with `O_NOFOLLOW` and
  `O_NONBLOCK`, so a link or a named pipe cannot redirect or hold the daemon.
- **The built-in agent** sends the sandbox's proxy credential on the proxy socket (it takes it from
  `HTTP_PROXY`), which the socket asks for.
- **Updates** tell processes apart by their `/proc` start time.
- **Undo in a sandbox's Changes tab** leaves out files with a name that Windows does not allow, such as `aux.c`, `notes:2026.txt` or
  `what?.txt`, and the second of two names that differ only in capital letters (`README` and `readme`). The tab lists them under "Not
  covered by Undo". (Guard mode's Undo puts `README` and `readme` both back.)

## Not in this build on Linux

- MCP servers in their own sandbox: an agent gets no MCP servers, and the log says why ("MCP servers
  can only be protected on Windows in this build"); on Windows they work. The Windows host relays
  each server over its own named pipe with an AppContainer access list; the Unix version of that
  relay is not built.
- The attack stories of the test lab: they need a tool server in a sandbox of its own. The
  [check of Guard mode](testlab.md#check-guard-mode) with pretend attacks works.
- A Secret Service (D-Bus) keyring.
- File read monitoring: it would need fanotify with root.
- Screen and clipboard monitoring: sandboxes have no display.
- The icon next to the clock. `./setup.sh --open` opens the dashboard.
- The window to choose a folder: you type the path.
- Site names on the [Connections](network.md#which-site-an-address-belongs-to) page from what this computer looked up. Only a
  site that a tool named itself, and Anthropic's own addresses, have a name.
- Automatic updates. Get the new download or the new source code, and run its `./setup.sh`.

## Tests

| Test | What it does | Where it runs |
|---|---|---|
| `crates/warden-platform/src/linux/pure/*` | The mount plan, the seccomp program (run through a small BPF interpreter for both architectures), the `/proc` and TCP-table parsers, the journald encoding and the AppArmor fix text | Every system |
| `crates/warden-platform/src/linux/{mod,procfs,landlock}.rs` | The probe; system call numbers compared with the C library; grant and repair rules; the `/proc` network snapshot | Linux only |
| `crates/warden-platform/tests/linux_sandbox.rs` | Starts a sandboxed shell twice, once with cgroups and once with the signal fallback (see below) | Linux only |
| `cargo test -p warden-core -p wardend` | Guard mode's rules and the service. Written for Linux and macOS: `guard/tests/disk.rs` (copies and Undo: links, capital letters, rights, names that are no text), `integrations/hooktest/unix.rs` (each tool's command, through the shells), `integrations/places.rs` (where the tools are), `tests/hook_program.rs` (the helper program) | Every system; those four files say which parts are only for Linux or macOS |
| `node tests/all.mjs FOLDER` | [End to end](../TESTING.md#end-to-end-scripts): the real service, the real Claude Code in Guard mode and in a sandbox, a real browser | CI: [e2e.yml](../../.github/workflows/e2e.yml) on Ubuntu 24.04 |

The end-to-end test in `linux_sandbox.rs` proves that the sandboxed shell:
- cannot read a file outside its grants and cannot write to a read-only grant;
- has no network except the proxy socket, and the request really reaches that socket;
- sees only its own processes, its PID 1 is the sandbox's init, and the test process is not visible;
- cannot create namespaces;
- runs as your uid;
- loses a revoked folder at once;
- is frozen by pause (its output stops growing) and runs on after resume;
- dies with every one of its processes on terminate.

On CI it fails instead of skipping when the sandbox cannot be built
(`AGENTWARDEN_CI_REQUIRE_SANDBOX`).

The machines of these tests have Ubuntu's restriction switched off. The [one-time fix](#one-time-fix-on-ubuntu-2310-and-later)
is tried by the check of the [downloads](../TESTING.md#what-ci-proves-and-what-not): on Ubuntu 24.04 (x64 and arm64) it runs the
commands that AgentWarden shows, and then an agent starts in a sandbox.

Not proven on CI: that the memory and CPU limits hold (the limit for the number of processes does: the
[security test](testlab.md) starts a flood of them), the journal entries, comparing the record with the journal, and start at login.
