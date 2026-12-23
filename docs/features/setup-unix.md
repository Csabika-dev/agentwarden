# Setup on Linux and macOS

## What it does

`setup.sh` is the Linux and macOS counterpart of `Setup.ps1`. It is the same file in the
[download](../INSTALL.md#linux-and-macos), where the programs are ready beside it, and in the source code,
where it builds them first.

| | |
|---|---|
| `./setup.sh` | Install AgentWarden and start it. Run it again to update or repair. |
| `./setup.sh --uninstall` | Remove it. Settings and records stay. |

It installs for your user only. It never runs `sudo`. When something is missing it stops before it
changes anything and prints the command for your system (`apt`, `dnf`, `pacman` or `brew`).

**What it needs:**

| System | The download | To build from the source code: Rust 1.91 or newer, and |
|---|---|---|
| Linux | glibc 2.34 or newer (Ubuntu 22.04, Debian 12, Fedora 36) and OpenSSL 3 | a C compiler and linker, `pkg-config`, OpenSSL's development files (Debian, Ubuntu: `sudo apt install build-essential pkg-config libssl-dev`) |
| macOS | nothing else | Apple's command-line tools (`xcode-select --install`) |

With the download, setup fetches nothing. From the source code, only `cargo` downloads anything (the Rust
packages named in `Cargo.lock`), and the first build takes several minutes.

## Where it puts things

| | Linux | macOS |
|---|---|---|
| Programs | `$XDG_DATA_HOME/agentwarden/bin` (usually `~/.local/share/agentwarden/bin`) | `~/Library/Application Support/AgentWarden/bin` |
| Settings and records | the `data` folder next to it | the `data` folder next to it |
| Start at login (only with `--autostart`) | a systemd user service, or a desktop autostart entry | a LaunchAgent |

| Option | What it does |
|---|---|
| `--autostart`, `--no-autostart` | Start AgentWarden when you log in, or no longer. Off until you ask for it: AgentWarden does not start again after a restart, and until you start it, nothing your AI tools do is checked. Setup says so after a first install. `--autostart` once more, in another terminal, takes over the programs that this one finds (see [Limits](#limits)). |
| `--open` | Start the installed AgentWarden if needed, print the dashboard's address and open it. |
| `--stop` | Stop it. |
| `--no-browser` | Do not open the dashboard. |
| `--port N` | Default 7878, or the next free port. An update keeps the port. |
| `--install-dir DIR`, `--data-dir DIR` | Other places. An update keeps them. With only `--install-dir DIR`, the data goes to `DIR-data`. |
| `--uninstall --remove-data` | Also delete AgentWarden's own files in the data folder, by name, if setup made that folder. Any other file there stays, and setup names it. |
| `--uninstall --force` | Remove AgentWarden even if an AI tool could not be cleaned up. |

A copy of `setup.sh` is installed with the programs, so `--open`, `--stop`, `--autostart`, `--no-autostart` and
`--uninstall` work without the download or the source folder.

## What happens

**Install.** In the download, setup checks that nothing is missing and that the programs start on this
computer. In the source code it checks the tools, builds, and checks that every program was built, including
`warden-sandbox-init`, which AgentWarden needs next to itself for Linux sandboxes. It copies the files to a
staging folder, stops a running AgentWarden, renames the new files into place and starts it. If that is
interrupted, AgentWarden is started again, and the next run completes the setup. When nothing changed, a
second run changes no file and restarts nothing. `install.conf` marks the program folder as AgentWarden's:
setup refuses a folder that has other files and no such mark. The data folder must be new or empty too: setup
closes it to other users and marks it with `setup.conf`. Only in a folder with that mark does `--remove-data`
delete anything, because the names in it are ordinary ones (`logs`, `audit`). One exception: a data folder that
an AgentWarden you started by hand has used is taken over as it is. Setup then says that it will not delete from it.

**Stop.** Setup asks AgentWarden to stop and waits. AgentWarden first ends the agents that run in sandboxes,
with a record. Setup also finds an AgentWarden you started by hand, through the process id it writes to
`data/secrets/wardend.pid`. If that is missing and setup cannot tell whether a running one is this installation's, setup says so
and deletes nothing.

**Another program on AgentWarden's port.** Setup never takes it for AgentWarden and sends it nothing: it looks at its own process
first, and at whether that one has the port.

**Opening the browser.** The address with the sign-in token is printed in your terminal. The browser gets another
one, with a code that works once and only for 60 seconds, because other users of the computer can read the
arguments of every program.

**Linux sandboxes.** After the start, setup asks AgentWarden whether this system can run sandboxes. Ubuntu
23.10 and later refuse them until an administrator allows AgentWarden's helper once; setup shows the exact
command and does not run it ([linux.md](linux.md)).

**The saved API key on macOS.** After an update the programs are not the ones that saved the key, so macOS may ask in a
window whether `wardend` may read it. Setup then says so: choose "Always Allow" there, or save the key again
([macos.md](macos.md)).

**Uninstall.** While AgentWarden still runs: its entries are taken out of every AI tool, a lockdown is ended
and Guard mode's decoy files are removed. Then start at login, the program and its files go. If another copy of
AgentWarden is the one that starts at login, that stays as it is, and setup says so. If a tool cannot
be cleaned up, nothing is removed unless you add `--force`.

## Limits

- Updates are not automatic: get the new download, or the new source code, and run its `./setup.sh`.
- There is no icon next to the clock. `./setup.sh --open` opens the dashboard.
- The built-in agent needs an npm package. The download has it. From the source code, setup prints the command
  and does not run npm.
- If AgentWarden cannot start, `--uninstall --force` leaves Guard mode's decoy files and names them; delete
  them by hand. (On Windows, setup deletes unchanged ones itself.)
- An agent that runs in a sandbox is stopped when setup updates, stops or removes AgentWarden, and on macOS also
  with `--no-autostart`, which restarts AgentWarden.
- On macOS, only AgentWarden itself ends a sandbox's processes. If it crashes or is killed (setup does that when it
  does not stop within 15 seconds, and says so), an agent can go on running with nothing watching it. Restarting
  the Mac ends it. On Linux, the sandbox ends with AgentWarden.
- **After a log-in with `--autostart`** AgentWarden finds Node.js and the AI tools in the folders (`PATH`) of the terminal in which
  setup ran last. If they move, for example with a new version of Node.js from nvm, run `setup.sh --autostart` again. Folders that
  every user of the computer may write to, such as `/tmp`, are left out. An API key that only your terminal knows
  (`ANTHROPIC_API_KEY`) is not known after a log-in: save it in the dashboard. On Linux without systemd, your desktop decides where
  programs are looked for.
- On Linux, systemd starts nothing from a program folder (`--install-dir`) with a `$`, a quotation mark, an apostrophe or a
  backslash in its path. Setup says so, and AgentWarden runs only when you open it.
- An AgentWarden that you opened by hand and that still runs when you log in again keeps running, and the log-in starts no second one.
- The dashboard's address signs you in until AgentWarden starts again. Setup prints it in your terminal. It is in no log, and not in
  the system's journal, which other users may read.
- Someone else on the computer who reads the process list in the moment before your browser uses its code could sign in
  first. Your browser then says that it is not signed in: stop AgentWarden and open it again.

## Tests

| Test | What it does | Where it runs |
|---|---|---|
| `node tests/setup-unix-check.mjs` | `setup.sh` with stand-ins for cargo and the programs: install, second run, update, another port, start at login, uninstall, folders with spaces, missing cargo, packages or sandbox helper, a tool that cannot be cleaned up, a daemon that cannot start, folders that hold your own files, two copies, an AgentWarden started by hand, another program on its port, an interrupted uninstall, and every command that setup prints, from a folder with an apostrophe | CI (Linux, macOS), and Git Bash on Windows |
| `bash tests/setup-unix-real.sh NEW_FOLDER PORT` | The real build, installed into a temporary home: the dashboard answers, a second run changes nothing, stopping ends a running agent and an AgentWarden started by hand, another program on its port is sent nothing, uninstall gives a protected Claude Code its settings back byte for byte and leaves only the data. Needs `curl` and Node.js | CI (Ubuntu 24.04, macOS) |
| `node tests/package-unix-check.mjs FILE` | A download, without Rust on the PATH: nothing private or superfluous in it, install, update over an older version, the dashboard, an agent in a sandbox that cannot read your file, stop, start again, remove. A download that fails is not published | The machine that made the download ([packages.yml](../../.github/workflows/packages.yml)), and Ubuntu 24.04 |

They pass on GitHub's machines. That is not the same as somebody's own computer: nobody has tried
`setup.sh` on one yet.

Start at login itself is not tried by these tests; its files are tested in `crates/wardend/src/autostart.rs`. It was tried once
on GitHub's machines ([TESTING.md](../TESTING.md#what-ci-proves-and-what-not)).
