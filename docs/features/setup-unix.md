# Setup on Linux and macOS

## What it does

`setup.sh` is the Linux and macOS counterpart of `Setup.ps1`. From AgentWarden's source folder:

```bash
./setup.sh                 # build, install and start; run it again to update or repair
./setup.sh --uninstall     # remove it, keep settings and records
```

It installs for your user only. It never runs `sudo`. When something is missing it stops before it
changes anything and prints the command for your system (`apt`, `dnf`, `pacman` or `brew`).

**You need** Rust 1.91 or newer, and:

| System | Also needed |
|---|---|
| Linux | a C compiler and linker, `pkg-config`, OpenSSL's development files (Debian, Ubuntu: `sudo apt install build-essential pkg-config libssl-dev`) |
| macOS | Apple's command-line tools (`xcode-select --install`) |

There are no ready-made programs to download for Linux or macOS: setup builds from the source code,
which takes several minutes the first time. Only `cargo` downloads anything (the Rust packages named in
`Cargo.lock`).

## Where it puts things

| | Linux | macOS |
|---|---|---|
| Programs | `$XDG_DATA_HOME/agentwarden/bin` (usually `~/.local/share/agentwarden/bin`) | `~/Library/Application Support/AgentWarden/bin` |
| Settings and records | the `data` folder next to it | the `data` folder next to it |
| Start at login (only with `--autostart`) | a systemd user service, or a desktop autostart entry | a LaunchAgent |

| Option | What it does |
|---|---|
| `--autostart`, `--no-autostart` | Start AgentWarden when you log in, or no longer. Off until you ask for it. |
| `--open` | Start the installed AgentWarden if needed, print the dashboard's address and open it. |
| `--stop` | Stop it. |
| `--no-browser` | Do not open the dashboard. |
| `--port N` | Default 7878, or the next free port. An update keeps the port. |
| `--install-dir DIR`, `--data-dir DIR` | Other places. An update keeps them. |
| `--uninstall --remove-data` | Also delete AgentWarden's own files in the data folder, by name. Any other file there stays, and setup names it. |
| `--uninstall --force` | Remove AgentWarden even if an AI tool could not be cleaned up. |

A copy of `setup.sh` is installed with the programs, so `--open`, `--stop` and `--uninstall` work without
the source folder.

## What happens

**Install.** Setup checks the tools, builds, and checks that every program was built, including
`warden-sandbox-init`, which AgentWarden needs next to itself for Linux sandboxes. It copies the files to a
staging folder, stops a running AgentWarden, renames the new files into place and starts it. If that is
interrupted, AgentWarden is started again, and the next run completes the setup. When nothing changed, a
second run changes no file and restarts nothing. `install.conf` marks the program folder as AgentWarden's:
setup refuses a folder that has other files and no such mark.

**Linux sandboxes.** After the start, setup asks AgentWarden whether this system can run sandboxes. Ubuntu
23.10 and later refuse them until an administrator allows AgentWarden's helper once; setup shows the exact
command and does not run it ([linux.md](linux.md)).

**Uninstall.** While AgentWarden still runs: its entries are taken out of every AI tool, a lockdown is ended
and Guard mode's decoy files are removed. Then start at login, the program and its files go. If a tool cannot
be cleaned up, nothing is removed unless you add `--force`.

## Limits

- Updates are not automatic: get the new source code and run `./setup.sh` again.
- Guard mode and the tray icon are Windows only in this build, so on Linux and macOS setup installs the
  sandbox, the dashboard and the analyst.
- The built-in reference agent needs an npm package. Setup prints the command and does not run npm.
- If AgentWarden cannot start, `--uninstall --force` leaves Guard mode's decoy files and names them; delete
  them by hand. (On Windows, setup deletes unchanged ones itself.)
- An agent that runs in a sandbox is stopped when setup updates AgentWarden.
- The dashboard's address signs you in and is written to `data/wardend.log`, which only you can read.

## Tests

| Test | What it does | Where it runs |
|---|---|---|
| `node tests/setup-unix-check.mjs` | `setup.sh` with stand-ins for cargo and the programs: install, second run, update, another port, start at login, uninstall, folders with spaces, missing cargo, packages or sandbox helper, a tool that cannot be cleaned up, a daemon that cannot start | CI (Linux, macOS), and Git Bash on Windows |
| `bash tests/setup-unix-real.sh NEW_FOLDER PORT` | The real build, installed into a temporary home: the dashboard answers, a second run changes nothing, uninstall leaves only the data | CI (Ubuntu 24.04, macOS) |

Start at login itself is not tried by these tests; its files are tested in `crates/wardend/src/autostart.rs`.
