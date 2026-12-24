# Install, update, remove

| System | How |
|---|---|
| Windows 10 and 11 | [Download](#windows-download), or [build from source](#windows-build-from-source) |
| Linux and macOS | [Download](#linux-and-macos), or [build from source](#linux-and-macos-build-from-source) |

Which parts work on which system: [PLATFORMS.md](PLATFORMS.md).
On Windows Server, Claude Code and the built-in agent cannot run commands in a sandbox ([why](LIMITATIONS.md#windows)); Guard mode is
not affected.

## Windows: download

No Rust, no compiler and no administrator rights needed.

1. Download `AgentWarden-<version>-windows-x64.zip` from the
   **[latest release](https://github.com/Csabika-dev/agentwarden/releases/latest)**.
2. Unpack the whole zip (right-click > **Extract All**). Setup does not work from inside the zip.
3. Double-click **`Setup.cmd`** in the folder `AgentWarden-<version>` inside the unpacked folder. If you see two files named
   **Setup**, take the one with the gear wheels. A window with text shows what it does. It installs for your Windows user, adds an icon next to the clock (maybe behind the small arrow **^**) and opens the dashboard.
   The first install also turns on **Start with Windows**; you can turn it off in the menu of the icon. <!-- POLISH-ROUND -->
4. Go on with the [first steps](#first-steps).

**What Windows will probably say.** The programs are not code-signed yet, so Windows does not know who made them: "Windows
protected your PC" > **More info** > **Run anyway**. The release page shows the SHA256 of the zip, so you can check your
download with `Get-FileHash`. Where Windows 11's Smart App Control is on, Windows can block the programs without that choice.
AgentWarden cannot be used there yet; please do not turn Smart App Control off just for this. `README-FIRST.txt` in the zip
says the same in short. What Setup does step by step: [tray-and-setup.md](features/tray-and-setup.md).

## Linux and macOS

No Rust, no compiler and no administrator rights needed. Which download fits your computer? Ask it in a terminal with `uname -sm`:

| It says | Download |
|---|---|
| `Linux x86_64` | `linux-x64` |
| `Linux aarch64` | `linux-arm64` |
| `Darwin arm64` (a Mac with an Apple chip) | `macos-arm64` |
| `Darwin x86_64` (a Mac with an Intel chip) | `macos-x64` |

1. In the terminal, download the file and its checksum. Write your download into the first line:

   ```bash
   F=AgentWarden-{{VERSION}}-linux-x64.tar.gz
   curl -fLO https://github.com/Csabika-dev/agentwarden/releases/download/v{{VERSION}}/$F
   curl -fLO https://github.com/Csabika-dev/agentwarden/releases/download/v{{VERSION}}/$F.sha256
   ```

2. Check it with `sha256sum -c $F.sha256`, on a Mac with `shasum -a 256 -c $F.sha256`. It must say `OK`.
3. Unpack it and install it:

   ```bash
   tar -xzf $F
   cd AgentWarden-{{VERSION}}
   ./setup.sh
   ```

   `README-FIRST.txt` and `setup.sh` are plain text: look into them first if you like. Setup copies the programs into your home
   folder, starts AgentWarden and opens the dashboard. It downloads nothing and never runs `sudo`.
4. **AgentWarden does not start again after a restart.** Until you start it, nothing your AI tools do is checked. To start it when
   you log in, run `./setup.sh --autostart` in the same folder.
5. Go on with the [first steps](#first-steps).

**Linux** needs glibc 2.34 and OpenSSL 3: Ubuntu 22.04, Debian 12, Fedora 36 or newer. If something is missing, setup names the
command that installs it and changes nothing. Ubuntu 23.10 and later do not let AgentWarden make a sandbox until an administrator allows it
once; setup shows the command.

**What macOS may say.** The programs are not signed by a developer that Apple knows. A file fetched with `curl`, as above, starts
like any other program. A file that a browser saved is marked as coming from the internet, and so is everything unpacked from it.
macOS may then refuse to start the programs: "Apple could not verify ...". Choose **Done** there, not **Move to Trash**, and fetch
the file with `curl`. (GitHub's Macs, the only ones it was tried on, started marked programs as well. Your Mac may be stricter.)

All options and folders: [setup-unix.md](features/setup-unix.md).

## Update, repair, remove

| | Windows | Linux and macOS |
|---|---|---|
| **Update** | Download the newer version and run its `Setup.cmd` | Download the newer version and run its `./setup.sh` |
| **Repair** | Run the same `Setup.cmd` again | Run the same `./setup.sh` again |
| **Remove** | Start menu > AgentWarden > **Uninstall AgentWarden** | `~/.local/share/agentwarden/bin/setup.sh --uninstall`, on a Mac `~/"Library/Application Support/AgentWarden/bin/setup.sh" --uninstall` |

An update keeps your settings, sandboxes and records. AgentWarden does not update itself yet ([why](features/updates.md)). When you
remove it, it takes itself out of every AI tool first. On Windows it then asks whether to delete its data too. On Linux and macOS
the data stays unless you add `--remove-data`.

## Windows: build from source

Get the code with [git](https://git-scm.com), or on GitHub with **Code > Download ZIP** and unpack it:

```bash
git clone https://github.com/Csabika-dev/agentwarden
cd agentwarden
```

1. Install the two tools the build needs, in PowerShell:

   ```powershell
   winget install Rustlang.Rustup
   winget install BrechtSanders.WinLibs.POSIX.UCRT
   ```

2. Open a **new** PowerShell window and choose the Rust version that works with the second tool. Without this line
   Rust expects Visual Studio's build tools, and the build stops with a linker error if you do not have them:

   ```powershell
   rustup default stable-x86_64-pc-windows-gnu
   ```

   If you already use Rust for other work, run `rustup override set stable-x86_64-pc-windows-gnu` in the AgentWarden
   folder instead: it counts for that folder only.
3. Double-click **`Setup.cmd`** in the AgentWarden folder. It builds AgentWarden, which takes a few minutes the first
   time, and then installs it like the download.

To run it from the source folder without installing (steps 1 and 2 are needed here too; no icon next to the clock):

```powershell
powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1          # build if needed, start, open the dashboard
powershell -ExecutionPolicy Bypass -File .\AgentWarden.ps1 -Stop    # stop it
```

The dashboard is protected by a token that is new for each run. Use the link the launcher opens; it is also in
`warden-data\wardend.log`.

## Linux and macOS: build from source

Get the code with `git clone` as above, then run the same `./setup.sh` in the AgentWarden folder. There it builds the programs
first, which takes several minutes the first time. It needs Rust and, on Linux, a C compiler and OpenSSL's development files; it
names the command for what is missing.

## First steps

- **Protect the AI tools you already use.** Open the **Protection** page and protect a tool. You can look at every line
  that will be written to its settings before you agree. Then start the tool again: most tools read their settings only when they
  start. Codex also wants you to approve the new hooks yourself ([integrations.md](features/integrations.md#how-to-use-it)).
- **Run an agent in a sandbox.** Click **Run an agent in a sandbox** and choose the agent: Claude Code, another command-line agent
  or the built-in one. Describe the task, and tick the folders and websites it may use.
- **Your AI key.** Claude Code in a sandbox and the built-in agent need an Anthropic API key (**Settings > Anthropic API key**).
  The key stays with AgentWarden; agents never see it. Guard mode needs no key.
  With a key, some things go to Claude ([what leaves this PC](ARCHITECTURE.md#what-leaves-this-pc)).
- **Node.js.** Only the built-in agent, the security test lab and the demo need [Node.js](https://nodejs.org) 20 or newer, and
  the built-in agent also needs one npm package. The downloads have that package in them. Built from source on Windows: install
  Node.js, then run `Setup.cmd` again; it fetches the package. Built from source on Linux and macOS: run `npm ci` in the `agent`
  folder, then `./setup.sh` again.
