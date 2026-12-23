# Install, update, remove

| System | How |
|---|---|
| Windows 10 and 11 | [Download](#windows-download), or [build from source](#windows-build-from-source) |
| Linux and macOS | [Build from source with `setup.sh`](#linux-and-macos) |

Which parts work on which system: [PLATFORMS.md](PLATFORMS.md).

## Windows: download

No Rust, no compiler and no administrator rights needed.

1. Download `AgentWarden-<version>-windows-x64.zip` from the
   **[latest release](https://github.com/Csabika-dev/agentwarden/releases/latest)**.
2. Unpack the whole zip (right-click > **Extract All**). Setup does not work from inside the zip.
3. Double-click **`Setup.cmd`** in the folder `AgentWarden-<version>` inside the unpacked folder. It installs for your
   Windows user, adds an icon next to the clock (maybe behind the small arrow **^**) and opens the dashboard.
   The first install also turns on **Start with Windows**; you can turn it off in the menu of the icon. <!-- POLISH-ROUND -->
4. Go on with the [first steps](#first-steps).

**What Windows will probably say.** The programs are not code-signed yet, so Windows does not know who made them: "Windows
protected your PC" > **More info** > **Run anyway**. The release page shows the SHA256 of the zip, so you can check your
download with `Get-FileHash`. Where Windows 11's Smart App Control is on, Windows can block the programs without that choice.
AgentWarden cannot be used there yet; please do not turn Smart App Control off just for this. `README-FIRST.txt` in the zip
says the same in short. What Setup does step by step: [tray-and-setup.md](features/tray-and-setup.md).

## Update, repair, remove

- **Update:** download the newer version and run its `Setup.cmd`. Your settings, sandboxes and records stay. AgentWarden does not
  update itself yet ([why](features/updates.md)).
- **Repair:** run the same `Setup.cmd` again.
- **Remove:** Start menu > AgentWarden > **Uninstall AgentWarden**. It takes itself out of every AI tool first, and asks
  whether to delete its data too.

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

## Linux and macOS

There is no download for these systems: setup builds from the source code. Get the code with `git clone` as above, then
in the AgentWarden folder:

```bash
./setup.sh                 # build, install for your user and start it; again to update
./setup.sh --uninstall     # remove it, keep settings and records
```

It needs Rust and, on Linux, a C compiler and OpenSSL's development files; it names the command for what is
missing and never runs `sudo` itself. Ubuntu 23.10 and later need a one-time fix before sandboxes can start; setup
shows the command. All options and folders: [setup-unix.md](features/setup-unix.md).

## First steps

- **Protect the AI tools you already use (Windows).** Open the **Protection** page and protect a tool. You can look at every line
  that will be written to its settings before you agree. Then start the tool again: most tools read their settings only when they
  start. Codex also wants you to approve the new hooks yourself ([integrations.md](features/integrations.md#how-to-use-it)).
- **Run an agent in a sandbox.** Click **Run an agent in a sandbox** and choose the agent: Claude Code, another command-line agent
  or the built-in one. Describe the task, and tick the folders and websites it may use.
- **Your AI key.** Claude Code in a sandbox and the built-in agent need an Anthropic API key (**Settings > Anthropic API key**).
  The key stays with AgentWarden; agents never see it. Guard mode needs no key.
  With a key, some things go to Claude ([what leaves this PC](ARCHITECTURE.md#what-leaves-this-pc)).
- **Node.js.** Only the built-in agent, the security test lab and the demo need [Node.js](https://nodejs.org) 20 or newer, and
  the built-in agent also needs one npm package. The Windows download has that package in it. Windows, built from source: install
  Node.js, then run `Setup.cmd` again; it fetches the package. Linux and macOS: run `npm ci` in the `agent` folder, then
  `./setup.sh` again.
