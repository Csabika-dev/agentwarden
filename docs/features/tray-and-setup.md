# Tray icon and one-click setup

## What it does

**Setup** installs AgentWarden for your Windows user with one double-click, without administrator rights.
It copies AgentWarden to `%LOCALAPPDATA%\Programs\AgentWarden`, adds it to the Start menu, starts it, and
opens AgentWarden in your browser so you can choose which AI tools to protect. Running Setup again updates or
repairs it. **Uninstall** takes AgentWarden out of every AI tool first, then removes the program.

The **tray icon** sits next to the clock and shows how protection is doing:

| Icon | Means |
|---|---|
| green shield with a tick | Protection is on and nothing needs you. |
| yellow triangle with "!" | Something needs your attention: a question is waiting or was not answered in time, actions were not checked, protection is paused, or a protected tool needs a look. |
| red octagon with a cross | AgentWarden blocked something, or found hidden instructions, in the last 15 minutes and you have not looked yet. |
| dark red padlock with a keyhole | Lockdown is on: sandboxes are paused and no agent can be started. The tooltip says only this, because the tray cannot tell whether this daemon's Guard mode also refuses; the dashboard says that. |
| grey circle with a power sign | AgentWarden is off, starting or stopping. |

Each state has its own shape and mark, not only its own colour. Point at the icon to see the reason in one
sentence, for example "AgentWarden: Claude Code is protected."

Click the icon to open AgentWarden. Right-click it for the menu:

- **Open AgentWarden** (or **Start AgentWarden** when it is off)
- **Pause protection for 15 minutes** / **for 1 hour**. Pausing always ends by itself.
- **Turn protection back on (paused until 14:30)**
- **Stop all sandboxes**: asks first, then stops every running or paused sandbox. Your other AI tools keep
  running. Files and the activity record are kept.
- **Lockdown: stop new actions** while lockdown is off, **End lockdown** while it is on (neither while
  AgentWarden is off or too old to say). Starting does not ask, like the dashboard: it destroys
  nothing, and in an emergency a second is too long. Ending asks first ("Your AI tools can work again
  right away. Sandboxes stay paused until you resume or stop them in AgentWarden."). Pausing is not offered
  during lockdown, because AgentWarden refuses it then.
- **Start with Windows**: Setup turns it on at the first install and says so, because while AgentWarden is off
  nothing your AI tools do is checked. Turn it off here; an update of AgentWarden keeps your choice, and
  the uninstall removes it.
- **Quit AgentWarden**: asks first. AgentWarden stops, so it no longer checks your AI tools until you start it again.

The tray shows a **Windows notification** when AgentWarden blocks an action, when an AI tool read hidden
instructions, when a question waits for your answer, or when nobody answered one in time. It says the same as
the dashboard: "Claude Code was stopped: it wanted to read your SSH keys." Your own "no" gives no
notification. You get at most one every 30 seconds: what happens in between is grouped into the next one ("And 2
more. 1 question is waiting for your answer."). Click the notification to open AgentWarden. Windows holds
notifications back during focus sessions, presentations and full-screen games. (Linux and macOS have no icon next to
the clock; there the service itself announces a question that waits: [Linux](linux.md#guard-mode-on-linux),
[macOS](macos.md#guard-mode-on-macos).)

The tray also keeps AgentWarden running: it starts it, and starts it again if it stops by itself.

## How to use it

**Install**: download `AgentWarden-<version>-windows-x64.zip` from the
[latest release](https://github.com/Csabika-dev/agentwarden/releases/latest), unpack the whole zip and double-click
`Setup.cmd`. The programs are in its `bin\` folder, so nothing is built and Rust is not needed. See
[The download](#the-download) for what Windows says about it.

**Or from the source code**: double-click `Setup.cmd` in the source folder. When the programs are not built yet, Setup
builds them first. This needs Rust, MinGW-w64 and the line
`rustup default stable-x86_64-pc-windows-gnu`, as in [INSTALL.md](../INSTALL.md#windows-build-from-source): without that line
Rust uses Visual Studio's linker, which many PCs do not have. The first build takes a few minutes.

**Remove**: Start menu > AgentWarden > **Uninstall AgentWarden**. It asks whether to delete AgentWarden's
data too (activity record, sandboxes, saved copies for Undo). Answer `yes` to delete it, or press Enter to
keep it.

From a terminal:

```powershell
powershell -ExecutionPolicy Bypass -File .\Setup.ps1                 # install, update or repair
powershell -ExecutionPolicy Bypass -File .\Setup.ps1 -Uninstall      # remove, keep the data
powershell -ExecutionPolicy Bypass -File .\Setup.ps1 -Uninstall -RemoveData
```

| Option | What it does |
|---|---|
| `-Uninstall` | Remove AgentWarden. |
| `-RemoveData` | With `-Uninstall`: also delete the data folder. The sandboxes are removed through AgentWarden first, so their Windows sandbox identities and folder permissions go too. |
| `-Force` | With `-Uninstall`: remove AgentWarden even if an AI tool could not be cleaned up (see below). |
| `-Rebuild` | Build the programs again from the source code. |
| `-NoBrowser` | Do not open AgentWarden at the end. |
| `-Pause` | Wait for Enter before closing (`Setup.cmd` and the Start menu entry use it). |
| `-Quiet` | For tests: the tray shows no notifications, message boxes or browser windows. |
| `-InstallDir`, `-DataDir`, `-StartMenuDir`, `-RunKey`, `-Port` | Where it writes. The defaults are the real places: `%LOCALAPPDATA%\Programs\AgentWarden`, `%LOCALAPPDATA%\AgentWarden`, the Start menu's `AgentWarden` folder, `Software\Microsoft\Windows\CurrentVersion\Run` under `HKEY_CURRENT_USER`, and port 7878 (or the next free one, if another program uses 7878). An update keeps the places of the installation. |

The tray program can also be run by hand:

```
warden-tray [--data DIR] [--port N] [--agent-dir DIR] [--run-key KEY] [--background] [--quiet] [--quit]
```

Its settings come from `install.json` next to it (written by Setup), then from the arguments.
`--background` does not open AgentWarden (used at Windows start). `--quit` asks the running tray for that
data folder to quit and waits until it has (Setup uses it). `--quiet` is for tests: what would have been
shown is written to `tray.log` in the data folder instead.

## How it works

The code is in `crates/warden-tray` (`src/tray.rs` the running tray, `src/look.rs` icon states, menu and
notifications, `src/icon.rs` the icon drawing, `src/daemon.rs` starting and stopping wardend, `src/api.rs`
the API client, `src/win.rs` the Win32 calls) and in `Setup.ps1` / `Setup.cmd`.

**The tray** is a Windows program without a console. Its hidden window owns the icon; a second thread talks
to AgentWarden every 3 seconds (every second while it starts), so a slow answer never freezes the menu.
It reads `GET /api/guard/state` (a notification is about its `alarm` and `pending`) and calls `POST /api/guard/pause` (`{minutes: 15|60}`),
`POST /api/guard/resume`, `GET /api/sandboxes`, `POST /api/sandboxes/{id}/terminate`, `GET /api/lockdown`
(on every look) and `POST /api/lockdown/start` / `end` with `{"by":"tray"}`, with the token
from `<data>\secrets\api.token` (read again on every call, because it changes at every start). It needs no
async runtime and no HTTP library: it sends small HTTP/1.0 requests over a loopback socket.

- **One instance per data folder**: a named lock and window class are derived from the data folder. Starting
  it a second time asks the first one to open AgentWarden.
- **Starting the daemon**: when nothing answers, the tray starts `wardend.exe` from its own folder without a
  window, with its output in `<data>\wardend.log` (the previous run's in `wardend.previous.log`). It writes
  `<data>\wardend.run.json` (pid and port, the same format as `AgentWarden.ps1`), so a tray that starts again
  finds the daemon it started before. It does not start a daemon when another one already holds the data
  folder, or when another program uses the port; the tooltip says so.
- **Restarting**: if the daemon stops by itself, the tray starts it again after 2, 10 and 30 seconds. After
  the third restart within 10 minutes it gives up, says so in a notification, and waits for **Start
  AgentWarden**. The reason is written to `<data>\tray.log`.
- **Stopping**: Quit sends Ctrl+C to the daemon's (hidden) console, so it records that it stopped and closes
  its audit log properly, and ends it after 8 seconds if it is still there (open dashboard pages can keep it
  waiting). A daemon the tray did not start (for example one started with `AgentWarden.ps1`) keeps running.
  When Windows signs out or shuts down, the tray sends Ctrl+Break instead: the daemon records its end just the
  same, but does not wait for open pages. The tray waits less than 3 seconds for it, and does not start it
  again. The daemon asks Windows to be ended after the tray.
- **Icons** are drawn in code at the small-icon size of the screen; the same drawing gives `warden-tray.exe`
  its icon and the name "AgentWarden" (through `windres` at build time). The hidden window's title mirrors
  the icon and tooltip ("AgentWarden (Green): ..."), so tests can read the state back.
- **Start with Windows** writes the value `AgentWarden` = `"<folder>\warden-tray.exe" --background` under
  `HKEY_CURRENT_USER\<run key>`. The tray itself never turns it on: Setup does, at the first install.
- **Next to no CPU**: one small request every 3 seconds; no other timers or animation.

**Setup** (Windows PowerShell 5.1; paths with spaces, brackets and non-ASCII letters work):

1. Uses `bin\` next to the script when every program is in it, or builds into a staging folder with
   `AgentWarden.ps1 -BuildOnly -Bin`. The download has no source code: when one of its programs is missing, Setup
   names it and stops.
2. Writes `install.json` first (to a new file that is then swapped in, so it is never half-written). It marks
   the folder as AgentWarden's: Setup refuses to install into, or later delete, a folder that already has
   other files and no `install.json` with `"product": "AgentWarden"` (another program's `install.json` does
   not count).
3. Copies everything into `<install>\.new` (the programs, `agent\`, `skills\` if present, Setup itself) and takes the
   "came from the internet" mark off these copies.
4. Stops the running version (`warden-tray --quit`, then any of the installation's own programs that are
   still running, by their path and process id). `warden-guard.exe` is left alone, because it runs for a moment
   inside an AI tool.
5. Swaps the files in with `ReplaceFile`, which keeps every file in place at every moment (so an AI tool that
   runs `warden-guard.exe` just then never finds it missing) and works on a running program.
6. Adds the Start menu entries and starts the tray, which opens AgentWarden.

If setup is interrupted, running it again completes it: the staging folder is made again and the swap is
repeated. If it fails or is stopped with Ctrl+C after the old version was stopped, it starts AgentWarden again.
If anything unexpected goes wrong, Setup says what and, when started with `-Pause` (`Setup.cmd`, the Start
menu entry), waits for Enter, so the window does not close before the message can be read.

**Uninstall**:

1. Makes sure AgentWarden runs (starts the tray if needed).
2. For each AI tool from `GET /api/integrations` whose status is `protected` or `needs_attention`, or that has
   the skill, calls `POST /api/integrations/{id}/unprotect` with `{skill: true}`, then reads the list again.
3. If any tool could not be cleaned up, or AgentWarden could not be reached, it **stops without removing
   anything**, names the tools and the reasons, explains that those tools would otherwise try to run a
   program that no longer exists before each action, and lists the settings files. `-Force` removes AgentWarden
   anyway and tells you to remove the `warden-guard` entries from those files by hand.
   When this step is done, `install.json` says so (`"state": "removing"`).
4. Ends a lockdown through AgentWarden (`POST /api/lockdown/end`), because lockdown refuses removing
   a sandbox. With `-RemoveData`: removes the sandboxes through AgentWarden.
5. Stops AgentWarden and deletes `<data>\lockdown.json` if it is still there (an AgentWarden that did
   not answer; the hook program would otherwise still obey a lockdown that nothing can end), then removes "start with Windows",
   the Start menu entries and the program folder
   (`install.json` last), and the data folder if you chose to. If the uninstall is interrupted after step 3,
   running it again finishes it even though the programs it needs to check the AI tools may already be gone.

## The download

`Package.ps1` makes the zip: the programs, Setup, the built-in agent with its npm package, the safety skill, the demo,
`README-FIRST.txt`, AgentWarden's licence and those of the libraries inside the programs. It builds from a committed state, keeps the
paths of the PC that builds it out of the programs, and stops if any file contains that PC's user name, folders or
something that looks like a real key.

- **The programs are not code-signed yet.** Windows will probably warn about a downloaded `Setup.cmd`: "Windows
  protected your PC" (**More info** > **Run anyway**) or "Open File - Security Warning" (**Run**). To check that the
  download is the published one, compare its SHA256 (`Get-FileHash`) with the one on the release page.
- **Setup changes no security setting of Windows.** `Setup.cmd` starts PowerShell with `-ExecutionPolicy Bypass`, which
  counts for that one process. A rule set by an organisation (Group Policy) still wins and can stop Setup.
- **Setup's copies lose the "came from the internet" mark** (the `Zone.Identifier` stream), as with most
  installers. With it, Windows would ask again at every start. The files you unpacked keep theirs.
- **Smart App Control** (Windows 11), where it is on, can block programs that are not signed, without a "Run anyway".
- **Node.js** (20 or newer) is needed only for the built-in agent, the security test lab and the demo. The built-in
  agent's npm package is in the zip.

## Tests

The download: `node tests/package-check.mjs <zip>` searches every file for private text, marks every unpacked file as
downloaded, installs with Rust and the compiler off the PATH, checks the dashboard, a sandbox and the demo, and
uninstalls twice with the command of the Start menu entry: once with only Enter (the data stays, and a new install finds
it again) and once with "yes" (everything is gone). It starts `Setup.cmd` through `cmd.exe`; a double-click in Explorer and what SmartScreen shows then are not
covered.

`cargo test -p warden-tray`: icon shapes differ without colour, tooltip and menu for every state (lockdown
on, off and not known included), paused end
time, notification texts and grouping (one per 30 s; counter resets are not news), restart limits, the API
client against a local test server (token, `X-Warden`, errors), settings from `install.json` and arguments,
the run-file adoption check, and the "start with Windows" value written to and deleted from a test key under
`HKEY_CURRENT_USER\Software\AgentWardenTest`.

End to end (run by hand during development, with temporary folders, `WARDEN_HOME` set to a temporary
folder, port 7896 and `--quiet`): the tray against a real wardend (start, icon present, hidden window, stop all
sandboxes with a real sandbox, start with Windows in the test key, second start, daemon killed and restarted,
quit with a clean daemon stop); the tray against a stand-in guard API (red, yellow, green, grouped
notifications, pause and resume calls); Setup install, update while running with `warden-guard.exe` in use,
interrupted setup run again, a foreign folder refused, uninstall refused when a tool cannot be cleaned up, and
uninstall with and without data.

## Limits (honest)

- Guard mode itself (the light, pause, notifications about blocks) comes from the guard part. Against a
  daemon without it, the tray shows "running, but this version cannot show if protection is on" (yellow) and
  says that pausing is not possible.
- Notifications use the tray icon's notification balloon (shown by Windows 10 and 11 as a notification). They
  were not shown during tests; only their text was checked (`--quiet`). Their look is up to Windows.
- If you stop the daemon some other way (Task Manager, `AgentWarden.ps1 -Stop`), the tray counts that as a
  crash and starts it again. Use **Quit AgentWarden** to stop it.
- "Start with Windows" shows as off if the value points somewhere else. If you switch AgentWarden off in
  Task Manager's startup list, Windows keeps the value but does not run it; the menu still shows it as on.
- Setup does not add AgentWarden to Windows' "Installed apps" list; remove it from the Start menu entry.
- Uninstall cannot clean up AI tools while AgentWarden cannot run (for example when its program is damaged).
  It then refuses, and `-Force` leaves the cleanup of those tools' settings to you.
- The tray opens the dashboard's start page; the page that shows first is up to the dashboard.
