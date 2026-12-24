# What works on which system

- **Windows 10 and 11** (Home included): the complete product. It is developed and tried out on Windows 11 Home only,
  not yet on Windows 10.
- **Linux and macOS**: Guard mode, the sandbox, the dashboard and the alerts. They are tested on GitHub's Ubuntu 24.04 and
  macOS machines with the real Claude Code, whose AI is a script ([what that proves](TESTING.md#what-ci-proves-and-what-not)).
  Nobody has tried them on their own computer yet.

What a system cannot do is reported as unsupported, not pretended. The dashboard shows this list for your own computer, with
the reason and the fix where there is one: **Settings**, at the end, **What a sandbox can do on this PC**.

## What is not the same as on Windows

What you notice when you use it. The pages about [Linux](features/linux.md) and [macOS](features/macos.md) say why.

Linux and macOS:

- AgentWarden does not start when you log in until you run `./setup.sh --autostart`. While it is not running, nothing is checked.
- After a crash it starts again by itself only with that switched on (Linux: only where systemd does it).
- There is no icon next to the clock and no menu entry. `./setup.sh --open` opens the dashboard.
- Only a waiting question is announced with a notification. Blocked steps and hidden instructions are seen in the dashboard.
- Of the AI tools, only Claude Code was tried there with the real program.
- For a sandbox only Claude Code is found by itself. For another agent you type its command.
- A sandbox stays with the version of Claude Code it was made with. When an update has removed that version, you make a new sandbox.
- An agent in a sandbox gets no connected tools (MCP).
- The test lab has no attack stories. Its pretend attacks and its security test work.
- You type the path of a folder; there is no window to choose it.
- AgentWarden does not update itself. You get the new version and run its `setup.sh`. (On Windows this is built, but waits for a key.)
- The Connections page names a site only when the AI tool named it itself, or when it is Anthropic's.
- Network disks that are mounted are treated like any other disk. One that stops answering can stop the checks too
  ([what to do](LIMITATIONS.md#linux-and-macos)). Windows leaves network drives alone.
- In a sandbox, a program that runs for less than a tenth of a second can be missing in the record
  ([what that means for alerts](LIMITATIONS.md#linux-and-macos)).
- With Node.js from nvm, fnm or volta, `npm` and `npx` do not work in a sandbox.
- A sandbox's Undo leaves out files with a name that Windows does not allow (`aux.c`, `what?.txt`). Guard mode's Undo does not.

Linux only:

- The AI key is in a file that only you can read, not encrypted.
- Ubuntu 23.10 and later need one step by an administrator before a sandbox can start. Guard mode does not need it.
- The limits of a sandbox need systemd. Those for memory and processor were never tried.
- A folder that you give a running sandbox counts from its next start. Taking one back works at once.
- Undo does not bring back access lists, extended attributes, and a group that is not your own.
- Of two names that differ only in capital letters, a sandbox's Undo covers one. Guard mode's Undo covers both.
- The notification needs a desktop and the program `notify-send`.

macOS only:

- There is no processor limit. Memory and the number of programs are checked ten times a second.
- Each change of a sandbox's folders counts from its next start, also when you take one back.
- A sandbox with "Another program" has no network until you allow it under **Technical details**, and again after AgentWarden was
  restarted.
- If AgentWarden crashes, an agent in a sandbox can go on running, and nobody watches it.
- When you have saved an AI key, macOS asks you after every update whether AgentWarden may read it.
- A file that you had locked comes back unlocked with Undo, and Finder tags can be lost.
- The rules do not know the commands that switch off a protection of macOS (`spctl`, `csrutil`, `tccutil`, removing the quarantine
  mark). Only Strict asks about them, and only with `sudo`.
- Cursor's terminal program is reported to run no checks on a Mac.
- macOS may refuse a program that a browser saved. [INSTALL.md](INSTALL.md#linux-and-macos) says what to do.

One thing is better than on Windows: a program that only knows a TCP proxy needs no step by an administrator.

## Each part, by system

- **Working**: used and tested on Windows 11.
- **CI**: covered by tests that pass on GitHub's Ubuntu 24.04 or Mac.
- **Built**: in this build, but not proven end to end on a real system. Parts of it have unit tests.

| Capability | Windows | Linux | macOS |
|---|---|---|---|
| Closed space for each agent | **Working** (AppContainer + Job Object) | **CI** (namespaces, no capabilities, seccomp; no root). Ubuntu 23.10+ needs a [one-time fix](features/linux.md#one-time-fix-on-ubuntu-2310-and-later); until then agents are not started | **CI** (Seatbelt profile per sandbox) |
| Folder permissions | **Working** | **CI**. New grants apply at the next start; taking one back works at once | **CI**. Every change applies at the next start |
| Pause and stop | **Working** | **CI** | **CI**, partial: where macOS cannot be asked which sandbox a process is in, one that detached itself completely can be missed |
| Memory, processor and process limits | **Working** | **CI** for the number of processes; the memory and processor limits are built, but were never tried (cgroup v2). No limits without a systemd user manager, and the dashboard says so | **CI**, partial: AgentWarden checks memory and process count every 100 ms; no processor limit |
| File changes | **Working** | **CI** | **CI** |
| Each file *read* | No (needs administrator rights) | No (needs root) | No (needs a permission from Apple) |
| Program starts and command lines | **Working** | **CI**, partial: checked every 100 ms, so very short ones can be missed | **CI**, partial: the same |
| Terminal output | **Working** | **CI** | **CI** |
| No network except through AgentWarden | **Working** | **CI** | **CI** |
| Programs that only know a TCP proxy | Needs a one-time administrator step | **CI**, no administrator step | **CI**, no administrator step, but a click for each sandbox, again after AgentWarden was restarted |
| AI gateway, activity record, search, export, report | **Working** | **CI**; search and export: the same code | **CI**; search and export: the same code |
| Contents of HTTPS traffic | Not looked at, by design: only site, port, bytes and time | Same | Same |
| High and critical events in the system's log | **Working** (Event Log) | Built (systemd journal) | **CI** (Unified Logging) |
| AI key storage | **Working** (encrypted, DPAPI) | **CI**: a file only you can read, **not encrypted** | **CI** (login Keychain). macOS [asks you](features/macos.md#other-parts) after every update |
| Connections page | **Working**, with the site this PC had looked up for an address | **CI**. No [site names](features/network.md#which-site-an-address-belongs-to) from what the computer looked up: only the sites a tool named itself, and Anthropic's own addresses | **CI**; the same as on Linux |
| Start at login | **Working**: on from the first setup (menu of the icon next to the clock) | Built, **off until you run** `./setup.sh --autostart` | Built, **off until you run** `./setup.sh --autostart` |
| Started again after a crash | **Working** (by the icon) | Built, only with start at login as a systemd service | Built, only with start at login |
| Folders that can never be shared | **Working** | **CI** ([list](features/linux.md#other-linux-pieces)) | **CI** ([list](features/macos.md#other-parts)) |
| Finding agents for a sandbox | **Working**: Claude Code, Codex, Gemini CLI, Aider | **CI**: Claude Code only | **CI**: Claude Code only |
| Window to choose a folder | **Working** | No: type the path | No: type the path |
| Alerts | **Working** (fixed rules; Claude's explanations need an API key and were [never tried with a real one](TESTING.md#tested-with-a-stand-in)) | **CI** (fixed rules) | **CI** (fixed rules) |
| Connected tools (MCP) in their own sandbox | **Working** | No: the agent gets no MCP servers | No: the agent gets no MCP servers |
| Guard mode | **Working** (helps a lot, not a wall) | **CI** with the real Claude Code; the other AI tools were [not run there](features/linux.md#guard-mode-on-linux) | **CI** with the real Claude Code; the other AI tools were [not run there](features/macos.md#guard-mode-on-macos) |
| Attack stories in the test lab | **Working** | No | No |
| Icon next to the clock, and its notifications | **Working** | No. Only a question that waits is announced | No. Only a question that waits is announced |
| Automatic updates | Built, waiting for a publisher key | No | No |
| Virtual machine, screen snapshots, clipboard monitoring | No | No | No |
