# What works on which system

- **Windows 10 and 11** (Home included): the complete product. It is developed and tried out on Windows 11 Home only,
  not yet on Windows 10.
- **Linux and macOS**: the sandbox, the dashboard and the alerts. The sandboxes pass their tests on GitHub's Ubuntu 24.04 and
  macOS machines ([what that proves](TESTING.md#what-ci-proves-and-what-not)) and have not been tried on anybody's own computer.

What a system cannot do is reported as unsupported, not pretended. The dashboard shows this list for your own computer, with
the reason and the fix where there is one: **Settings**, at the end, **What a sandbox can do on this PC**.

- **Working**: used and tested on Windows 11.
- **CI**: covered by the sandbox tests that pass on GitHub's Ubuntu 24.04 or Mac.
- **Built**: in this build, but not proven end to end on a real system. Parts of it have unit tests.

| Capability | Windows | Linux | macOS |
|---|---|---|---|
| Closed space for each agent | **Working** (AppContainer + Job Object) | **CI** (namespaces, no capabilities, seccomp; no root). Ubuntu 23.10+ needs a [one-time fix](features/linux.md#one-time-fix-on-ubuntu-2310-and-later); until then agents are not started | **CI** (Seatbelt profile per sandbox) |
| Folder permissions | **Working** | **CI**. New grants apply at the next start; taking one back works at once | **CI**. Every change applies at the next start |
| Pause and stop | **Working** | **CI** | **CI**, partial: where macOS cannot be asked which sandbox a process is in, one that detached itself completely can be missed |
| Memory, processor and process limits | **Working** | Built (cgroup v2); no limits without a systemd user manager, and the dashboard says so | **CI**, partial: AgentWarden checks memory and process count every 100 ms; no processor limit |
| File changes | **Working** | Built | Built |
| Each file *read* | No (needs administrator rights) | No (needs root) | No (needs a permission from Apple) |
| Program starts and command lines | **Working** | **CI**, partial: checked every 100 ms, so very short ones can be missed | **CI**, partial: the same |
| Terminal output | **Working** | **CI** | **CI** |
| No network except through AgentWarden | **Working** | **CI** | **CI** |
| Agents that only know a TCP proxy | Needs a one-time administrator step | **CI**, no administrator step | **CI**, no administrator step |
| AI gateway, activity record, search, export, report | **Working** | Built (the same code) | Built (the same code) |
| Contents of HTTPS traffic | Not looked at, by design: only site, port, bytes and time | Same | Same |
| High and critical events in the system's log | **Working** (Event Log) | Built (systemd journal) | **CI** (Unified Logging) |
| AI key storage | **Working** (encrypted, DPAPI) | Built: a file only you can read, **not encrypted** | Built (login Keychain; that test is not run on CI) |
| Connections page | **Working** | Built | **CI** |
| Start at login | **Working** (menu of the icon next to the clock) | Built (`./setup.sh --autostart`) | Built (`./setup.sh --autostart`) |
| Folders that can never be shared | **Working** | Built ([list](features/linux.md#other-linux-pieces)) | Built ([list](features/macos.md#other-parts)) |
| Alerts | **Working** (fixed rules; Claude's explanations need an API key and were [never tried with a real one](TESTING.md#tested-with-a-stand-in)) | Built (the same code) | Built (the same code) |
| Connected tools (MCP) in their own sandbox | **Working** | No: the agent gets no MCP servers | No: the agent gets no MCP servers |
| Guard mode | **Working** (helps a lot, not a wall) | No | No |
| Icon next to the clock | **Working** | No | No |
| Automatic updates | Built, waiting for a publisher key | No | No |
| Virtual machine, screen snapshots, clipboard monitoring | No | No | No |
