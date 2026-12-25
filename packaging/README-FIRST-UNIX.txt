AgentWarden @VERSION@ for @SYSTEM@
A security layer between AI agents and your computer.
https://github.com/Csabika-dev/agentwarden      (built from commit @COMMIT@)
@CHECKED@

INSTALL
In a terminal, in this folder:
    ./setup.sh
It installs AgentWarden for your user only, starts it and opens the dashboard in your browser.
It needs no administrator rights, no Rust and no compiler, and it downloads nothing. Setup
itself changes no AI tool.
Setup is a text file: look into it first if you like. Its options: ./setup.sh --help
AgentWarden does not start again after a restart. Until you start it, nothing your AI tools do is
checked. To start it when you log in:
    ./setup.sh --autostart
To check the download itself, in the folder with the file:
[linux]     sha256sum -c @NAME@.tar.gz.sha256
[macos]     shasum -a 256 -c @NAME@.tar.gz.sha256

[linux] WHAT IT NEEDS
[linux] - glibc 2.34 or newer. Ubuntu 22.04, Debian 12, Fedora 36 and everything newer have it.
[linux] - OpenSSL 3 (libssl.so.3), which most systems have.
[linux] If something is missing, setup says what, shows the command that installs it, and changes
[linux] nothing.
[linux] - Ubuntu 23.10 and newer let no program make a sandbox until an administrator allows it once.
[linux]   Setup shows the command. Until then everything works except running agents in sandboxes.
[macos] WHAT MACOS MAY SAY
[macos] The programs are not signed by a developer that Apple knows. If you fetched the file with curl,
[macos] macOS starts them like any other program. A file that a browser saved is marked as coming from
[macos] the internet, and so is everything you unpack from it: macOS may then refuse to start them
[macos] ("Apple could not verify ..."). Choose Done there, not Move to Trash, and fetch the file in
[macos] the Terminal with curl, as shown here:
[macos]     https://github.com/Csabika-dev/agentwarden/blob/main/docs/INSTALL.md#linux-and-macos

NODE.JS (optional)
The dashboard and Claude Code in a sandbox do not need Node.js. The built-in agent and the
security test lab need Node.js 20 or newer. Everything else they need is in this folder.

UPDATE, REPAIR, REMOVE
- A newer version: download it, unpack it and run its setup.sh. Settings and records stay. This
  version does not update itself.
- Repair: run the same setup.sh again.
- Remove: setup shows the command at the end:
[linux]       ~/.local/share/agentwarden/bin/setup.sh --uninstall
[macos]       ~/"Library/Application Support/AgentWarden/bin/setup.sh" --uninstall
  It takes AgentWarden out of your AI tools first. Your settings and records stay, unless you
  add --remove-data.

GOOD TO KNOW
[linux] - A sandbox is enforced by the Linux kernel. Use one for projects you do not trust.
[macos] - A sandbox is enforced by macOS. Use one for projects you do not trust.
- The Protection page shows which AI tools can be protected on this system. Protection asks
  before risky actions. It helps a lot, but it is not a wall: a script that a tool starts is
  not checked.
- Newer versions: https://github.com/Csabika-dev/agentwarden/releases
- AgentWarden is free software under the GNU General Public License, version 3 (LICENSE), without
  any warranty. Its source code: https://github.com/Csabika-dev/agentwarden/tree/v@VERSION@
- Licences of the libraries inside the programs: THIRD-PARTY-LICENSES.txt
