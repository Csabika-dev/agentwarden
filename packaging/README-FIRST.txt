AgentWarden @VERSION@ for Windows (64-bit)
A security layer between AI agents and your computer.
https://github.com/Csabika-dev/agentwarden      (built from commit @COMMIT@)
Tried on Windows 11 only. It is made for Windows 10 too, but was not tried there.

INSTALL
1. Unpack the whole zip first (right-click > Extract All). Setup does not work from
   inside the zip.
2. Double-click Setup.cmd in the folder AgentWarden-@VERSION@ inside the unpacked folder.
   It installs for your Windows user only. It needs no administrator rights, no Rust and
   no compiler, and it builds nothing.
3. AgentWarden opens in your browser, and its icon is next to the clock (maybe behind the
   small arrow ^). Open the Protection page and choose which AI tools to protect. Setup
   itself changes no AI tool.
4. AgentWarden starts with Windows, so your AI tools are checked after a restart too. Turn
   that off in the menu of its icon.

WHAT WINDOWS WILL PROBABLY SAY
These programs are NOT code-signed yet, so Windows does not know who made them. It will
probably warn you. The exact words can differ from these:
- "Windows protected your PC": click "More info", then "Run anyway".
- Or "Open File - Security Warning" (unknown publisher): click "Run".
Check the download first if you like. In PowerShell, in the folder with the zip:
    Get-FileHash .\AgentWarden-@VERSION@-windows-x64.zip
The result must be the SHA256 on the release page. Capital or small letters make no
difference.
- If Smart App Control is on (Windows 11), Windows can block the programs without a
  "Run anyway". AgentWarden cannot be used there yet. Please do not turn Smart App
  Control off just for this.
Setup changes no Windows security setting. PowerShell's script rule is lifted for
Setup's own window only. Setup copies the programs without the "came from the internet"
mark, so Windows should not ask again each time AgentWarden starts.

NODE.JS (optional)
Protecting your AI tools, the dashboard and Claude Code in a sandbox do not need Node.js.
The built-in agent, the security test lab and the demo need Node.js 20 or newer:
    winget install OpenJS.NodeJS.LTS
Everything else they need is in this folder.

DEMO (needs Node.js; works without installing)
Open PowerShell in this folder:
    powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Port 7879
A scripted agent obeys a hidden instruction in a real sandbox. What the agent tries is
scripted; the sandbox, the refusals and the activity record are real.
Press Enter in the PowerShell window to start the agent. AgentWarden keeps running
afterwards; the window shows the command that stops it.

REMOVE
Start menu > AgentWarden > Uninstall AgentWarden. It takes AgentWarden out of your AI
tools first, and asks whether to delete its data too.

GOOD TO KNOW
- Protection (Guard mode) asks before risky actions of the AI tools you use. It helps a lot, but
  it is not a wall: a script that a tool starts is not checked.
- A sandbox is enforced by Windows. Use one for projects you do not trust.
- This version does not update itself. For a newer one, download it and run its Setup.cmd:
  https://github.com/Csabika-dev/agentwarden/releases
- AgentWarden is free software under the GNU General Public License, version 3 (LICENSE.txt),
  without any warranty. Its source code: https://github.com/Csabika-dev/agentwarden/tree/v@VERSION@
- Licences of the libraries inside the programs: THIRD-PARTY-LICENSES.txt
