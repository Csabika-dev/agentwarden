# Protection for the AI tools on your computer

## What it does

AI coding tools such as Claude Code, Codex or Cursor let you add a "hook": a program the tool starts before
and after each step, and whose answer decides whether the step goes ahead. AgentWarden uses this to check
what a tool is about to do on your PC, without putting the tool in a sandbox.

This feature finds the AI tools installed on your PC and connects each one to AgentWarden's helper program
(`warden-guard`, part of Guard mode). It can also give the tool the
[safety skill](safety-skill.md), a short text that tells the AI how to work carefully.

| Tool | Where AgentWarden writes (`~`: your home folder, on Windows `%USERPROFILE%`) | How well it is covered | Tried with the real program on |
|---|---|---|---|
| Claude Code | `~/.claude/settings.json` | Best | Windows, Linux, macOS |
| Codex (terminal and desktop app) | `~/.codex/hooks.json` | Partial. You must approve the hooks in Codex yourself | Windows, in a terminal |
| GitHub Copilot (terminal and VS Code) | `~/.copilot/hooks/agentwarden.json` | Partial | Windows, in a terminal, not in VS Code |
| Gemini CLI | `~/.gemini/settings.json` | Partial. Only in folders you trust in Gemini CLI | Windows |
| Cursor / Grok Build (app, `cursor-agent`) | `~/.cursor/hooks.json` | Partial | no system |
| Antigravity | `~/.gemini/config/hooks.json` | Partial | no system |
| Grok Build in the terminal (`grok`) | `~/.grok/hooks/agentwarden.json` | Partial | no system |
| ChatGPT (app and website), Claude desktop app (ordinary chat) | nothing | Not supported: they have no hooks | |

"Tried" means: the real program in a terminal, with a script in the place of the AI
([versions, and what that leaves open](../TESTING.md#tested-with-a-stand-in)). On a system that is not named there, the
settings follow the same formats, and the tool's page says "not yet on Linux" or "not yet on macOS".
Cursor, Antigravity and Grok Build carry the label **"Built from the tool's documentation; not yet tested with
the real program."** That is meant literally: their formats were taken from published documentation and source,
and none of these three programs was run.

A connected tool is "checked", not "sealed". Each tool leaves gaps, and the page lists them for every tool in
plain words under **Details and limits**. Read them before you rely on the protection.

## How to use it

Open the **Protection** page (or **AI tools** in the sidebar while the Protection page is not there). Each
tool that was found has a row with its status in words:

- **Protected**: the tool starts AgentWarden's check before each step.
- **Not protected**: the tool is installed and not connected.
- **Needs your attention**: the connection was set up but does not work right now, or works but is out of
  date (for example after you changed the Guard mode profile). The row says which, and what to do.
- **Not supported yet**: AgentWarden cannot check this tool. The row says why.

**Protect** shows exactly what will be written, file by file: added lines are marked `+`, and the rest of
your file is shown around them. What looks like a key or password in your settings is shown as `[hidden]`:
a value under a name such as key, token, secret or password, a password inside an address
(`postgres://user:password@host`), and keys in the forms the AI gateway knows. A secret under a name that
says nothing, in a form of its own, is not recognised, so look before you share a screenshot. Nothing is
changed until you confirm. A tick box decides whether the safety skill is added too.

**Remove protection** shows what will be taken out and removes exactly AgentWarden's own lines. If
AgentWarden created the file and nothing else is in it, the file is deleted again; a file you already had
is left with your content, byte for byte. That includes an empty `"hooks": {}` you had before: AgentWarden
remembers which lists it added itself (`<data>/integrations/created.txt`) and takes away only those.

**Protect 3 AI tools** (the big button while nothing is protected) and **Protect all** do the same for every
installed tool that is not protected yet, again with every file. The question starts with three plain sentences;
**Show every line** under each tool opens the exact lines. Where existing lines would be removed, they are open
from the start.

After protecting, a list says what is left to do in each tool. It stays until you close it. Most tools read
their settings only when they start, so close a tool that is open and start it again. Three need more:

- **Codex** ignores new hooks until you approve them. Start it in a terminal: it says "Hooks need review".
  Choose "Review hooks", check that the new entries start `warden-guard`, and press `t` to trust them.
  (Later: type `/hooks`. In the desktop app: Settings, then Hooks.) AgentWarden never approves them for you;
  until you do, the row stays on "Needs your attention". The same happens again after every change to the
  entries, for example when you choose another profile and click Protect: Codex skips a changed hook until you
  approve it again.
- **Gemini CLI** may ask whether you trust the folder. After "Don't trust" it runs none of AgentWarden's checks
  there.
- **Copilot** does not show AgentWarden's questions. While it only says "Working", look in AgentWarden.

If a tool stops working after AgentWarden was removed or moved, its settings still name a helper program
that is gone. Most tools then go on without the check. Cursor on Windows is the exception: it can refuse every step.
To get out of it, click **Remove protection** for that tool. If AgentWarden is gone altogether, open
`~/.cursor/hooks.json` in an editor and delete the entries whose command contains
`warden-guard`, or copy your file back from `<data>/integrations/backups/`.

## How it works

The code is in `crates/wardend/src/integrations/`, one file per tool. Each file holds three things:

1. **Detection**: whether the tool's settings folder, its program or its package is where its installers put it
   (`places.rs` for Linux and macOS). No tool is ever started to ask.
2. **The settings writer**: the entries for that tool's hook file.
3. **The dialect** (`guard::Dialect`): how to read that tool's hook messages and how to answer in its
   format. Claude Code's dialect belongs to Guard mode itself.

Shared parts: `jsonedit.rs` changes a JSON file in place, `hookfile.rs` adds and removes hook entries,
`shell.rs` writes the command line, `payload.rs` holds what the dialects have in common.

### Changing a settings file

- The file is never rewritten from scratch. `jsonedit.rs` inserts or removes text at the right place and
  leaves every other byte alone: your comments, your order of keys, your indentation, your line endings.
- After the change the file is read back. If anything except AgentWarden's own entries differs from
  before, the change is thrown away and the file is not touched.
- A file that cannot be read as settings (damaged, wrong encoding, unexpected shape, larger than 1 MB) is
  refused with a message. It is not repaired and not overwritten.
- Just before a file is written it is read once more. If another program saved it in the meantime, the
  change is refused ("try again") instead of undoing that program's save.
- A settings file that is a link (to a dotfiles folder, say) stays a link: the file it leads to is changed.
- Before anything is written, every file that will change is copied to
  `<data>/integrations/backups/<time>-<tool>-protect|remove/`, with an `index.txt` that says where each
  copy came from. The 40 newest backups are kept, and the one just made is never among those thrown away.
- Files are written through a temporary file and a rename, so each file is either the old or the new
  version. Protecting can change two files (the settings and the skill). If the second cannot be written,
  the first stays changed; the message says so, the list shows the result, and the event records which
  files were written and what failed.
- Changes are made one at a time, also when a request is abandoned halfway (a closed browser tab).
- Protecting twice gives the same file. An entry that is already right is left where it is.
- "AgentWarden's own entries" are the ones that start `warden-guard hook <tool id> …`. Nothing else is
  ever removed.

### The command line

Every entry runs `<path to warden-guard> hook <tool id> <event>`. How that is written depends on the
shell the tool uses. On Windows a quoted path alone is only a piece of text to PowerShell: it prints the path
and reports success, and the check would silently not run.

| Tool on Windows | Runs the command through | Form written |
|---|---|---|
| Claude Code | nothing (program and arguments) | `"command": "<path>", "args": ["hook", "claude-code", "<event>"]` |
| Codex, Grok terminal | PowerShell, other shells as fallback | the bare path if it needs no quotes, otherwise `& '<path>' hook …` |
| Copilot | PowerShell | `& '<path>' hook copilot <event>; exit $LASTEXITCODE` (with a guard for a missing program) |
| Gemini CLI | PowerShell | `& '<path>' hook gemini <event>` |
| Cursor | PowerShell, inside Cursor's own wrapper | the bare path with forward slashes, otherwise `& '<path>' hook …` |
| Antigravity | the Windows command prompt | `"<path>" hook antigravity <event>` |

Antigravity is the one case that cannot always work: the command prompt cannot start a program from a
folder whose name contains `& ( ) < > @ ^ | % ; , =` (this includes `Program Files (x86)`). AgentWarden
then refuses to protect Antigravity and says why, instead of writing an entry that would never run.

On Linux and macOS there is one form for all shells: `'<path>' hook <tool id> <event>`, in single quotes, and a quote in
the path as `'\''`. It was started by a stand-in through each of these shells, not by the tools themselves (except Claude
Code):

| Tool on Linux and macOS | Runs the command through | Form written |
|---|---|---|
| Claude Code | nothing (program and arguments) | `"command": "<path>", "args": ["hook", "claude-code", "<event>"]` |
| Codex | your own shell, when it is sh, bash or zsh | `'<path>' hook codex <event>` |
| Copilot | bash; VS Code's "Local" sessions: `/bin/sh` | `'<path>' hook copilot <event>`; before a step with an addition that tells a missing program from a "no" |
| Gemini CLI | bash | `'<path>' hook gemini <event>` |
| Grok terminal | sh | `'<path>' hook grok <event>` |
| Cursor, Antigravity | not said in their documentation; started through sh in the tests | `'<path>' hook …` |

### What the dialects do

For each tool the dialect turns a hook message into one of: a shell command, a file read, a file write, a
file deletion, a web address, a web search, a call to a connected tool (MCP), or "something else". After a
step it hands over what the AI is about to read. Guard mode decides; the dialect writes the answer.

- AgentWarden never loosens a tool's own permission system. "Go on" is written as "no opinion" in each
  tool's format, so the tool still asks you where it would have asked anyway.
- Only Claude Code can put a question to you itself. For the other tools Guard mode asks you and holds the
  hook meanwhile, then answers "refuse" or "go on". The time limit written into those tools' settings
  leaves room for that (120 seconds before a step). Where Claude Code has no question of its own (bypass
  mode, commands a skill runs while it loads) Guard mode asks as well: its entries give the check 150
  seconds, and the question stands for two minutes.
- Entries of an earlier AgentWarden that still do their job stay as they are and count as protected
  (`Tool::earlier`). `update` in the tool's entry then says in one sentence what new ones would bring, and
  the page offers **Update the check**, which is the same as Protect. Claude Code's entries of 0.2.1 and
  older have 30 seconds: a question of AgentWarden waits 20 seconds with them. The entries 0.2.1 wrote for
  Copilot and Gemini CLI check every step; new ones also record what you asked for and when a session ends. For
  Codex they add only the end of a session, and Codex then asks you to approve the check once more.
- "Stop if the check fails" (`onFailure`, `failClosed`, the exit-code guard for Copilot) is written only
  when the **Strict** profile is chosen. Otherwise a broken or missing check must not stop your tool.
- A message AgentWarden cannot read is never treated as "allowed" where the tool would then act on it:
  Copilot calls with unreadable arguments are refused, and so is a web fetch that names several addresses
  at once (AgentWarden checks one address at a time). An address is found whatever stands in front of it
  (`[https://…`, `see:https://…`, `HTTPS://…`) and is handed to Guard mode whole, including a
  `user@` part, so that Guard mode judges the real host.
- A file tool whose message names no file in a place AgentWarden knows is handed to Guard mode as a
  command with the whole message as its text, not as "a file read of nothing".
- Searching and listing tools (grep, glob, list directory) are handed over as a read of every place they name,
  each with every file filter they name. A filter that can match a file with keys (`*.pem`, `{.env,x}`) is judged
  like that file; everyday ones (`*.ts`, `src/**/*.rs`) stay quiet. A search of a whole folder without a filter is
  judged by the folder: it can still show the AI a line from a file with passwords.
- A tool AgentWarden does not know at all is handed over as "something else": refusing those would stop every
  planning, to-do and newly added tool.
- Cursor blocks a step when a hook answers nothing, so Cursor always gets a complete answer. Its Windows
  wrapper puts a byte order mark in front of the message; the dialect reads it anyway.

### Noticing when protection stops working

The list is worked out fresh each time it is requested. A tool counts as protected only if

- its file holds every one of AgentWarden's entries **exactly as AgentWarden would write them now**, or
  exactly as an earlier version wrote them (`Tool::earlier`, on Windows only: earlier versions had no Guard mode
  elsewhere): matcher, command, time limit and every other member. An entry that still starts `warden-guard`
  but has another matcher, a word added after the command or `"async": true` may check nothing, so it is
  reported as changed and not counted;
- the program the entries point to exists;
- no setting of the tool switches hooks off, and the tool does not ignore its settings file (below for Claude Code);
- for Codex: Codex holds an approval for each entry as it is now (see below).

Otherwise the row says "Needs your attention" with the reason and the next step. Three kinds are told
apart: something that worked and stopped (recorded once as `integration.broken`, not once per look at the
list), a step only you can take (Codex's approval), and a check that still runs but is out of date (written
for another profile, or new entries that wait for Codex's approval while the one that checks each step is
approved). In the last case `level` stays what it was, because the tool is still checked: it counts as
protected, lockdown reaches it, and the Protection page offers *Protect again* instead of a warning that
nothing is checked. That is how it is after you change to Strict or back.

An entry that starts another copy of AgentWarden (a second installation, or a folder you unpacked) is not
this copy's check. If that copy is running, it decides and asks; if it is not, nobody does. The row says
which of the two it is, `level` is `none`, and *Protect* points the tool at this copy.

AgentWarden's own demo (`Demo.ps1`) runs beside the AgentWarden you use, with data of its own. It leaves
your AI tools alone: the list says so for every tool, every request that would change one is refused with
409, and it does not write the file that tells the hook program where to ask.

AgentWarden remembers which tools you protected (`<data>/integrations/protected.txt`). If the entries of
such a tool are gone without "Remove protection" (the tool rewrote its settings, an old copy of the file
was put back, or something wanted the check out of the way), the row does not fall back to "Not protected"
without a word: it says the check is no longer there, and that is recorded as `integration.broken`.

A problem is noticed when something asks for the list. The light is made from it, so an open dashboard and, on
Windows, the icon next to the clock do that every few seconds. There is no other watcher: on Linux and macOS nothing is
noticed while no dashboard is open.

### Claude Code without AgentWarden

Claude Code decides which hooks it runs. Two things make it run none of AgentWarden's. Both turn the light yellow,
with the file and what to do in it. What follows was tried with the real Claude Code 2.1.337 on Windows
([the list](../tool-facts/claude.md#tried-with-the-real-program-when-no-hook-runs)).

**Your own settings file.** Claude Code ignores the whole file, and with it every hook, when the file says
`"disableAllHooks": true`, when it is not strict JSON (one comment or one comma too many is enough), and when one of
many values has the wrong form. AgentWarden's own reader forgives comments and commas, so it reads the file once more
the way Claude Code does (`claudefile.rs`). The tool then "needs your attention", and `gap` says in one sentence why
nothing is checked. What Claude Code accepts stays quiet: a byte order mark, UTF-16 with one, a name it does not know,
a permission rule with a typing mistake. AgentWarden itself writes only into a file that is saved as UTF-8.

**A project's settings.** `"disableAllHooks": true` in `.claude/settings.json` or `.claude/settings.local.json` of the
folder Claude Code is started in goes before your own settings (and the local file before the other one). No hook runs
there, so nothing tells AgentWarden. It looks by itself (`projects.rs`):

- *At which projects*: those of its own sessions and project checks, the home folder, the folders Claude Code worked in
  lately (its session files in `~/.claude/projects` say where they began), and those in its list `~/.claude.json`. At
  most 300.
- *How*: in the background, at most every ten seconds, while something asks for the light. It reads only those two
  files, only to find that setting, and only up to 4 MB. It follows a link only inside the project (in your home folder
  the links are your own). A larger file, and one that a link out of the project leads to, is not read: then the light
  says that Claude Code *may* work without AgentWarden there. On Windows it stays on this computer's own disks; on
  Linux and macOS a network disk that is mounted counts as one. A folder that does not answer for 20 seconds is left out until it does.
- *What you see*: the light names the project, and "Needs your decision" has a row with the file and the line. The tool
  stays "Protected", because it is checked everywhere else, and Protect would change nothing in that project.
- **This is on purpose** takes the project out of the light. Its name stays under the tool, and "Details and limits"
  has **Warn me again**. The folders you chose are in `<data>/integrations/on-purpose.txt`.
- When the setting is gone, the warning goes by itself.

If you may not change the project's file, write `{ "disableAllHooks": false }` into its `.claude/settings.local.json`:
that one goes first, and Claude Code is checked there again. Your other settings can stand beside it. With one that
AgentWarden does not know the light stays yellow and says "may work": a wrong value there makes Claude Code pass over
the whole file, and then the project's file counts.

### Codex's approval

Codex stores an approval per hook in `~/.codex/config.toml`, under a name made of the hook
file, the event and the entry's position, with a hash AgentWarden cannot read back into an entry.
AgentWarden only reads that file. It counts Codex as approved when there is an approval, not switched
off, under the exact name of each of its entries. An approval that was already there when AgentWarden
changed the hook file belongs to what was there before (the old entry, or a hook of your own that had
that position), so AgentWarden notes it in `<data>/integrations/codex-approvals.txt` and does not count
it for the new entry. When you approve again, Codex stores a new hash and the row turns to "Protected".

### Files that can switch a check off

Some tools keep the switch for hooks, or the approval, in another file than the hooks themselves:
Codex's `config.toml`, Copilot's `~/.copilot/settings.json` and VS Code's `Code/User/settings.json`
(in `%APPDATA%`, on Linux in `~/.config`, on macOS in `~/Library/Application Support`). While such a tool is
protected, `managed_paths()` names these
files too, so Guard mode keeps the tools it checks from changing them. The price: a protected Copilot or
Codex can then not edit those settings files for you either; you change them yourself.

### API

| Request | Answer |
|---|---|
| `GET /api/integrations` | one entry per tool: `id`, `name`, `icon`, `installed`, `status`, `level`, `checks`, `limits`, `next_step`, `too_old` (why Protect would refuse the version that is installed, or null), `update`, `gap` (why the tool works without AgentWarden everywhere, or null), `unchecked` (the projects in which it does: `[{name, folder, file, line, unsure, on_purpose}]`; `name` is empty for the home folder; `unsure` is null, or why it only may do so: `too_large` and `elsewhere`, behind a link out of the project (`line` is null for both: the file was not read), or `local`: `settings.local.json` may switch the checks on again), `files`, `skill`, plus `best_level`, `built_from_docs` (it was tried nowhere), `tested_on` (the systems it was tried on: `["Windows"]`), `restart_hint`, `why` (what the state means in one sentence where the status alone would mislead, or null) |
| `POST /api/integrations/{id}/preview` `{skill, remove}` | `{files: [{path, exists, before, after}]}`; secrets hidden; nothing is written |
| `POST /api/integrations/{id}/protect` `{skill}` | the tool's entry |
| `POST /api/integrations/{id}/unprotect` `{skill}` | the tool's entry |
| `POST /api/integrations/{id}/on-purpose` `{folders, on_purpose}` | the tool's entry; only folders that are in `unchecked` (409 otherwise) |
| `POST /api/integrations/protect` `{ids, skill}` | `[{id, ok, error}]`; without `ids`: every installed tool |

`status` is `protected`, `off`, `not_installed`, `needs_attention` or `not_supported`. `level` is what is in
effect now: `full`, `partial`, `advice` (only the skill) or `none`; `best_level` is what protecting can
reach for that tool. `skill` defaults to `true`. Only the dashboard user may change anything.

For other parts of the daemon: `integrations::dialect(id)`, `integrations::hold_seconds(id)` (how long
Guard mode may hold a tool's hook while it asks you), `integrations::managed_paths()` (the files and
folders above, for self-protection), `integrations::list(app)` and `integrations::checked_and_waiting(&list)`
(the tools that are checked right now, and those that need something from you; a tool can be both).

### Events

| Event | When | Details |
|---|---|---|
| `integration.protected` | something was written for a tool | `tool_id`, `tool`, `files`, `skill`, `level`, `status`, `next_step`; `failed` if a later file could not be written |
| `integration.removed` | AgentWarden's entries were taken out | `tool_id`, `tool`, `files`, `skill`; `failed` if a later file could not be changed |
| `integration.broken` | protection that was set up stopped working | `tool_id`, `tool`, `problem`, `next_step` |
| `integration.project_off` | a project was found in which the tool works without AgentWarden (not again until that has ended or the service was restarted) | `tool_id`, `tool`, `project`, `file`, `line` |
| `integration.on_purpose` | you said that this is on purpose, or took it back | `tool_id`, `tool`, `project`, `file`, `on_purpose` |

`hz_integrations.rs` turns them into sentences such as "You switched on protection for Gemini CLI:
AgentWarden now checks what it does before it happens. Some gaps remain; the Protection page lists them."

## Testing

- `cargo test -p wardend integrations::` (about 100 tests). The dialects are tested with the messages and
  answers from [tool-facts](../tool-facts/): shell, file write, file read, web, MCP; before and after a step;
  allow, refuse and ask; both shapes Copilot sends; a byte order mark for Cursor.
- `integrations/hooktest.rs` compiles a tiny stand-in program, copies it as `warden-guard` into folders with
  awkward names (spaces, brackets, `&`, `'`, a curly `’`, `;`, `$`, non-ASCII letters; on Linux and macOS also `"`,
  `\`, `*` and `?`) and runs each tool's exact command under the shell that tool uses, hidden. On Windows: directly,
  Windows PowerShell with each tool's arguments and suffix, Cursor's wrapper, and the command prompt. On Linux and
  macOS (`hooktest/unix.rs`): directly, sh, bash, zsh, dash and fish. It checks that the program started, got
  the message byte for byte, and that its answer and exit code came back. This is how the `; , =` problem
  with the command prompt was found.
- `integrations/tests.rs` protects and unprotects every tool in a made-up home folder and compares the
  files byte for byte. No test reads your real home folder.
- `node tests/integrations-e2e.mjs <data dir> <port> <home dir>` (66 checks) talks to a running test
  daemon that was started with `WARDEN_HOME=<home dir>` and a stand-in `warden-guard` next to it:
  preview, protect and remove byte for byte, a changed entry, a check that vanished, Codex's approvals, a
  change of profile, a failure halfway, damaged and oversized files, protect all. It stops before it
  changes anything if the daemon does not work in that folder.
- `tests/codex-real-e2e.mjs`, `tests/copilot-real-e2e.mjs` and `tests/gemini-real-e2e.mjs` start the real
  programs in a made-up home folder, with a script that plays the AI and always asks for the same steps:
  questions answered with yes and no, keys, searches, uploads, hidden instructions, edits and Undo, lockdown,
  a stopped daemon and Remove protection. Deletes and a missing helper program are not in each of them. What
  does not work is printed as a known gap. No account is needed. The first lines of each file say how to get
  the program and start the test. They were written for and run on Windows.
- All tests, and any manual run, use `WARDEN_HOME` pointing at a temporary folder. The code takes every
  path from `guard::home()`.

## Limits (honest)

- **Hooks are a courtesy of the tool.** A tool decides when to run its hooks. Each tool has situations
  where it runs none (an untrusted folder, a special mode, a setting in a project). Those are listed per
  tool on the page. Hook-based protection is weaker than a sandbox.
- **Claude Code can be made to work without AgentWarden**, and AgentWarden can only say so. After a first start in a
  new folder it says so when Claude Code has begun to write that session down (within ten seconds or so in our tests),
  so the first steps there may be over by then. It does not see: start options that leave your settings out (`--bare`,
  `--safe-mode`, `--setting-sources` without `user`) and the variable `CLAUDE_CODE_SIMPLE` at a start, an
  organization's settings, a `.claude` folder that is a link to a place outside the project, and wrong values that it
  does not know to be wrong.
- **If the check fails, most tools go on.** A missing program, a crash or a time-out lets the step through,
  except in the Strict profile, and Gemini CLI and Antigravity have no "stop instead" setting at all.
- **While AgentWarden is not running, every tool goes on unchecked.** Only for Claude Code can you choose to have
  risky steps blocked then. Claude Code and Gemini CLI tell you so when a session starts, and Codex in the terminal
  when you send the first request (`codex exec` does not). In Copilot, Cursor, Antigravity and Grok Build nothing
  tells you.
- **Four tools were tried with the real program, in one version each**: Claude Code 2.1.337, Codex 0.180.0,
  Copilot CLI 1.0.129 and Gemini CLI 0.74.1, in a terminal on Windows and with a script in the place of the AI. On
  Linux and macOS only Claude Code was.
  Codex's desktop app and editor extension and Copilot in VS Code were not tried. The formats of Cursor,
  Antigravity and Grok Build come from documentation. They may be wrong in details, and tools change their
  formats.
- **What stays open in the three that were tried last** (the page has the full list for every tool):
  - *Codex*: its web search runs on OpenAI's servers and is not checked. What it types into a command that is
    already running is not checked, and of a command that takes longer than about ten seconds AgentWarden sees
    only the last part of what it prints. While AgentWarden is not running, Codex goes on unchecked; only a
    lockdown still holds. A project you trust in Codex can switch the check off in its own `.codex/config.toml`:
    AgentWarden looks for that in the project's main folder only.
  - *Copilot*: a repository's own settings can switch all hooks off for work in it. The code of a workflow (an
    experimental part of Copilot) is read before it is saved, not while it runs.
  - *Gemini CLI*: no checks in a folder you have not marked as trusted, and none when an editor drives it. A file
    you name with `@` goes to the AI without a check. If the check fails or is missing, it goes on: it has no
    setting to stop instead.
- **PowerShell 7 was not tested.** The PC of the tests has Windows PowerShell 5.1 only. With PowerShell 5.1, Cursor's
  wrapper garbles non-ASCII letters in the message before AgentWarden sees it. A file or folder whose
  name has such letters (ü, é, 日本) is then checked under the garbled name, and a rule for it may not match.
- **A missing helper program can stop Cursor on Windows.** Cursor allows one command only in a hook, so AgentWarden
  cannot wrap it in "if the program is there". See "How to use it" for the way out.
- **Moved settings folders are not found.** `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `COPILOT_HOME`,
  `GEMINI_CLI_HOME` and `GROK_HOME` are not followed. Project-level settings files are never written.
- **A tool in a container or on another computer** has a home folder of its own, which AgentWarden does not see. So a
  tool in Docker, in a dev container, in WSL or behind SSH is not found and not checked.
- **Codex needs you.** Its hooks do nothing until you approve them in Codex, and again after each change.
  AgentWarden reads that an approval exists under the right name, not what was approved. If you move or
  delete a hook of your own in Codex's file so that AgentWarden's entry takes over its position, an
  approval given for your hook can be taken for AgentWarden's; Codex itself will then say the hook needs
  review.
- **A newer Claude Code can ask for one more entry.** After an update that adds an event AgentWarden uses,
  the row says part of the check is missing until you click Protect again.
- **The files AgentWarden remembers things in are ordinary files** in its data folder. Whoever can change
  them can make a vanished check look like "Not protected" again.
- **Antigravity on Windows cannot be protected** when AgentWarden is installed in a folder with
  `& ( ) < > @ ^ | % ; , =` in its name.
- **After a step, AgentWarden can warn but usually not take back.** What a tool already showed the AI
  can be replaced only where the tool allows it.
- **Drift is noticed on request,** not the moment it happens, and what was done to the tool in the
  meantime is not known.
- **The helper program is part of Guard mode.** Until it is installed next to `wardend`,
  "Protect" refuses with a message, because an entry that points at nothing would protect nothing.
- **ChatGPT and ordinary Claude desktop chats** run on their makers' servers and have no hooks. They are
  listed as not supported.
