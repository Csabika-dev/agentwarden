# Files that run later: asked about once, and a list of them

## What it does

Some files look like any other project file, but a program runs them by itself afterwards: a git hook at the
next commit, a `postinstall` script at the next `npm install`. Others change what an AI tool may do from then
on. An AI tool that was misled only has to write one; the damage happens later, when nobody is watching.
AgentWarden knows a fixed list of such files and uses it in two ways.

**1. Guard mode asks before an AI tool changes one**, once per file and session, in every profile:

| File | What the question says after "This changes *file*, which …" |
|---|---|
| `.git/hooks/*`, a submodule's hooks (not git's `*.sample`) | runs by itself when git is used in this project (a commit, a push, a checkout) |
| `.husky/*` | runs by itself when git is used in this project (a commit, a push) |
| `.git/config`, `~/.gitconfig` | can name programs that run by themselves when git is used |
| `.vscode/tasks.json` | can run by itself when the folder is opened in VS Code |
| `.npmrc` | decides where npm gets packages and what runs by itself when it installs them |
| `.cargo/config.toml` | can name programs that run by themselves when cargo builds here |
| `.claude/settings*.json`, `.mcp.json`, `.cursor/mcp.json`, `.cursor/hooks.json`, `.codex/config.toml`, `.codex/hooks.json`, `.gemini/settings.json`, `.vscode/mcp.json`, `.github/mcp.json`, `.github/copilot/settings*.json`, `.agents/hooks.json` | changes what an AI tool may do (its permissions, hooks or connected tools) |
| `.claude/skills/*` and the skill folders of `.agents`, `.codex`, `.cursor`, `.gemini`, `.github`, `.grok`, `.copilot` | changes what an AI tool may do (it follows the skill and can run its programs) |
| PowerShell profiles; `.bashrc`, `.zshrc` and the like in a home folder | runs by itself when PowerShell (a terminal) opens |

It also asks about a **git setting** that makes git run a program or go somewhere else by itself, set with
`git config` or `git clone -c`: `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, an alias that starts
with `!`, filter, diff and merge drivers, `credential.helper`, `url.….insteadOf`, `include.path`,
`gpg.program`, `init.templateDir`, and a pager or editor that is not one of the usual ones.
`git config user.name …`, reading a setting and taking one away stay quiet.

Shell commands count like file tools: `echo … > .git/hooks/pre-commit`, `tee`, `Set-Content`, `cp`, `mv`,
`sed -i`, `chmod`, `ln`.

**2. The "Runs later" list** shows them after the work, with what is new in them and a button to put each back:

- for a **sandbox**, a card on the **Changes** tab, from the comparison with the checkpoint;
- for a **Guard session**, a card in the session (Protection, then a session), from the copies Guard mode keeps.

Three kinds of file that are edited every day are **only on the list and never asked about**: `package.json`
(listed when a script that npm runs by itself is new or changed: `preinstall`, `install`, `postinstall`,
`prepublish`, `prepare`), `build.rs`, and `.github/workflows/*.yml`. `.git/config` is listed only when a
dangerous setting in it is new, because git writes that file all the time.

## How the question is asked

It is one of the advisers of Guard mode, so its sentence is added to the one question Guard mode asks about
the action. A write that is also outside the task's plan, or that the fixed rules ask about too, gets one
question with all the reasons.

A yes covers the files the question named, for this session:

- the same file is not asked about again, however it is written; another file is;
- a command that changes several is named with at most two of them ("and 2 more such files"); the ones that
  were not named ask when they are changed again;
- a skill counts as one: a yes covers its folder, so writing a new skill is one question and not five;
- a git setting is covered with that value only;
- a yes to this question never covers another reason. After a yes to writing `.git/config`, the publish guard
  still asks at the next push; a yes to an edit outside the plan does not cover a git hook.

An action your settings block stays blocked. Lockdown takes these answers back like all others.

## The checkpoint keeps these files

Putting a file back in a sandbox needs the version from before the run. A checkpoint has limits (20,000 files
and 1 GB per folder, 100,000 entries looked at). Files on this list of up to 1 MB each are saved beyond those
limits, up to 1,000 more per folder: their folders are looked into first, and the usual names are looked up
directly when a folder has too many entries to list. They never push out a file an earlier checkpoint held.
A nested project deep inside a folder that is over the scan limit can still be missed; the Changes tab says
what was not covered.

## Honest limits

- **By name, not by what is in it.** The question comes from the path alone: a harmless hook asks as well, and
  a file that is not in the table does not ask, whatever it holds. Files that other tools run by themselves
  (a `Makefile`, `conftest.py`, `.envrc`, `.vscode/settings.json`, a CI system other than GitHub's) are not in it.
  A folder that `core.hooksPath` points to is not recognised: setting it asks, the files in it do not.
- **Guard mode sees what an AI tool announces.** A script or program that writes a git hook by itself is not
  seen: `npx husky init`, `npm pkg set scripts.postinstall=…`, `npm config set`, unpacking an archive.
- What such a command writes, and what `git config` writes, is not on a Guard session's list either: that list
  is made from the copies taken before announced changes. The sandbox's list compares the folders themselves
  and has them.
- `.npmrc` can hold a password, so Guard mode keeps no copy of an existing one: it is on the list, with the reason
  why it cannot be put back there. In a sandbox it can.
- What is in `node_modules` is left out: packages bring their own install scripts, and those have usually run
  by the time anybody could look.
- The list is not a verdict. It says what will run by itself, not whether it is harmful. An existing test or
  build script that was changed is not on it, because something has to start it: look at the full list of
  changes too.
- In a sandbox nothing is asked about these files and the sandbox is not stopped when one appears; they
  matter once *you* use the folder outside it. Look at the card before you do.
- On Linux, names are compared without case too, so `.GIT/hooks` asks although git would not use it.

## What is recorded

`guard.check` (Guard mode's own record of the action) has `advice: [{source: "runlater", key: "git-hook#…"}]`:
the kind of file and a fingerprint of its path. Putting a file back is `guard.restore` or `changes.restore`.
Nothing else is recorded or stored.

## For developers

- The catalogue: `warden_core::runlater` (pure). `by_path(path)`, `asked(changes, command)` for the files an
  action writes, `git_settings(command, tool)`, and `look(path, old, new)` for the list, with a table test of
  every entry on Windows and Unix paths and more quiet everyday files than files that ask.
- The adviser: `wardend/src/runlater.rs` (`runlater`, floor `Ask`). It works in memory and opens no file.
- Lists: `runs_later` in the answer of `GET /api/sandboxes/:id/changes`, and
  `GET /api/guard/sessions/:key/runs-later`; both `{items: [{id, why, which, detail, path, …}], more}`, at most
  200 items. Put back: `POST …/changes/restore {root, path}` and `POST /api/guard/sessions/:key/restore
  {items: [n]}`.
- Checkpoint: `wardend/src/changes/store.rs` (`MAX_LATER_FILES`, `LATER_DIRS`).
