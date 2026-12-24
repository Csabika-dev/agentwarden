# Deletes: count it, save it first, ask when it cannot be saved

## What it does

When an AI tool in [Guard mode](guard.md) runs a shell command that deletes files, AgentWarden first works
out from the command's text which files it names, before the command runs. Then it:

- **counts them**, and the question (when there is one) says how many files, how big and where:

  > AgentWarden: Claude Code wants to delete files outside the project: ~/old-notes. It deletes 1,243 files
  > (310 MB) in Documents. AgentWarden saves them first, so Undo can put them back.

- **saves them first**, under Guard mode's usual limits, so **Changes and Undo** can put them back;
- **asks before a delete outside the project**, in every profile (the question above). Quiet in Casual and
  Developer are only folders for throwaway files, caches of programs, folders a command can rebuild
  (`node_modules`, see below) and files the session made itself;
- **asks first when it cannot save them all**, inside the project too, in every profile, and says so plainly:

  > AgentWarden: Claude Code wants to delete a file or folder in the project: media. It deletes 2 files
  > (21 MB) in this project, and AgentWarden cannot undo this: 1 file is larger than 20 MB. It saves the
  > other 1 first.

- **says when it cannot work out what goes**, instead of guessing:

  > AgentWarden could not work out what this deletes: "$BUILD_DIR/out" is only known when the command runs,
  > so nothing of it is counted or saved.

It covers `rm`, `rmdir`, `del`, `erase`, `rd`, `Remove-Item` (and its aliases), `find ... -delete`,
`Get-ChildItem -Recurse | Remove-Item`, `xargs rm`, `xargs -I{} rm {}`, `robocopy /MIR` and the same commands inside `bash -c`,
`powershell -Command`, `cmd /c` and after `cd`, `pushd`, `Set-Location` and `Push-Location` (cmd's
`cd /d` included). Paths with quotes, spaces, wildcards, brace lists and ranges (`{a,b}`, `{1..3}`),
`~+`, PowerShell comma lists (`media,keep.txt`), a `$` that is part of a name (`'routes/$id.tsx'`) and every short
form of `-Recurse` (`-r`, `-re`) are read the way Bash, PowerShell and cmd read them. When a filter stands between the
names and the delete (`find ... | grep -v keep | xargs rm`), the question says "up to" that many files. When nobody can
say which names arrive (`git ls-files | xargs rm`, or behind `sed` or `awk`), it says that.

Brackets mean something else in each shell. In Bash `[!a-z]*` is every name that does not begin with a small letter; in
PowerShell, which has no "not" there, it is a `!` or a letter. In cmd, in `-Filter` and with `-LiteralPath` a bracket is
part of the name. Where `[id]*` could be both, the files of both readings are counted and saved. A listing goes as deep
as PowerShell takes it: `-Recurse` in every short form, `-s`, and `-Depth 2` (there every folder below is counted, so
fewer files can go than the question says).

In cmd and with `-Filter`, Windows' own file system reads the pattern, and it takes more than one would think: `*.htm`
takes `index.html` as well, `??.txt` also `a.txt`, `notes.*` also `notes`, and `*~1.txt` the short names that Windows
gives to long ones. All of these are counted and saved.

### When the names come from a list

A list only tells what goes where each of its names leads back to its file. Undo is promised for the forms where that
is sure. For all others AgentWarden says that it could not work out what goes:

- **Sure:** `find sub -name '*.md' -delete`, `find ... -print0 | xargs -0 rm`, `ls *.txt | xargs rm`,
  `Get-ChildItem sub -File | Remove-Item`, also with `sort`, `head`, `grep -v`, `select -First 3` or `where { ... }`
  in between.
- **Names without their folder:** `ls sub | xargs rm` looks as if it empties `sub`, but `ls` prints only the names, and
  `rm` deletes the files of those names in the folder it runs in. The same happens with `find sub -printf '%f\n'`, with
  `Get-ChildItem sub -Name`, and in Windows PowerShell with `Get-ChildItem sub | % { Remove-Item $_ }`.
- **A filter that reads a file of its own:** `ls *.jpg | sort - more.txt | xargs rm` also deletes what `more.txt` names.
- **Names with a blank or a quote in them,** where the command takes them apart: `find ... | xargs rm`, or `rm $f`
  without quotes around it. (`xargs -0`, `xargs -d '\n'` and `"$f"` keep them whole.)
- **Names with a bracket in them,** where PowerShell gets them as a text: `Get-ChildItem | select -ExpandProperty
  FullName | Remove-Item` reads `a[1].txt` as a pattern and deletes `a1.txt`. (The files themselves, as in
  `Get-ChildItem | Remove-Item`, and `-LiteralPath` are taken as they are.)
- **A search that goes through links to other folders:** `find -L`, `find link/`, and in Windows PowerShell `-Recurse`
  together with `-Include`, `-Exclude` or a pattern. When there is such a link, AgentWarden asks, because nothing
  behind it is saved.

Where it can, AgentWarden still saves what it finds in such a list, but it promises nothing.

It also covers deletes that something else does for the command: `tar --remove-files`, `zip -m`, `7z -sdel`,
`rclone purge` of a folder on this PC, `forfiles /c "cmd /c del @file"`, `fd -x rm`, `npx rimraf`,
`git rebase -x "rm ..."`, `[IO.File]::Delete(...)` and `(Get-Item ...).Delete()` in PowerShell, and a command that code
on the line starts (`python -c`, `node -e`).

**What holds no files that could be counted** is asked about on every level, and nothing of it is saved: emptying
the Recycle Bin, deleting a virtual machine or a WSL system. (Docker volumes and databases: see
[Publish guard](publish-guard.md).) `rmdir` of an empty folder is no loss and is not asked about.

**`**` in the middle of a path** (`rm src/**/*.log`) stands for one folder in Git Bash and PowerShell, and for any
depth in zsh, a Mac's own shell, and in Bash where `globstar` is on. On Linux and macOS, and in a command that turns
`globstar` on, AgentWarden counts and saves the files at any depth, and the question says "up to" that many files.
Folders whose names begin with a dot are left out, as the shells do, unless the command itself says otherwise
(`dotglob`, zsh's `globdots` or `(D)`).

**Accented letters on a Mac** can be written in two ways, and a pattern finds names in both. In a shell without a
language set, as in Claude Code's Git Bash, one `?` stands for one byte of such a letter and not for all of it: a name
that fits either way is counted and saved.

**A change of folder that can fail.** After `cd x;`, `cd x ||`, `Set-Location x;` or a new line, the
delete also runs when the folder could not be entered, in the folder the command started in. AgentWarden
then counts and saves the targets in both folders, and the question says "up to" that many files. Only
`cd x && ...` is taken as certain: what follows runs only once the folder was entered. `cd -`, `~-` and a
folder in a variable that the line does not set itself are only known when the command runs, and are said so.

Folders a command can rebuild (`node_modules`, `__pycache__`, `.next` and the like, and inside a project
also `target`, `dist`, `build`, `.gradle`) are not counted or saved, and the question says they are left
out. Outside a project only names nobody keeps settings in count as rebuilt: `~/.gradle` (which holds
`gradle.properties`) is counted and saved like any other folder.

**A pattern for files that programs write again** goes ahead inside the project without a count or a copy, when the
command deletes nothing else: `*.log`, `*.tmp`, `*.pyc`, `*.pyo`, `*.o`, `*.class`, `*.pid`, `*.swp`, `*.rej` and
`*.tsbuildinfo`. The same file by its name (`rm server.log`) is saved, and so are the files of every other pattern.

### Git commands that throw work away

`git reset --hard`, `git clean -f`, `git checkout .`, `git checkout -- <files>` and `git restore` throw away
work that was never committed. AgentWarden does not run git to find out what. It saves the files in the
repository (or in the folder the command names) that changed since this session started, going by
the time each file was last changed. The question says this, and also says what it cannot do:

> Changes from before this session that were never committed cannot be saved.

For `git clean` this means: a file from before the session that git never knew is gone.

Files that a command names one by one (`git restore cart.ts`, `git checkout -- a.js b.js`) are saved as they
are, whenever they were changed, so Undo can put them back. Up to five of them are a small step, like `rm` of the
same files ([Automatic permissions](auto-permissions.md)).

## When it asks

AgentWarden adds one reason to the question that Guard mode already asks, or asks itself, only when it
cannot keep the promise that Undo can put the files back:

| Cannot be saved | Said as |
|---|---|
| A file larger than 20 MB | "N files are larger than 20 MB" |
| A file that holds secrets (`.env`, keys, ...) | "N files hold secrets, which are never copied" |
| A link or junction (what is behind it is not followed) | "N are links, which are not copied" |
| A delete that may go on behind a link (`rm -rf link/`, `Remove-Item link -Recurse`) | "What lies behind it (in your home folder) may be deleted too; it is not counted or saved." |
| A cloud file that is not on this PC | "N are kept in the cloud, not on this PC" |
| A network share | "N are not on this PC's own disk" |
| A folder that AgentWarden may not look into: another user's, or on a Mac one that you closed to it | "N folders could not be looked into" |
| More than 2,000 files for one command | "it saves at most 2,000 files for one command" |
| The session's copies would pass 500 MB | "this session's copies would pass 500 MB" |
| Not enough free disk space (with 256 MB to spare) | "there is not enough free disk space for the copies" |
| AgentWarden's own folder for copies cannot be written (tried before every delete) | "the folder it keeps copies in cannot be written" |
| A file whose copy failed (another program holds it, no right to read it) | "N files could not be copied" |
| Counting stopped after 1 second or 20,000 files and folders | "it stopped counting after ..." |

It also asks when a path has a blank in it and no quotes around it, even if everything can be saved or copies are off. In
the project `C:\code\my shop`, `rm -rf $PWD/old` does not take the folder `old`, but `C:\code\my`, and the question says
so: "This also deletes "C:\code\my", because the path has a blank and no quotes around it."

A search (`find . -name '*.tmp' -delete`) or a git command that only comes past a folder closed to you does not ask for
that reason: it cannot look there either. With `sudo`, or after a `chmod` in the same command, it does.

A copy can also fail at the last moment. A delete that would have passed because its files are saved is
then asked about, with the last line of the table. When AgentWarden itself had asked and you said yes to a
delete that can be undone, it is refused instead (`copy_failed`), and the next question says what cannot be
undone.

A "yes" covers the same delete for the rest of that session only. A git command in a very large repository
whose count stops early does not ask for that reason alone, so everyday checkouts are not interrupted.

The rules decide first; this can only add a question. A delete the rules block stays blocked, and a delete
inside the project that can be fully saved still goes ahead without a question in Casual. A target that
cannot be worked out does not add a question by itself: it is said on the question when the profile asks
anyway (Developer and Strict ask about unknown recursive deletes; Casual does not).

## What it records

Each check's record in **Activity** has a `deletes` part: files, bytes, place, how many are saved,
`can_undo`, what cannot be saved and why, whether counting stopped, how many targets were unclear, how
many links it hits (and how many it may go through), and how many named targets were not there.
`can_undo` is true only when files were found, every one of them is saved and nothing else is at stake: it is
false when something cannot be saved, counting stopped, a target could not be worked out, a delete may go on
behind a link, or a git command throws away more than files it names (of the rest, work from before the session
is never saved).

For a delete that went ahead, the list of a session says the same in words: "AgentWarden saved the files first,
so Undo can put them back", or for example "AgentWarden could not work out beforehand which files this deletes,
so Undo may not bring all of them back". Where a line says nothing about Undo, nothing was there, or nothing was
saved: a pattern for files that programs write again, a folder that a command can rebuild, or one of the limits
below. The first 20 copies of one delete are recorded one by one; the rest as one record:
"AgentWarden kept copies of 1,223 more files (305 MB) in "...\old" before Claude Code deleted them, so you
can put them back." **Changes** lists every file, and those that cannot come back with the reason.

## Limits (honest)

- **Only what the command's text names.** A script (`./clean.sh`, `npm run clean`), a program that deletes
  files itself, code in another language on the line (`python -c "os.remove(...)"`, `node -e`, `perl -e`), or a
  path held in a variable that is only known when the command runs is not seen. The last case is said on the
  question and in the session's list; the others are not.
- **Names that another program hands over** (`git ls-files | xargs rm`, `printf ... | xargs rm`,
  `xargs -a list.txt rm`, `find ... -exec sh -c 'rm "$1"' _ {} \;`, `while read f; do rm "$f"; done < <(find ...)`)
  are not known, and nothing of them is saved. The record says so (`can_undo` is false), but in *casual* such a
  delete inside the project goes ahead without a question.
- **A loop over a list** (`find ... | while read -r f; do rm "$f"; done`,
  `Get-ChildItem sub | % { Remove-Item $_.FullName }`): the files are saved, but Undo is not promised.
- **`git rm`** is not counted, and nothing is saved. What was committed is still in git. With `-f`, changes that
  were not committed are lost.
- **Moving files with `xargs -I{} mv {} folder/` or in a loop** is not counted. Where a file of that name is
  in the folder already, it is overwritten without a copy. (`mv a.txt folder/` and `find ... -exec mv` are covered.)
  The same goes for what a pattern or a whole folder brings: `mv old/* folder/`, `cp -r old/. folder`.
- **zsh's own patterns are not worked out**: `img<1-5>.png`, `^keep`, `*~keep`, and `=name` for where a program is.
  The same goes for a bracket whose first sign is in quotes (`rm [\!a]*`). Such a delete counts as one whose files
  are not known. (These readings follow zsh's manual; they were not tried with zsh.)
- **The count is from the moment before the command runs.** Files that appear between the count and the
  command are not saved.
- **At most 1 second and 20,000 files and folders per command** are looked at, and **at most 2,000 files**
  are saved; beyond that the question says AgentWarden cannot undo it. A command that names more than 1,000
  files or folders is asked about for that alone.
- **Git is read from the disk, not asked.** "Changed since this session started" goes by each file's time
  of change, with 2 seconds to spare. A file that was changed and set back to an older time is missed.
  Changes from before the session (but for files the command names), and the state of git's own index and
  branches, are not saved.
- **Undo puts files back as they were when the session first touched them**, the same as for every other
  change in Guard mode. It does not undo what git itself changed (branches, the index, the reflog).
  Whether a file changed is seen by its size and date: one that was replaced by another with the same size and the
  same date, as files out of one archive can have, is left as it is.
- **Links, junctions, secrets, cloud files and network shares are never copied**, and what is behind a
  link is never looked at. Where a link leads is read from the link itself, to name the place on the
  question; how many files are there is not known.
  The exception is another way to where you work: when the project or your home folder is reached
  through a link or a short Windows name (`C:\Users\RUNNER~1`), files are counted and saved as usual,
  once each, under their real name. macOS's own links (`/tmp`, `/var`) are followed too.
- **Copies turned off** in Guard mode's settings: the count is still said, nothing is saved, and there is
  no extra question, except for a path with a blank and no quotes (see [When it asks](#when-it-asks)).
- Like the rest of Guard mode, this helps a lot and is not a wall: an AI tool that works around its hooks
  is not seen at all.

## Where it lives

- `crates/warden-core/src/deletes.rs`: what a command's text names (from the guard parser in
  `guard/shell.rs`), and the sentences.
- `crates/wardend/src/guard/deletes.rs`: the look on disk (through `fsafe`, without following links), the
  limits, and the `deletes` adviser.
- `crates/wardend/src/guard/backup.rs`: saving exactly those files before the command runs.
