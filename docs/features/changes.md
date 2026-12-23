# Changes and Undo

See exactly what an agent changed in your files, and put it back.

## What it does

Every time an agent starts, AgentWarden saves a **checkpoint** of every folder the
agent can change: its own workspace and every folder you gave it write access to.
After that, the **Changes** tab shows each file the agent created, changed or
deleted, and you can:

- look at a line-by-line comparison of a text file, or the size and checksum of a
  binary file;
- put one file back ("Put back", "Bring back", or "Delete" for a file the agent made);
- **Undo everything**: every folder goes back to how it was when the run started;
- **Download changes**: all text changes in one `.patch` file in the unified diff format
  with git-style headers (paths are `a/<folder name>/<path>`), so you can keep the
  agent's work or send it to someone. Binary files are only named in it.

The Overview tab has a card "N files changed since this run started" with an Undo
button.

Undo itself can be reversed: before it changes anything, AgentWarden saves a second
checkpoint ("Just before your undo"). Choose it under "Compared with" and use
Undo everything again to get the agent's work back.

If the agent deleted a whole folder (the folder itself, not only what was in it) or
moved it away, the Changes tab says so and lists every saved file in it as deleted.
Undo everything, or putting back one file, creates the folder again in the same place
and puts the saved files back.

If no checkpoint could be saved when the agent started (for example because the disk
was full), the Changes tab says so for that run. It never quietly compares with an
older checkpoint instead; you can still choose an older one under "Compared with".

## How to use it

1. Start the agent as usual. The Activity tab shows "AgentWarden saved a checkpoint
   of the agent's workspace and 1 other folder ... before the agent started".
2. Open the **Changes** tab. The list follows what the agent does while it runs.
3. To put files back, **pause or stop the agent first**. While it runs, the
   buttons are disabled and the API answers 409, because the agent could change the
   file again a moment later.
4. Click a file name to see the comparison. Use the buttons on the row or in
   "File details" to put that one file back, or "Undo everything".
5. "Check thoroughly" compares the contents of every file instead of size and date.
   Use it if you do not trust the agent: a program can set a file's date back.

## API

All under `/api/sandboxes/{id}`. Mutations need the usual `X-Warden: 1` header.

| Method and path | What it does |
|---|---|
| `GET /changes?checkpoint=&thorough=1` | Per-file list: `root`, `path`, `change` (created/modified/deleted), `kind` (file/link), sizes, `text`. Also per-folder counts, what is not covered, and `gone: true` for a folder that was deleted or moved away as a whole. `checkpoint` defaults to the latest run checkpoint. If that run's checkpoint could not be saved, the answer has `checkpoint_failed: true` and a `message`, and no changes. |
| `GET /changes/diff?root=&path=&checkpoint=` | Unified diff as hunks for a text file (UTF-8, under 1 MB); otherwise sizes and SHA-256. |
| `POST /changes/restore {root, path, checkpoint?}` | Puts one file back (or removes a file or link the agent created). |
| `POST /changes/undo {checkpoint?}` | Undo everything. Returns counts, what was kept and why, and the id of the "before undo" checkpoint. |
| `GET /changes/patch?checkpoint=` | Downloads `agentwarden-<id>-changes.patch`. |

`root` is `workspace` or `folder-N` (as listed in the response); `path` is relative,
with `/` or `\`. Events: `changes.checkpoint`, `changes.checkpoint_partial`,
`changes.restore_file`, `changes.undo`, each with a plain sentence.

`diff`, `restore`, `undo` and `patch` answer 409 for a run whose checkpoint could not
be saved, instead of using an older checkpoint.

The older manual snapshot API (`POST /snapshot`, `POST /restore {snapshot_id}`) keeps
its routes. It now pauses a running agent while the snapshot is copied, and a restore
no longer deletes the workspace first (see "How it works").

## How it works

- **Checkpoint** (`changes::before_start`, called in `sandbox::start` right before the
  agent is launched, after AgentWarden has written its own files for the run such as
  `task.txt`). It walks each folder breadth-first without following links or
  junctions and writes a manifest (relative path, size, modified time, SHA-256).
  File contents go into a content-addressed store
  (`<sandbox>\checkpoints\blobs\<2 hex>\<sha256>`), so a file that did not change
  between runs is stored once. Each copy is hashed again while it is written and
  checked. The last 5 run checkpoints and 3 "before undo" checkpoints are kept;
  older ones and unused copies are deleted. The checkpoint an undo is applying is
  never deleted while it is applied (undoing to the oldest kept "before undo"
  checkpoint works), and restore and undo pick their checkpoint under the
  per-sandbox lock.
- **Limits** per folder: 20,000 files and 1 GB, and 100,000 entries looked at.
  Files the previous run checkpoint saved come first: those outside bulky folders,
  then those inside bulky folders (`node_modules`, `.git`, `target`, ...), so your
  `.git` history saved last time stays covered too. Then new files outside bulky
  folders, then new files inside them, each from small to large. Small files that run
  by themselves later (git hooks, `package.json`, ...; [runs-later.md](runs-later.md))
  come before the other new files and are saved beyond these limits too. The walk always
  looks at the files and folders the previous checkpoint held, and they do not count
  against the 100,000-entry limit: when a folder's listing is cut, each of them that
  was not listed yet is looked up by its name. This costs one lookup per file the
  previous checkpoint held, however many other entries there are. So an agent that
  floods a folder with junk (any number of empty files, whose names sort before
  yours) cannot push the files covered last time out of the next checkpoint. A folder that could
  only be partly listed is recorded as such: what was listed and saved stays
  restorable, the rest is "not covered". Everything left out is recorded with a
  reason and shown under "Not covered by Undo". A checkpoint that leaves files out
  records `changes.checkpoint_partial` (severity Medium, with
  `previously_covered_left_out`, when files the previous checkpoint saved are now left
  out). If saving fails, the agent still starts, `changes.checkpoint` with result
  `error` is recorded, and a "failed" entry becomes that run's checkpoint, so the
  Changes tab and Undo say there is none instead of using an older one. A start never
  fails silently.
- **Change list**: compares the current folder with the manifest, first by size and
  modified time, and hashes only when those differ (or always in thorough mode).
  Hashes are cached by size and time.
- **Restore and undo safety** (everything in these folders is written by an
  untrusted program):
  - paths are checked name by name: no `..`, no absolute paths, no drive letters,
    no `:` (alternate data streams), no device names such as `NUL` or `COM1`, no
    names ending in a dot or space, length limits;
  - every folder on the way to the file is checked; if any is a link or junction,
    the request is refused (409) and a `changes.restore_file` event with result
    `blocked` is recorded. Links are never followed; a link the agent created is
    removed as a link, never its target;
  - files are restored by writing a temporary copy next to the target, checking its
    SHA-256, then renaming it over the target. This also breaks hard links, so a hard
    link the agent made to a file elsewhere is never written through;
  - nothing outside the checkpointed folders is touched, and Undo only deletes or
    overwrites a file if the "before undo" checkpoint saved it first. Files the
    original checkpoint did not cover are never deleted;
  - restore and undo are refused while the agent runs, checked again under the
    per-sandbox lock;
  - if Windows refuses access (for example the agent changed a file's permissions),
    AgentWarden resets the permissions it set for the sandbox and tries once more;
  - a write grant lets the agent delete or rename the granted folder itself. If the
    folder is gone, restore and undo create it again with one `create_dir` in its
    parent folder, only if that parent is a real folder (not a link). A link or a file
    where the folder was is refused, never replaced.
- **Manual snapshots** (`sandbox::snapshot` / `sandbox::restore`, older feature):
  the snapshot pauses a running agent while it copies, re-checks each folder right
  before listing it, and opens each file without following a link and copies from
  that handle. A restore first checks that the snapshot's data is there, copies it
  into a new folder inside the workspace, moves the current files aside (renames),
  moves the copy into place, and only then deletes the old files. If any step fails,
  what was moved is moved back and the workspace is left as it was. The agent's pause
  is always lifted again afterwards, even when the restore fails. A workspace folder
  the agent deleted is created again. If the agent can be neither paused nor stopped,
  the snapshot or restore is refused and nothing is touched. Copies keep the
  last-write time, the read-only, hidden, system, archive and not-indexed attributes,
  and the "downloaded from the internet" mark (Zone.Identifier).
- **Undo everything** creates a deleted granted folder again only after the "before
  undo" checkpoint was saved, so when that save fails nothing at all is changed. That
  "before undo" checkpoint then records the folder as missing (an error for that
  folder), not as an empty folder.

## Limits (honest)

- **Not covered**: the workspace's `tmp` folder; anything behind a link or junction
  (the link itself is listed); files past the 20,000 file / 1 GB limits; files that
  could not be read (for example locked by another program); names that Windows does not allow, such as `aux.c`,
  `notes:2026.txt` or `what?.txt`, on Linux and macOS too; and on Linux the second of two names that differ only
  in capital letters. These are listed in the tab and are never deleted by Undo.
- **Only content and modified time** are restored by Changes and Undo, not file
  attributes, permissions (ACLs) or alternate data streams. This includes the
  "downloaded from the internet" mark: a download put back by Undo no longer carries
  it, so Windows SmartScreen and Office Protected View do not warn about it. (Manual
  snapshots keep the read-only, hidden, system, archive and not-indexed attributes
  and that mark, but no other alternate data streams.)
- **Letter-case-only renames** (`Notes.txt` to `notes.txt`) are not reported.
- **Empty folders** are recreated or removed by Undo everything, but not listed as
  rows (the folder header shows the count).
- **Quick check trusts size and date.** An agent can change a file and set the size
  and date back; "Check thoroughly" catches that. Undo always does a thorough check.
- **Disk space**: checkpoints use up to the size of the covered files the first time;
  later runs only store files that changed.
- **Floods of new files**: files covered by the previous run checkpoint are protected
  from being pushed out (unless one of them grew past the 1 GB limit). Files you
  created yourself since that checkpoint are not: they compete with whatever else is
  new in the folder (smallest first), and they come after files saved last time,
  including those in bulky folders such as `node_modules`. If the previous checkpoint
  itself was already cut short, only what it held is protected.
  A checkpoint that leaves out files covered before is only reported (severity
  Medium, a sentence in Activity); it does not stop the start or ask you first.
- **A folder created again** by Undo gets the sandbox's access to it back only at the
  agent's next start (a paused agent that is resumed cannot use it until then).
  Its own permissions come from the folder it is in, not from the deleted one.
- **Failed checkpoint**: only the latest failed run is kept in the list; you can
  still compare with an older checkpoint by choosing it, but that comparison also
  includes everything that changed before the failed run.
- **Manual snapshot restore** needs free disk space for the snapshot's copy next to
  the current files. If the agent holds one of the workspace's files open, the
  restore stops and changes nothing; stop the agent and try again.
- **Races**: another program that also has write access to the same folder could
  swap a folder for a junction between AgentWarden's check and its write (or, for
  a manual snapshot, between the re-check and the listing). The agent itself
  cannot, because restore, undo and snapshots pause it or require it to be paused or
  stopped. There is also a short window between the checkpoint and the launch where
  a restore request would be accepted.
- Files the sandbox writes outside these folders (it cannot, Windows refuses) are not
  part of the feature.

## Tests

- Unit tests: `cargo test -p wardend changes` (diff, path validation including a real
  junction, store and pruning, checkpoint, list, restore, undo, links) and
  `cargo test -p warden-core hz_changes` (event sentences).
- End to end against a test daemon:

  ```
  wardend.exe --data %TEMP%\aw-changes-data --port 7893 --agent-dir agent --no-analyzer
  node tests/changes-e2e.mjs --port 7893 --data %TEMP%\aw-changes-data
  ```

  It creates a `command` sandbox with a write grant to a temp folder holding text and
  binary files, runs `tests/changes-agent.js` in it (edits, creates and deletes files
  there and in its workspace, tries to write outside, makes junctions), and checks the
  change list, diffs, refusal while running, single restore, path-validation
  rejections (including paths through junctions), the patch, undo everything,
  undoing the undo, a second run, a third run in which the agent deletes the whole
  granted folder (Windows allows it) and Undo brings it back, a manual snapshot and
  restore of the workspace, and that the folder outside was never touched.
