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
- **Download patch**: all text changes in one `.patch` file in the unified diff format
  with git-style headers (paths are `a/<folder name>/<path>`), so you can keep the
  agent's work or send it to someone. Binary files are only named in it.

The Overview tab has a card "N files changed since this run started" with an Undo
button.

Undo itself can be reversed: before it changes anything, AgentWarden saves a second
checkpoint ("Just before your undo"). Choose it under "Compared with" and use
Undo everything again to get the agent's work back.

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
| `GET /changes?checkpoint=&thorough=1` | Per-file list: `root`, `path`, `change` (created/modified/deleted), `kind` (file/link), sizes, `text`. Also per-folder counts and what is not covered. `checkpoint` defaults to the latest run checkpoint. |
| `GET /changes/diff?root=&path=&checkpoint=` | Unified diff as hunks for a text file (UTF-8, under 1 MB); otherwise sizes and SHA-256. |
| `POST /changes/restore {root, path, checkpoint?}` | Puts one file back (or removes a file or link the agent created). |
| `POST /changes/undo {checkpoint?}` | Undo everything. Returns counts, what was kept and why, and the id of the "before undo" checkpoint. |
| `GET /changes/patch?checkpoint=` | Downloads `agentwarden-<id>-changes.patch`. |

`root` is `workspace` or `folder-N` (as listed in the response); `path` is relative,
with `/` or `\`. Events: `changes.checkpoint`, `changes.checkpoint_partial`,
`changes.restore_file`, `changes.undo`, each with a plain sentence.

The older manual snapshot API (`/snapshots`) is unchanged.

## How it works

- **Checkpoint** (`changes::before_start`, called in `sandbox::start` right before the
  agent is launched, after AgentWarden has written its own files for the run such as
  `task.txt`). It walks each folder breadth-first without following links or
  junctions and writes a manifest (relative path, size, modified time, SHA-256).
  File contents go into a content-addressed store
  (`<sandbox>\checkpoints\blobs\<2 hex>\<sha256>`), so a file that did not change
  between runs is stored once. Each copy is hashed again while it is written and
  checked. The last 5 run checkpoints and 3 "before undo" checkpoints are kept;
  older ones and unused copies are deleted.
- **Limits** per folder: 20,000 files and 1 GB. Small and normal files are saved
  first, large files and bulky folders (`node_modules`, `.git`, `target`, ...) last,
  so a limit leaves out the least valuable files. Everything left out is recorded with
  a reason and shown under "Not covered by Undo". A checkpoint that leaves files out
  records `changes.checkpoint_partial`; if saving fails, the agent still starts and
  `changes.checkpoint` with result `error` is recorded. A start never fails silently.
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
    AgentWarden resets the permissions it set for the sandbox and tries once more.

## Limits (honest)

- **Not covered**: the workspace's `tmp` folder; anything behind a link or junction
  (the link itself is listed); files past the 20,000 file / 1 GB limits; files that
  could not be read (for example locked by another program); unusual file names.
  These are listed in the tab and are never deleted by Undo.
- **Only content and modified time** are restored, not file attributes, permissions
  (ACLs) or alternate data streams.
- **Letter-case-only renames** (`Notes.txt` to `notes.txt`) are not reported.
- **Empty folders** are recreated or removed by Undo everything, but not listed as
  rows (the folder header shows the count).
- **Quick check trusts size and date.** An agent can change a file and set the size
  and date back; "Check thoroughly" catches that. Undo always does a thorough check.
- **Disk space**: checkpoints use up to the size of the covered files the first time;
  later runs only store files that changed.
- **Races**: another program that also has write access to the same folder could
  swap a folder for a junction between AgentWarden's check and its write. The agent
  itself cannot, because restore and undo require it to be paused or stopped. There
  is also a short window between the checkpoint and the launch where a restore
  request would be accepted.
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
  undoing the undo, a second run, and that the folder outside was never touched.
