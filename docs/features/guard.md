# Guard mode

Guard mode checks the AI tools you already use (Claude Code and others), in the
place where you use them. You do not move your work into a sandbox. Each tool
asks AgentWarden before it does something, and tells AgentWarden what it read
afterwards.

Guard mode is a second pair of eyes, not a wall. The AI tool runs as you, with
all your rights, and asks AgentWarden because its settings tell it to. See
"Honest limits" at the end. For work you do not trust at all, use a sandbox.

## What it does

- **Checks every action before it happens**: commands (Bash, PowerShell, cmd),
  files read and changed, web pages, searches, and calls to connected tools
  (MCP). Each action is *allowed*, *asked about*, or *blocked*.
- **Stays quiet for everyday work.** `git status`, `npm test`, `cargo build`,
  editing files in the project, deleting `node_modules`: nothing is asked.
- **Notices what matters**, in twelve kinds: secrets (SSH keys, password files,
  browser logins, `.env`), deleting, installing, system changes (registry,
  startup, services, firewall, antivirus, users), uploads, downloading and
  running a program, unknown websites, changes outside the project, disguised
  commands (encoded or hidden), actions of connected tools, actions that do not
  fit the task (with the optional local AI), and attempts on AgentWarden itself.
- **Protects itself.** Stopping AgentWarden, changing its files or its hook in a
  tool's settings, or calling its dashboard is always blocked, in every profile
  and also while Guard mode is paused.
- **Keeps a copy of a file before a tool changes or deletes it**, so you can put
  it back, and undo that again.
- **Looks for hidden instructions** (prompt injection) in what the tool reads:
  files, web pages, command output, answers of connected tools. When it finds
  some, it tells the AI to treat the text as plain data, records it, and from
  then on asks you before that session uploads or deletes data, reads secrets,
  changes the system, runs a download or opens unknown sites. You can clear this
  for a session once you have looked.
- **Records everything** in the audit log, in plain sentences.

## How to use it

1. Protect a tool on the **AI tools** page (that part adds AgentWarden's hook to
   the tool's own settings).
2. Pick a protection level on the Guard mode page:
   - **Casual**: asks about secrets, system changes, uploads, downloading and
     running programs, disguised commands, and deleting a lot at once (your home
     folder, Documents, a whole drive). Everything else is allowed.
   - **Developer**: also asks about bigger deletes (outside the project, the
     project's version history), changes outside the project and installing
     programs for the whole PC.
   - **Strict**: asks about every kind of risk, also the small ones, and blocks
     the dangerous cases: reading your keys and passwords, dangerous system
     changes, downloading and running programs, and disguised commands.
   - **Custom**: your own allow / ask / block per kind. Small everyday cases (a
     file in the project, the project's own packages) stay allowed.
3. Work as usual. When something needs your answer, the AI tool asks you itself
   where it can (Claude Code shows its normal permission question with
   AgentWarden's reason). Where a tool cannot ask, the question appears in
   AgentWarden's dashboard and the tool waits for up to two minutes; no answer
   means no.
4. **Pause** (15 minutes, 1 hour or 8 hours, for one tool or all): nothing is
   stopped except attempts on AgentWarden itself, everything is still recorded,
   and the pause ends by itself, also if the PC restarts in between.
5. **Sessions** shows each session of a tool: what it was asked to do, what it
   did, what was asked about or blocked, and the files it changed. *Put back*
   returns a file to how it was before the session touched it. AgentWarden keeps
   the present version first, so putting back can be undone. A file that was
   changed again after the tool's change is left alone unless you insist.
6. **When AgentWarden is not running**, tools keep working. By default nothing
   is checked then. You can choose "block risky actions" instead (see limits).

The light: **red** when something was blocked or hidden instructions were found
in the last 15 minutes and you have not looked yet; **yellow** when a question
waits for you, Guard mode is paused, or a protected tool needs attention;
**green** otherwise.

## How it works

```
AI tool ── runs before/after each action ──> warden-guard.exe hook <tool> <event>
                                                  │  POST /guard/hook (own token)
                                                  ▼
                                    wardend: guard/hook.rs
              the tool's dialect ─> Action ─> assess ─> allow / ask / block
                 (claude.rs, integrations)      │
                                                ├─ copies files first (backup.rs)
                                                ├─ records guard.check, counts (store.rs)
                                                └─ answers in the tool's own format
```

- **The decision** (`warden-core/src/guard.rs`, `guard/shell.rs`, `guard/paths.rs`)
  has no I/O. It splits a command line the way the shell would (chains, pipes,
  `cmd /c`, `powershell -Command`, `-EncodedCommand` (decoded and checked),
  `bash -c`, sub-expressions, here-documents), follows `cd`, and judges each
  command by its program and arguments. The strictest finding decides. Each
  finding has a kind and a size (small, clear, dangerous); a profile says from
  which size a kind asks or blocks. A table test holds 145 everyday commands that
  must stay quiet in *casual* and *developer* and 152 risky ones that must be
  noticed, across Bash, PowerShell and cmd.
- **The hook program** (`wardend/src/bin/warden-guard.rs`) is small and has no
  async runtime or HTTP library. It reads the tool's message (up to 16 MB),
  reads its token from `<data>\secrets\guard.token`, posts to the daemon and
  prints the answer. It finds the daemon through `warden-guard.json` next to
  itself, which the daemon writes at every start (data folder, port, process
  id, AgentWarden's own files). Whatever goes wrong, it prints nothing and
  exits with 0, which every tool reads as "no opinion", so a problem in
  AgentWarden never makes the AI tool unusable. It is a console program on
  purpose: tools that start hooks through a shell wait only for console
  programs. Tools start hooks hidden, so no window shows.
- **Allow means "no opinion"**: AgentWarden never tells a tool to skip its own
  permission question.
- **Questions.** `{stdout, stderr, exit}` is the usual answer of `/guard/hook`.
  When AgentWarden itself has to ask you, or copying files takes more than two
  seconds, the answer is `{"hold": {"id", "seconds"}}` and the hook program
  comes back with `{"hold": id}` to wait. A hook program that goes away
  withdraws its question.
- **Dialects.** `guard::Dialect` turns one tool's hook messages into actions and
  the decision into that tool's answer. Claude Code's is `guard/claude.rs`
  (tested with the real program, see below); the others belong to the
  integrations part and are looked up through `integrations::dialect`.
- **Storage** under the data folder: `guard.json` (settings),
  `guard\state.json` (pause, today's counters), `guard\sessions\<key>\`
  (`session.json`, and `backup\<n>.bin` for the file copies). 200 sessions and
  200 actions per session are kept.
- **Copies**: one per file and session, taken before the first change. Never
  copied: links, files that count as secrets, files over 20 MB, anything beyond
  500 MB per session; build output and package folders are skipped. Copies are
  kept for the 20 newest sessions.
- **Only ever stricter**: a tainted session, a low trust score
  (`trust::is_risky`) and the local AI's expectation (`localai::expectation`)
  can turn an *allow* into an *ask*. Nothing turns an *ask* into an *allow*.

API (dashboard sign-in required): `GET /api/guard/state`, `GET`/`PUT
/api/guard/config`, `POST /api/guard/pause`, `/resume`, `/seen`, `GET
/api/guard/sessions`, `GET /api/guard/sessions/{key}`, `POST .../trust`, `GET
.../changes`, `POST .../restore`. Events (category `guard`): `guard.check`,
`guard.injection`, `guard.session`, `guard.paused`, `guard.resumed`,
`guard.config`, `guard.backup`, `guard.restore`, `guard.trust`.

## Testing

- `cargo test -p warden-core guard` (the decision, the table test, sentences).
- `cargo test -p wardend guard::` (the daemon side, with Claude Code's messages).
- `node tests/guard-e2e.mjs <folder with wardend.exe and warden-guard.exe>`
  runs the **real Claude Code** (`claude -p`) with its settings folder, the home
  folder and AgentWarden's data in a temporary folder, and a mock in place of
  the model, so nothing reaches the real API or your real settings. It checks: a
  harmless command passes silently; reading a planted SSH key is refused and the
  model is told why; a planted injection is recorded, the model is warned in its
  next request and the session then asks about an upload; an edit is copied and
  put back; with the daemon stopped the hook does what "when off" says; and it
  measures the hook program's own time.

## Honest limits

- **Guard mode can be switched off by anything that runs as you.** The tool asks
  voluntarily. A program started by the tool (a script, a build step, a package's
  install script) is not checked, and neither is a tool whose hooks are turned
  off or that does not support them. AgentWarden blocks direct attempts on its
  own files and hooks, but this is not a guarantee.
- **Commands are read, not run.** The check understands common command forms. A
  command built at run time (from a variable, a file, another program's output)
  can do something the check did not see. Where it can tell that something is
  hidden (encoded commands, piped downloads) it says so; a script file is judged
  by its name, not its content.
- **What "when off: block risky" covers.** While the daemon is not running, the
  hook program can only refuse in Claude Code's format. Other tools are allowed
  then, whatever the setting. Nothing is copied or scanned while it is off; what
  was blocked is recorded when the daemon starts again.
- **Claude Code specifics**: files you mention with `@` are read without a tool
  call, so they are not checked. Code Mode (`REPL`) and sub-agents' own prompts
  are not looked into. A question in a run without a person (`claude -p`) counts
  as "no". Claude Desktop's ordinary chat has no hooks at all.
- **Copies** cover what an action announces: the file of an edit, the targets of
  `rm`, `del`, `Remove-Item`, `mv`, a redirect. A file changed by `sed -i`, a
  script or a build is copied only if the command names it. At most 300 files of
  a deleted folder are copied.
- **The project folder** is the folder the tool reports for each action. If a
  tool changes into a sub-folder, files above it count as "outside the project".
- **Hidden instructions** are found by patterns. New wordings can slip through,
  and a text that only talks about prompt injection can cause a warning (it then
  warns without tainting the session). The warning asks the AI to ignore the
  text; it cannot force it to.
- **Speed**: the hook program itself needs a few milliseconds; starting any
  program on Windows costs more than that, on every action of the tool.
