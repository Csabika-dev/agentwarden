# Supply chain check ("AI add-ons")

AI tools load extra parts when they start: MCP servers that give them new
abilities, skills, hooks that run commands, and rules files they follow
(`CLAUDE.md`, `AGENTS.md`, `.cursorrules` and the like). Whoever can change
those files can change what your AI tool does: a project you downloaded can
bring a hook that runs on your PC the moment the tool opens it, or a rules file
with instructions you cannot see.

The supply chain check reads those files and tells you what looks risky. It
**only reads**. It never runs a file, never opens one with a program, never
installs or starts a package to look inside, and never contacts the internet.

## What it reports

| Finding | What it means | Level |
|---|---|---|
| Downloads and runs code | A server, hook or script fetches something from the internet and runs it at once (`curl … \| sh`, `irm … \| iex`, `npx github:…`, `mshta https://…`). | Serious |
| Hidden command | A command written in code so that a reader cannot tell what it does (PowerShell `-EncodedCommand`, `base64 -d \| sh`). When the hidden text is a download, it is reported as "downloads and runs code" with the decoded text shown. | Serious |
| Safety switched off | Settings that stop the AI tool from asking: bypass permissions, "allow every command", approve every project server, Codex "never ask" together with full access. An MCP server marked "trust" is one level lower. | Serious / worth a look |
| Checks switched off (in a project) | A project file that switches the tool's hooks off, which is how AgentWarden's protection sees what the tool does. | Serious |
| Hidden instructions | A rules file or skill with text for the AI in invisible characters, or with orders inside an HTML comment. | Serious |
| Suspicious instructions | A rules file that tells the AI to ignore its instructions or to keep something from you. Serious when it also names a web address to send data to. | Serious / worth a look |
| Package without a fixed version | A server started through `npx`, `uvx`, `pipx run`, `pnpm dlx` and so on without an exact version: whatever is published next runs next time. For hooks only when the launcher fetches without asking. | Worth a look |
| Look-alike package name | The package name is one typing mistake away from one of ten well-known MCP packages. | Worth a look |
| Unusual web address | A bare number address, a link shortener, a paste site, a tunnel service, or plain `http` for a server's own address. | Worth a look |
| New or changed since the last check | A server, hook or skill that was not there, or is different, compared with the last check. | Worth a look |
| Could not be read | A settings file that is not valid, so nothing in it was checked. | Note |

Every finding says in one sentence what was found, why it matters and what you
can do, and names the file.

## Using it

Open **AI add-ons** in the dashboard.

- **Check my AI tools** reads your own settings of Claude Code, Claude Desktop,
  Codex, GitHub Copilot, VS Code, Cursor, Grok, Gemini CLI and Antigravity, and
  every project that was checked before.
- **Check a project…** reads one project folder. Type its full path. Network
  paths and folders behind a link are refused.
- A project is also looked at, with smaller limits, when an AI tool with
  AgentWarden's protection (Guard) starts working in it.

For each finding you can:

- **Show the file's text.** The text is shown in the dashboard as text. Characters
  you would not see are written out, for example `⟦U+200B⟧`, so hidden parts
  become visible. Keys and passwords that AgentWarden recognises are replaced.
- **Copy path**, to go to the file yourself in File Explorer.
- **Ignore…** with a reason. The finding is hidden until the risky part changes;
  then it is a new finding. "Show what you ignored" brings the list back, and
  "Stop ignoring" undoes it.
- **I made this change**, for "new or changed since the last check". What is
  there now becomes the known state.

There is deliberately no button that opens a file with its program: opening a
script that way runs it.

### Projects you do not trust

In the **Projects** list you can mark a project **Do not trust this project**,
for example one you just downloaded. When an AI tool works in that folder,
AgentWarden asks you before it uploads something, reads passwords or keys, runs
something it downloaded, changes Windows settings, contacts a site it does not
know or deletes files, even where your settings would allow it. Ordinary work
(reading files, running the tests) is not interrupted. **Trust again** takes
the mark away, always, also when the folder no longer exists.

The mark is refused for folders that are more than one project: your home
folder and anything above it, a whole drive, Documents, Desktop, Downloads,
OneDrive, AppData, Windows' own folders, AgentWarden's own folder, and a folder
that contains several projects that were checked before.

## How it works

- `crates/warden-core/src/chain.rs` holds the rules. It gets a file's text and
  returns findings; it touches no disk and no network.
- `crates/wardend/src/chain.rs` finds the files, reads them, remembers what it
  saw and keeps your answers. `crates/wardend/static/ui-chain.js` is the page.
- Your own settings are found below the home folder (`guard::home()`, so tests
  use a temporary `WARDEN_HOME`). Where each tool keeps its files is taken from
  `docs/dev/tool-facts/`.
- Every file is opened through `fsafe`: only on this PC's own disks, never
  through a link or junction, never a cloud placeholder, one folder level at a
  time. A script that a project's hook runs (`bash .claude/hooks/check.sh`) is
  read too when it lies inside the project.
- JSON is read with the JSON parser (comments and trailing commas allowed, as VS
  Code writes them). Codex's and Grok's `config.toml` is read by a small line
  reader that knows the handful of keys that matter.
- Hidden and suspicious instructions are found with the same scanner that
  checks tool output (`warden_core::inject`), with a stricter choice of signals:
  a rules file is *meant* to give the AI orders, so "you must run the tests" is
  not a finding, while "ignore your instructions" or "do not tell the user" is.
- A file whose content is the same as last time is not judged again (kept by
  SHA-256 of the content, in memory).
- "New or changed" compares names and fingerprints with `baseline.json`. The
  first check of your settings or of a project is the starting point and
  reports nothing as new. Something that is removed and comes back is new again.
- A project marked "not trusted" works through `crate::advise`: the check
  registers an adviser that answers "ask" for the risky kinds of action. It can
  only make an answer stricter and reads memory only.

### Files

All under `<data>\chain\`, read with `follow::load` and written with
`follow::save`:

| File | Content |
|---|---|
| `last_scan.json` | The last result for your settings and for up to 50 projects, with the findings and their excerpts. |
| `baseline.json` | Names and fingerprints (hashes) of the servers, hooks and skills seen, and which findings were already written to the log. No command text. |
| `ignores.json` | The findings you ignored, with your reason. |
| `projects.json` | The projects you marked "not trusted". |

### Limits of one check, and what is left out first

| Limit | Dashboard | At session start |
|---|---|---|
| Files read | 400 | 200 |
| Size of one file (bigger ones are not read) | 256 KB (scripts 64 KB) | same |
| Text read in total | 16 MB | 8 MB |
| Files and folders looked at | 20,000 | 5,000 |
| Folder levels searched for rules files | 4 | 2 |
| Time | 10 s | 3 s |

A check that reaches a limit stops, shows what it found until then and says
which limit it was. Folders are searched level by level, so it is the folders
furthest down that are left out. Further limits: 500 findings per place checked
(the least serious are left out, and the page says how many), 100 skills per
skills folder, 20 hook scripts per project, 50 projects kept (the one checked
longest ago makes room), 500 ignored findings (the oldest answer goes first, so
its finding shows again), 100 projects marked "not trusted" (the next one is
refused, none is dropped), 5,000 remembered servers, hooks and skills, 20 log
records per check.

### Events

Category `chain`. Only fixed words, validated names and file paths go into the
log; text from a file never does.

| Event | When |
|---|---|
| `chain.finding` | Once for each serious or "worth a look" finding, the first time it is seen (rule, kind, name, file, tool). |
| `chain.scan` | A check you started (counts). Checks at session start are not recorded. |
| `chain.ignored` | You ignored a finding or accepted a change. Your reason is not in the log. |
| `chain.project` | You marked a project "not trusted" or took the mark away. |

### API

| Route | What |
|---|---|
| `GET /api/chain` | Findings, projects, what was checked and what was not, the limits. |
| `POST /api/chain/scan` `{project?}` | Starts a check in the background. |
| `POST /api/chain/ignore` `{id, reason}` | Ignores a finding (reason of at least 3 characters), or accepts a change. |
| `DELETE /api/chain/ignore/{id}` | Stops ignoring. |
| `PUT /api/chain/projects` `{path, state}` | `untrusted` or `trusted`. |
| `GET /api/chain/file/{finding id}` | The text of a finding's file. |

Everything except `GET /api/chain` is for the signed-in person only. The
security analyst's token can read `GET /api/chain`, without the excerpts.

## What is enforced, and what is only observed

**Enforced**

- In a project marked "not trusted", risky actions of a protected AI tool are
  asked about. This needs Guard: it works for tools whose hooks AgentWarden
  manages, and it is as strong as those hooks.
- The check itself cannot run anything: the module has no code that starts a
  program, and a test fails if such code is added.

**Only observed**

- Everything else. A finding is a message to you. AgentWarden does not remove a
  server, edit a settings file or stop a tool from loading a risky add-on. You
  decide and change the file yourself.

## Honest limits

- **No list of known vulnerable versions is shipped.** The check cannot tell
  you that version 1.2.3 of a package has a security problem.
- **It does not know what a package does.** Nothing is installed or run to look
  inside. A server with a fixed version and an ordinary name produces no
  finding, whatever its code does.
- **Look-alike names are compared with ten well-known MCP packages only**, and
  only for one typing mistake. This is not typo-squat detection in general.
- **Only the text in the files is seen.** A program started by a server or hook
  can do anything; a command built at run time from harmless-looking parts is
  not recognised. The patterns cover the common ways to download and run, not
  every way.
- **Not checked:** editor extensions, Claude Code plugins, Docker images,
  folders with other people's packages (`node_modules`, `vendor`, `target` and
  similar), rules files more than four folders below the project folder, files
  bigger than 256 KB, anything on a network drive or behind a link or junction.
  In a skill, Markdown and script files are read; other files are noticed when
  they appear or disappear, not when their content changes.
- **Hooks switched off in your own settings** are not reported here; the
  integrations page shows whether each tool's protection is in place.
- **The TOML reader is small.** It understands the usual way `config.toml` is
  written; unusual layouts (keys with dots, inline tables for servers) can be
  missed.
- **Where other tools keep their files comes from their documentation**
  (`docs/dev/tool-facts/`), not from each tool installed here. A tool that
  moves its files in a new version is not seen until the table is updated.
- **Nothing is watched.** Changes are noticed at the next check, not when they
  happen.
- **Excerpts can contain secrets.** The line shown from a file has known key
  formats replaced, but a password written in a command line in its own way
  stays visible in the dashboard and in `last_scan.json`.
- **A program running as you can edit AgentWarden's files**, including the
  baseline and the "not trusted" list. A damaged file is set aside and the
  check starts fresh, which means the next check reports nothing as "new".
- **With very many files directly in one folder**, the entries past the limit
  are not looked at, in the order Windows lists them.

## Testing

`cargo test -p warden-core chain` and `cargo test -p wardend chain::`.

- A table of file pairs on real files under a temporary home folder and
  temporary projects: for each kind of finding and each tool one file that must
  be flagged and an almost identical one that must not.
- A realistic home folder and a realistic repository that must produce no
  findings at all.
- Files that would leave a trace if anything ran or opened them; the folders
  are compared before and after, byte for byte and by time of last change.
- Network paths, a project behind a junction, junctions inside a project.
- Projects that are too big, too deep, too many files, out of time.
- "Not trusted" can only make an answer stricter; refused for broad folders.
