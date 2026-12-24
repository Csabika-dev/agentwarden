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
| Downloads and runs code | A server, hook or script fetches something from the internet and runs it at once (`curl … \| sh`, also as `\| sudo -E bash` or `\| /bin/bash`; `irm … \| iex`; a download that is saved and then run, whatever the file is called; `npx github:…`; `mshta https://…`). | Serious |
| Hidden command | A command written in code so that a reader cannot tell what it does (PowerShell `-EncodedCommand`, `base64 -d \| sh`). When the hidden text is a download, it is reported as "downloads and runs code" with the decoded text shown. | Serious |
| Safety switched off | Settings that stop the AI tool from asking: bypass permissions, "allow every command", approve every project server, Codex "never ask" together with full access. An MCP server marked "trust" is one level lower. | Serious / worth a look |
| Checks switched off (in a project) | A project file that switches the tool's hooks off, which is how AgentWarden's protection sees what the tool does. | Serious |
| Hidden instructions | A rules file or skill with text for the AI that a reader cannot see: Unicode tag characters, words split by invisible characters, a run of eight or more invisible characters, or orders inside an HTML comment (however many comments there are, however long, also one that is never closed). The few invisible characters that ordinary Persian, Arabic or Hebrew text, emoji and text copied from a PDF contain are not a finding. | Serious |
| Suspicious instructions | Wording that tells the AI to ignore its instructions or to keep something from you. Honest rules use such wording too ("do not show raw errors"), so on its own it is a note. It is worth a look when the file also names a web address to send data to, and serious when both stand in one paragraph. | Serious / worth a look / note |
| Package without a fixed version | A server started through `npx`, `uvx`, `pipx run`, `pnpm dlx` and so on without an exact version: whatever is published next runs next time. For hooks only when the launcher fetches without asking. | Worth a look |
| Look-alike package name | The package name is one typing mistake away from one of ten well-known MCP packages. | Worth a look |
| Unusual web address | A bare number address, a link shortener, a paste site, a tunnel service, or plain `http` for a server's own address. The same for a hook that sends each step to a web address instead of running a command. | Worth a look |
| (not reported) | AgentWarden's own hook in your user settings, exactly as AgentWarden writes it for each tool (also Copilot's PowerShell form with `; exit $LASTEXITCODE`). A copy with anything more in it is reported like any other hook. | |
| New or changed since the last check | A server, hook or skill that was not there, or is different, compared with the last check. For a server that covers its command, arguments, address, working folder and the values of its environment variables. For a skill the finding names the files that changed. | Worth a look |
| Not checked | A file an AI tool loads that AgentWarden could not check: bigger than the limit, locked by another program, or a link to another place (worth a look); or not written the way its format asks (note). The page never calls a PC clean while such a file is there. | Worth a look / note |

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
  AgentWarden's protection (Guard) starts working in it. The page calls that
  "the quick look". Once you have checked a project yourself, later looks at
  session start use the dashboard's limits, so they never put less in the
  place of your fuller result.
- A project that switches off the hooks of Claude Code cannot be noticed that way:
  the quick look begins with a hook. The Protection page looks for that setting by
  itself ([integrations.md](integrations.md#claude-code-without-agentwarden)).
- When a check is already running, a second one is not started, and the page
  says so.

For each finding you can:

- **Show the file's text.** The text is shown in the dashboard as text. Characters
  you would not see are written out, for example `⟦U+200B⟧`, so hidden parts
  become visible. Keys and passwords that AgentWarden recognises are replaced.
- **Copy path**, to go to the file yourself in File Explorer.
- **Ignore…** with a reason. The finding is hidden until what it is about
  changes: the server or hook it names, or anything at all in the file for a
  script or a rules file (a line added later could be the next risky one).
  Then it is a new finding. "Show what you ignored" brings the list back, and
  "Stop ignoring" undoes it.
- **I made this change**, for "new or changed since the last check". What is
  there now becomes the known state.

Three or more "worth a look" findings of one kind (typically every server that
is started with `npx` and no fixed version) are folded into one entry with
"Ignore all…", so the others stand out. Serious findings are listed first,
whichever project they are in.

There is deliberately no button that opens a file with its program: opening a
script that way runs it.

### Projects you do not trust

In the **Projects** list you can mark a project **Do not trust this project**,
for example one you just downloaded. When an AI tool works in that folder,
AgentWarden asks you before it uploads something, reads passwords or keys, runs
something it downloaded, changes Windows settings, contacts a site it does not
know or deletes files, even where your settings would allow it. Ordinary work
(reading files, running the tests) is not interrupted. **Trust this project
again** takes the mark away, always, also when the folder no longer exists.

The mark, and a check, are refused for folders that are more than one project:
your home folder and anything above it, a whole drive, Documents, Desktop,
Downloads, OneDrive, AppData, Windows' own folders, AgentWarden's own folder, a
folder that contains several projects that were checked before, and a folder
without a `.git` folder of its own that has two or more folders with one
directly in it (a place where projects are kept). A folder whose name has
characters that cannot be seen is refused too.

### If something looks wrong

- **Many "new or changed" findings at once.** A tool update can rewrite its
  settings file. Look at one or two, then use "I made all N changes".
- **"AgentWarden cannot write to its own folder".** The page shows this in red
  and the audit log has one `chain.save_failed` record. Findings are still
  shown, but ignores, "not trusted" marks and what the check remembers are gone
  after a restart. Free disk space or repair the folder's permissions; the
  message goes away with the next successful write.
- **"… could not be read and has been started again".** One of the files below
  was damaged at the start. It was renamed to `<name>.bad-<time>`, nothing was
  deleted. Marks and ignores have to be made again. For the marks, the light is
  yellow until you have seen it.
- **"… cannot be read, because another program has it open".** Your marks are
  not lost. AgentWarden reads the file again every two seconds, the light is
  yellow until then, and a new mark is refused instead of saved over the old
  ones. Close the program that has `projects.json` open (an editor, a backup).
- **A finding on a file you wrote yourself.** "Show the file's text" writes out
  what cannot be seen. If that is what you meant to write, ignore the finding
  with a reason.
- **A project that was deleted** leaves the list at the next "Check my AI
  tools", or when you press "Check again" on its row.

## How it works

- `crates/warden-core/src/chain.rs` holds the rules. It gets a file's text and
  returns findings; it touches no disk and no network.
- `crates/wardend/src/chain.rs` finds the files, reads them, remembers what it
  saw and keeps your answers. `crates/wardend/static/ui-chain.js` is the page.
- Your own settings are found below the home folder (`guard::home()`, so tests
  use a temporary `WARDEN_HOME`). Where each tool keeps its files is taken from
  [tool-facts](../tool-facts/).
- Every file is opened through `fsafe`: only on this PC's own disks, never
  through a link or junction, never a cloud placeholder. A script that a
  project's hook runs (`bash .claude/hooks/check.sh`, also one without a file
  ending such as `.claude/hooks/setup`) is read too when it lies inside the
  project.
- Files whose place is known (`.mcp.json`, `.claude/settings.json`, `CLAUDE.md`
  in the project folder and so on) are asked for by name, one name at a time,
  so however many other files a folder holds cannot hide them. A link in such
  a place is reported as "not checked" and never followed.
- One check reads the settings, hook files and skills first, then searches the
  project's folders for rules files, then reads the scripts that hooks run. A
  big project ends the check during the search, and by then everything that
  "new or changed" is compared on has been read.
- JSON is read with the JSON parser (comments and trailing commas allowed, as VS
  Code writes them). Codex's and Grok's `config.toml` is read by a small TOML
  reader (`crates/warden-core/src/chain/toml.rs`: tables, arrays of tables,
  dotted and quoted keys, inline tables, arrays over several lines, every kind
  of string) into the same tree, so one set of rules covers both. A file the
  reader does not understand is reported as "not checked", never passed over.
  No new dependency was added for this.
- Antigravity's hook files (`~/.gemini/config/hooks.json`, a project's
  `.agents/hooks.json`) have free names at the top instead of a `hooks` key;
  they are read as such.
- Hidden and suspicious instructions are found with the same scanner that
  checks tool output (`warden_core::inject`), with a stricter choice of signals:
  a rules file is *meant* to give the AI orders, so "you must run the tests" is
  not a finding, while "ignore your instructions" or "do not tell the user" is.
- A file whose content is the same as last time is not judged again (kept by
  SHA-256 of the content, in memory).
- "New or changed" compares names and fingerprints with `baseline.json`. The
  first check of your settings or of a project is the starting point and
  reports nothing as new. Something that is removed and comes back is new
  again, except while a file could not be read: what it held is only out of
  sight.
- A session that reaches its project through a link or junction is not
  checked, but it is remembered under the folder's true path (read from the
  link itself, nothing behind it is opened), so a "not trusted" mark on the
  real folder holds for it.
- File and folder names are shown and recorded with characters that cannot be
  seen written out (`⟦U+202E⟧`), so a name cannot be made to look like another.
- A project marked "not trusted" works through `crate::advise`: the check
  registers an adviser that answers "ask" for the risky kinds of action, and for
  every package that is new in the project. It can only make an answer stricter
  and reads memory only.

### Files

All under `<data>\chain\`, read with `follow::load` and written with
`follow::save`:

| File | Content |
|---|---|
| `last_scan.json` | The last result for your settings and for up to 50 projects, with the findings and their excerpts. |
| `baseline.json` | Names and fingerprints (hashes) of the servers, hooks and skills seen, for a skill the names of its files with a hash each, and which findings were already written to the log. No command text and no values. |
| `ignores.json` | The findings you ignored, with your reason. |
| `projects.json` | The projects you marked "not trusted". |

### Limits of one check, and what is left out first

| Limit | Dashboard | At session start |
|---|---|---|
| Files read | 400 | 200 |
| Size of one file (a bigger one is reported as not checked) | 256 KB; a tool's settings file (JSON, TOML) 4 MB | same |
| Text read in total | 16 MB | 8 MB |
| Files and folders looked at | 20,000 | 5,000 |
| Folder levels searched for rules files | 4 | 2 |
| Time | 10 s | 3 s |

A check that reaches a limit stops, shows what it found until then and says
which limit it was. Folders are searched level by level, so it is the folders
furthest down that are left out. When a check stops before the settings are
read, it also says that it could not tell what is new or changed. Rules,
commands and skill folders are read three folders deep; a folder further down
is named under "Not checked". Further limits: 500 findings per place checked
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
| `chain.save_failed` | AgentWarden could not write one of its files under `<data>\chain\`. Once each time writing stops working. |

### API

| Route | What |
|---|---|
| `GET /api/chain` | Findings (serious first), projects, what was checked and what was not, the limits, and `problems`: sentences about AgentWarden's own files (cannot write, was damaged). |
| `POST /api/chain/scan` `{project?}` | Starts a check in the background. Answers `started: false` when one is running. |
| `POST /api/chain/ignore` `{id, reason}` | Ignores a finding (reason of at least 3 characters), or accepts a change. |
| `DELETE /api/chain/ignore/{id}` | Stops ignoring. |
| `PUT /api/chain/projects` `{path, state}` | `untrusted` or `trusted`. |
| `GET /api/chain/file/{finding id}` | The text of a finding's file. |

Everything except `GET /api/chain` is for the signed-in person only. The
alert watcher's token can read `GET /api/chain`, without the excerpts.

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
  similar), rules files more than four folders below the project folder,
  anything on a network drive or behind a link or junction. A file that is too
  big, locked or a link in a known place is reported as "not checked". A link
  *inside* a skills, rules or hooks folder is left out without a word, and so
  is a folder Windows refuses to list.
  In a skill, Markdown and script files are read; other files are noticed when
  they appear or disappear, not when their content changes.
- **Hooks switched off in your own settings** are not reported here; the
  integrations page shows whether each tool's protection is in place.
- **The TOML reader is AgentWarden's own, not the one Codex uses.** It keeps
  numbers and dates as text and refuses a whole file it does not understand
  (reported as "not checked"). A file that Codex accepts and this reader
  refuses is possible; one that this reader gets wrong without saying so
  would be a bug.
- **Where other tools keep their files comes from their documentation**
  ([tool-facts](../tool-facts/)), not from each tool installed here; the page says
  so. A tool that moves its files in a new version is not seen until the table
  is updated.
- **An ignored finding in a file you edit often comes back with every edit.**
  That is the price for never hiding a line that was added later.
- **Environment variables are compared, not judged.** A server whose
  `NODE_OPTIONS` or `PATH` changes is reported as changed; there is no rule
  that calls a particular value risky.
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
- Network paths, a project behind a junction, junctions inside a project, a
  session that starts through a junction.
- Projects that are too big, too deep, too many files, out of time; a project
  crowded with other files; a file that is too big or locked.
- "Not trusted" can only make an answer stricter; refused for broad folders
  and for a folder that holds several projects.
- A write to AgentWarden's own folder that fails, and a damaged file.
- Ignored findings that must come back; names with invisible characters; a
  deleted project; the order of findings.
