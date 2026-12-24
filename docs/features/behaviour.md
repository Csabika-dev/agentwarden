# Unusual behaviour

AgentWarden gets to know what each protected AI tool normally does in each project. Once it has
watched long enough, it asks you first when the tool does something that is unusual for it there.
Example: Claude Code has worked in your `shop` project for a week and only ever opened files inside
it. Today it wants to open a file in your Documents folder. The fixed rules allow reading a
document, so without this part nothing would happen. With it, you get one question:

> This is unusual for Claude Code in this project: it does not normally open files in your personal
> folders (Documents, Desktop, Downloads and the like) when it works here.

**Learning only makes AgentWarden ask more, never less.** What the fixed rules ask about or block
stays exactly as it is, whatever was learned and whatever you marked as normal.

This part works in Guard mode (the AI tools you already use). Guard mode is not a wall: the tool asks
AgentWarden before each action, and a program running as you could get around that. This part sees
only what the tool reports about its own actions.

## How to use it

There is nothing to switch on. It starts by itself when a protected AI tool works in a project.

- **The first days are quiet.** AgentWarden only watches until it has seen 5 clean sessions on at
  least 2 different days in that project. Until then only the fixed rules apply.
- **When it asks**, the question is the tool's normal question (or AgentWarden's, for tools that
  cannot ask themselves), with a sentence like the one above as the reason. If an action does
  several unusual things, the one question names all of them. If several parts of AgentWarden have
  a reason, you still get one question that lists them.
- **A yes holds for the rest of that session, for the same kinds of thing in the same folders.**
  Allowing Claude Code to open one document does not allow it to open files in another folder of
  your Documents, and it does not allow deleting anything. Those are new questions. (Where your
  profile asks about the step every time, a yes counts once, and is not a yes on a day below.)
- **If you allow the same kind of thing on two different days**, AgentWarden treats it as normal
  for that tool in that project and stops asking about it, in every folder of that kind. The
  second question tells you so before you answer ("You allowed this on another day before. If you
  allow it again, AgentWarden treats it as normal from then on and stops asking about it."). The
  event list records it, and you can take it back.
- **Settings → "What is normal for your AI tools"** shows, for each tool and project: whether
  AgentWarden is still learning ("3 of 5 sessions, on 1 of 2 different days") or asks when
  something is unusual, what it learned by watching, and what is normal because you said so.
  There you can
  - mark something as normal yourself ("Tell AgentWarden what else is normal here"),
  - make it ask again ("Ask again"),
  - forget a project ("Forget this project"). AgentWarden then starts getting to know it again.
    What you allowed for the tool in every project (see below) stays until you use "Ask again".

  Below the projects the card says how many sessions AgentWarden learned from, and how many
  taught it nothing and why.

## What counts as unusual

AgentWarden sorts every file a tool opens, changes or deletes with its own file tools into a kind
of place, and looks at what was done there:

| Place | Opening files | Changing or deleting files |
|---|---|---|
| The project (the folder the session started in) | never unusual | changing: never unusual. Deleting with the tool's delete tool: unusual until you say it is normal |
| Temporary folders | never unusual | never unusual |
| The AI tool's own folder (`.claude` for Claude Code, `.codex` for Codex, ...), where it keeps its plans and memory | never unusual | never unusual |
| Download folders of build tools (`.cargo`, `.npm`, `.nuget`, ...), Windows, installed programs | never unusual | unusual until you say it is normal |
| A folder next to the project | learned by watching | unusual until you say it is normal |
| AppData, ProgramData, and settings folders in your home folder (name starts with a dot) | learned by watching | unusual until you say it is normal |
| Your personal folders (Documents, Desktop, Downloads, Pictures, Videos, Music, OneDrive, Dropbox) | unusual until you say it is normal | unusual until you say it is normal |
| Anywhere else on the PC | unusual until you say it is normal | unusual until you say it is normal |
| A place AgentWarden could not work out (a network path, a shortened name like `PROGRA~1`, `%VAR%`, more than 256 files at once) | unusual until you say it is normal | unusual until you say it is normal |
| **A file where keys, passwords or logins are kept**, outside the project | always asked, can never become normal | always asked, can never become normal |

A connected tool (MCP server) the AI tool has not used in this project is also unusual until you
say it is normal.

- **Learned by watching** means: seen in at least 3 clean sessions on at least 2 different days.
  This is for places where ordinary developer tools keep their files, so that you are not asked
  about them for ever.
- **Unusual until you say it is normal** can never be learned by watching, however often a tool
  does it. A hijacked agent cannot teach AgentWarden that reading your Documents is normal by doing
  it a thousand times. Only your own answer counts: "Mark as normal" in Settings, or a yes to the
  question on two different days. If the tool has done it in earlier sessions, the question does
  not claim otherwise; it then reads "it wants to ... AgentWarden asks about that until you say it
  is normal here."
- Your answer for *opening files in AppData* and *in settings folders* holds for that tool in every
  project, because a tool keeps its own settings in the same place whatever it works on. Every
  other answer holds for one tool in one project.
- **A different day** is another date (in UTC) that is also at least 12 hours later. A few minutes
  before and after midnight are one day.
- A search pattern (`src/**/*.rs`, `..\*`) is judged by the folder it starts in. `~` and the short
  name of your home folder (`C:\Users\JOHNDO~1`) are read as your home folder.

## What can never become normal

- **Files where keys, passwords or logins are kept**: `.ssh`, `.aws`, `.gnupg`, `.azure`, `.kube`,
  the gcloud and GitHub CLI logins, Docker's `config.json`, Windows' own credential stores, Maven's
  `settings.xml` and Gradle's `gradle.properties` in your home folder, `.npmrc`, `.pypirc`,
  `.netrc`, `.git-credentials`, `nuget.config`, `.env` files,
  browser logins and cookies, the stored data of desktop chat apps, password databases, key and
  certificate files (`*.pem`, `*.key`, `*.pfx`, ...), the host keys in `ProgramData\ssh`. Outside
  the project, opening or changing such a file is asked about every time once the profile counts,
  whatever kind of place it is in and whatever was learned about that place. It is never
  remembered, a yes to it never counts towards "normal", and the dashboard refuses to mark it.
  Inside the project and in temporary folders this part says nothing about them: the fixed rules
  check key files everywhere.
- **System changes, uploads, downloaded programs, disguised commands and attempts to change
  AgentWarden itself.** An action the fixed rules have a finding for in one of those categories is
  never remembered, even in a clean session, and a yes to it never counts.
- A file whose name or folder only *looks* like it holds secrets (`wallet`, `password`, a `secrets`
  folder) is judged by its place like any other file, but it is never remembered either.

This list is a fixed one. A key file of a program that is not on it, in a place that was learned,
is not asked about by this part. The fixed rules have their own, separate list.

## What it learns from, and what not

A session teaches something only if it was **clean** from start to end. It teaches nothing if

- hidden instructions were found in something the tool read, or the session was marked "tainted"
  (also if you cleared the warning later),
- anything was blocked, or you said no to a question, or nobody answered,
- a question was asked and AgentWarden never learned the answer,
- protection was paused for that tool or for all tools, or lockdown was on,
- AgentWarden was restarted in the middle of it, or missed some of its own records,
- you had its project forgotten in the middle of it,
- it was a security test,
- its trust score ended "risky",
- the tool did not say which folder it works in, that folder is not a plain local folder
  (a network path, a link, a junction, a folder that is gone), or it is too wide to be a project,
- it had fewer than 10 checked actions.

The card counts each of these, so you can see why a project is still "learning".

A session counts once, however many actions it had: ten thousand actions in one session are one
session, and each kind of thing in it counts once. A session that reports nothing for 30 minutes
is over. If the same session goes on after that (the lid was closed over lunch), what follows is
a session of its own, unless the first part was not clean: then the rest teaches nothing either.

## The project is the folder the tool works in, and never a broad one

The project is the folder the AI tool reported when the session began. AgentWarden does **not**
look for a `.git` folder to find "the real project": a hostile repository, or a hijacked agent,
could create a `.git` folder in your home folder and make everything you own "the project".

AgentWarden has no opinion, and learns nothing, when the session's folder is

- your home folder (in any spelling: Windows ignores upper and lower case, and so does
  AgentWarden) or any folder above it, another person's home folder, or a drive root,
- Documents, Desktop, Downloads, Pictures, Videos, Music, wherever Windows says they are (also
  when they were moved to another drive or have a name in another language), your OneDrive folder
  and every folder directly in it (a project *inside* Documents is fine),
- `AppData` and the folders directly in it, the Windows folder, `Program Files`, `ProgramData`, `Users`,
- a folder where keys are kept (`.ssh`, `.aws`, ...),
- a network path, a link or a junction, or a path that cannot be read from its text alone
  (`%VAR%`, short names like `PROGRA~1`).

## How it works

- **Core** (`crates/warden-core/src/anomaly.rs`, no I/O): turns an action into fixed words such as
  `read:personal`, `write:neighbour`, `delete:project`, `read:keys` or `mcp:github`. Paths are
  judged from their text alone (lower-cased, `..` resolved, nothing opened). Only these words are
  ever stored. A command, a file name or other text from an agent is never kept. The name of a
  connected tool is kept only if it is plain (`a-z`, `0-9`, `.`, `_`, `-`, at most 40 characters);
  otherwise it becomes `mcp:*`.
- **The question's key** is what Guard core remembers a yes by, for the session. It is all the
  unusual kinds of the action, joined with `+`, then `@` and a fingerprint of the folders outside
  the project that the action touches (16 hex digits of a SHA-256; the folders themselves are not
  in it). Example: `delete:personal+delete:project@1f0c...`. A kind that can never become normal
  ends in `!`. So a yes covers exactly these kinds in exactly these folders.
- **Adviser** (`crates/wardend/src/anomaly.rs`, registered with `crate::advise`): asked by Guard core
  before each action, while the AI tool waits. It uses memory only: no disk, no network, no model.
  Measured in a debug build on the (heavily loaded) build PC: 10,000 answers in 732 ms, 73 µs
  each, and 107 µs each while the whole test suite was running next to it.
  The session's folder is checked once, on another thread; until that is done there is no opinion.
  A folder that was no project is looked at again after 5 minutes. Its opinion can only be "ask".
  It also notes which kinds of thing the session did.
- **Learner**: follows the audit log (`crate::follow`, job name `anomaly`). It reads Guard core's
  records to know when a session ended and whether it was clean, and only then adds what the
  session did to the profile. A record is taken in once; a session counts once. Work that touches
  the disk runs off the daemon's event loop.
- **File**: `<data>\anomaly\profiles.json`. It is written only when this part learned something
  (at most every 5 seconds), and at once after you change something. It is the durable copy; the
  audit log is not replayed to rebuild it, because the log does not say what a session did.
- **What is read from the file is checked**: a position ahead of the audit log, a "project" that
  is too broad, entries under a wrong id, kinds that cannot be normal, and odd names are dropped.
- **Limits on what is kept**: 200 projects (first a folder AgentWarden never got to know, then the
  one not used for the longest time, is forgotten, and the card says how many were), 200 sessions
  followed at once (the quietest is dropped and teaches nothing), 2,000 remembered session ids,
  48 kinds of thing per project and per session. What was not seen for 90 days is forgotten.

### Events (category `anomaly`)

| Event | Meaning |
|---|---|
| `anomaly.ready` | AgentWarden has watched a tool in a project long enough and may ask from now on |
| `anomaly.normal` | something counts as normal from now on (`by`: `you` or `answers`; `everywhere`: for the tool in every project) |
| `anomaly.normal_removed` | you made AgentWarden ask about it again (`everywhere` as above) |
| `anomaly.reset` | you had a project forgotten |
| `anomaly.save_failed`, `anomaly.saved` | what was learned could not be written to the disk / can be written again. Recorded once each time that changes |

No record is written per action or per session: the audit log is permanent, and these are what
a person would want to see later. They carry the tool's id, the project folder's name and fixed
words, never a path, a command or a file name.

### API (signed-in dashboard only)

| Route | Body / answer |
|---|---|
| `GET /api/anomaly` | `{state: "ok"\|"degraded", notes: [plain], profiles: [{id, tool, tool_name, project, folder, state: "learning"\|"ready", sessions, days, need: {sessions, days}, since, last, learned: [plain], normal: [{key, plain, by, since, everywhere}], can_mark: [{key, plain}]}], sessions: {counted, not_learned: [{why, plain, count}]}, open_sessions, behind}` |
| `POST /api/anomaly/profiles/{id}/normal` | `{key}`; 400 for anything that cannot be normal; answers like GET |
| `DELETE /api/anomaly/profiles/{id}/normal/{key}` | asks about it again; answers like GET |
| `POST /api/anomaly/profiles/{id}/reset` | forgets the project; answers like GET |

The alert watcher's token and the hook program's token are refused on the three routes that
change something (tested).

## When something is wrong

- **The file is damaged or cannot be read.** It is set aside as `profiles.json.bad-<time>` in
  `<data>\anomaly\`, a `health.file_damaged` event is recorded, and learning starts again. The
  card says so for 30 days. Until AgentWarden has watched a project long enough again it does not
  ask about unusual behaviour there. The fixed rules are not affected.
  A file that another program holds open is tried again for a moment and then left where it is.
  AgentWarden does not overwrite it: it keeps what it learns in memory, says so on the card, and
  moves the file aside as soon as it can.
  To put an older file back by hand: stop AgentWarden, copy the `.bad-` file (or a backup) over
  `profiles.json`, start AgentWarden. A file that is damaged is set aside again.
- **The learner is behind or was away.** The card says how far behind it is, and
  `GET /api/health/jobs` lists the job `anomaly` with `behind`, `missed` and `last_error`. A
  session that was open when AgentWarden stopped, or while records were missed, teaches nothing.
- **The file cannot be saved.** The card says so and an `anomaly.save_failed` event is recorded
  (once, not every 5 seconds). AgentWarden keeps what it learned in memory and tries again every
  5 seconds; `anomaly.saved` is recorded when it works again.
- **"It says learning for a project I have used for weeks."** Open the list below the projects:
  it says how many sessions taught nothing, and why. The usual reasons: the sessions were all on
  one day, a single blocked action or unanswered question in each, the project folder is a link
  or a broad folder from the list above, or the file was damaged (the card says so).

## Enforced, observed, not seen

- **Enforced (as far as Guard mode enforces anything):** the question. An unusual action that the
  fixed rules would allow is held until you answer, through the tool's own hook.
- **Observed only:** which kinds of thing a session did. Nothing is blocked by this part, ever.
- **Not seen:** what a typed command does to files (`type C:\Users\me\Documents\x` in a shell is not
  recognised as reading Documents; only the tool's own file tools are), files you @-mention, tools
  that do not call their hooks, agents that run in the cloud.

## Honest limits

- It is quiet for a new project (5 clean sessions on 2 days). During that time only the fixed rules
  protect you. A hijack in the very first days of a project is not noticed by this part.
- A quiet hijack that causes no finding, no block and no warning can teach the three "learned by
  watching" kinds (opening files next to the project, in AppData or ProgramData, in settings
  folders) after 3 sessions on 2 days. They are learned for the whole kind of place, not folder by
  folder: asking about every new folder in AppData would bury the questions that matter. What
  holds keys, passwords or logins there (the list above) is asked about all the same. It cannot
  teach anything else.
- "Normal" is for a kind of place, not for one folder. After two yes answers on two days to
  opening documents, opening any file in your personal folders is normal for that tool in that
  project. Within one session a yes covers only the folders it was asked about.
- Places are judged from the path's text. A link or junction *inside* the project that leads to
  another folder counts as the project. A personal folder that Windows does not know as one (a
  second "Documents" you made yourself on another drive) counts as "anywhere else on the PC",
  which is still asked about, but such a folder can be a project.
- A project kept directly in your OneDrive folder (`OneDrive\shop`) gets no opinion: AgentWarden
  cannot tell it from OneDrive's own Documents or Desktop folder in another language. One level
  deeper (`OneDrive\code\shop`) is fine.
- A late evening and the next morning can count as one day (less than 12 hours apart). That only
  makes learning slower.
- The same project opened from two different folders (a second clone, a subfolder) has two profiles.
- A program running as you can edit `profiles.json`. AgentWarden drops what cannot be right when
  it reads the file, but it cannot tell whether a "normal" entry that could be right was really
  your choice. Guard mode refuses AI tools that try to change the file (the whole data folder is
  AgentWarden's own), but that is the tool's hook, not a wall. Signing the file would not help:
  the same program could read whatever AgentWarden signs with.
- Up to 5 seconds of learning can be lost when the daemon is killed. Sessions open at that moment
  then teach nothing; nothing is counted twice.
- The yes-on-two-days rule needs Guard core to record your answer together with the question's
  key. Where a tool asks you itself and AgentWarden never learns the answer, that session teaches
  nothing and the answer does not count.
- **Not built in this round:** the alert for sandboxed agents (inside a sandbox the wall settles
  which folders can be reached; the alert watcher's rules stay the only source of sandbox
  alerts), rules about bursts of new programs, learning per website, a list of recent unusual
  actions on the card, an on/off switch.
- Guard core now calls the adviser and writes the records the learner reads (a yes carries
  `decided_by: "you"`, `asked` and `advice`). The adviser needs five sessions over two days of
  history before it asks, so `tests/guard-e2e.mjs` does not reach it with the real Claude Code:
  this part is tested by calling the adviser and by feeding it records.
