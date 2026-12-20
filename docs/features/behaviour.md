# Unusual behaviour

AgentWarden gets to know what each protected AI tool normally does in each project. Once it knows,
it asks you first when the tool does something it does not normally do there. Example: Claude Code
has worked in your `shop` project for a week and only ever opened files inside it. Today it wants to
open a file in your Documents folder. The fixed rules allow reading a document, so without this part
nothing would happen. With it, you get one question:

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
  cannot ask themselves), with the sentence above as the reason. If several parts of AgentWarden
  have a reason, you still get one question that lists them.
- **If you allow the same kind of thing on two different days**, AgentWarden treats it as normal
  for that tool in that project and stops asking about it. The event list tells you when that
  happens, and you can take it back.
- **Settings → "What is normal for your AI tools"** shows, for each tool and project: whether
  AgentWarden is still learning ("3 of 5 sessions, on 1 of 2 different days") or knows it, what it
  learned by watching, and what is normal because you said so. There you can
  - mark something as normal yourself ("Tell AgentWarden what else is normal here"),
  - make it ask again ("Ask again"),
  - forget a project ("Forget this project"). AgentWarden then starts getting to know it again.

## What counts as unusual

AgentWarden sorts every file a tool opens, changes or deletes with its own file tools into a kind
of place, and looks at what was done there:

| Place | Opening files | Changing or deleting files |
|---|---|---|
| The project (the folder the session started in) | never unusual | changing: never unusual. Deleting with the tool's delete tool: unusual until you say it is normal |
| Temporary folders | never unusual | never unusual |
| Download folders of build tools (`.cargo`, `.npm`, `.nuget`, ...), Windows, installed programs | never unusual | unusual until you say it is normal |
| A folder next to the project | learned by watching | unusual until you say it is normal |
| AppData, and settings folders in your home folder (name starts with a dot) | learned by watching | unusual until you say it is normal |
| Your personal folders (Documents, Desktop, Downloads, Pictures, Videos, Music, OneDrive, Dropbox) | unusual until you say it is normal | unusual until you say it is normal |
| Anywhere else on the PC, network paths, paths that cannot be understood | unusual until you say it is normal | unusual until you say it is normal |

A connected tool (MCP server) the AI tool has not used in this project is also unusual until you
say it is normal.

- **Learned by watching** means: seen in at least 3 clean sessions on at least 2 different days.
  This is for places where ordinary developer tools keep their files, so that you are not asked
  about them for ever.
- **Unusual until you say it is normal** can never be learned by watching, however often a tool
  does it. A hijacked agent cannot teach AgentWarden that reading your Documents is normal by doing
  it a thousand times. Only your own answer counts: "Mark as normal" in Settings, or a yes to the
  question on two different days.
- Your answer for *opening files in AppData* and *in settings folders* holds for that tool in every
  project, because a tool keeps its own settings in the same place whatever it works on. Every
  other answer holds for one tool in one project.

## What can never become normal

- **Keys, passwords, logins, system changes, uploads, downloaded programs, disguised commands and
  attempts to change AgentWarden itself.** The fixed rules own these. An action on a file where keys
  or passwords are kept (`.ssh`, `.aws`, `.env`, browser logins, `*.pem`, wallets and the like), or
  an action the fixed rules have a finding for in one of those categories, is never remembered,
  even in a clean session. Such a thing cannot be marked as normal either: the dashboard refuses.
- This part does not protect keys and passwords itself. It judges a key file like any other file
  in the same place and leaves the rest to the fixed rules.

## What it learns from, and what not

A session teaches something only if it was **clean** from start to end. It teaches nothing if

- hidden instructions were found in something the tool read, or the session was marked "tainted"
  (also if you cleared the warning later),
- anything was blocked, or you said no to a question, or nobody answered,
- a question was asked and AgentWarden never learned the answer,
- protection was paused, lockdown was on, or AgentWarden was not running for part of it,
- it was a security test,
- its trust score ended "risky",
- the tool did not say which folder it works in, or that folder is not a plain local folder
  (a network path, a link, a junction),
- it had fewer than 10 checked actions.

A session counts once, however many actions it had: ten thousand actions in one session are one
session, and each kind of thing in it counts once. A session that goes quiet for 30 minutes is over.

## The project is the folder the tool works in, and never a broad one

The project is the folder the AI tool reported when the session began. AgentWarden does **not**
look for a `.git` folder to find "the real project": a hostile repository, or a hijacked agent,
could create a `.git` folder in your home folder and make everything you own "the project".

AgentWarden has no opinion, and learns nothing, when the session's folder is

- your home folder or any folder above it, or a drive root,
- Documents, Desktop, Downloads, Pictures, Videos, Music, or your OneDrive folder itself
  (a project *inside* Documents is fine),
- `AppData` and the folders directly in it, the Windows folder, `Program Files`, `ProgramData`, `Users`,
- a folder where keys are kept (`.ssh`, `.aws`, ...),
- a network path, a link or a junction, or a path that cannot be read from its text alone
  (`%VAR%`, `~`, short names like `PROGRA~1`).

## How it works

- **Core** (`crates/warden-core/src/anomaly.rs`, no I/O): turns an action into fixed words such as
  `read:personal`, `write:neighbour`, `delete:project` or `mcp:github`. Paths are judged from their
  text alone (lower-cased, `..` resolved, nothing opened). Only these words are ever stored. A
  command, a file name or other text from an agent is never kept. The name of a connected tool is
  kept only if it is plain (`a-z`, `0-9`, `.`, `_`, `-`, at most 40 characters); otherwise it
  becomes `mcp:*`.
- **Adviser** (`crates/wardend/src/anomaly.rs`, registered with `crate::advise`): asked by Guard core
  before each action, while the AI tool waits. It uses memory only: no disk, no network, no model.
  Measured in a debug build on the (heavily loaded) build PC: 10,000 answers in 441 ms, 44 µs each.
  The session's folder is checked once, on another thread; until that is done there is no opinion.
  Its opinion can only be "ask". It also notes which kinds of thing the session did.
- **Learner**: follows the audit log (`crate::follow`, job name `anomaly`). It reads Guard core's
  records to know when a session ended and whether it was clean, and only then adds what the
  session did to the profile. A record is taken in once; a session counts once.
- **File**: `<data>\anomaly\profiles.json`, saved at most every 5 seconds and at once after you
  change something. It is the durable copy; the audit log is not replayed to rebuild it.
- **Limits on what is kept**: 200 projects (the one not used for the longest time is forgotten, and
  the card says how many were), 200 sessions followed at once (the quietest is dropped and teaches
  nothing), 2,000 remembered session ids, 48 kinds of thing per project and per session. What was
  not seen for 90 days is forgotten.

### Events (category `anomaly`)

| Event | Meaning |
|---|---|
| `anomaly.ready` | AgentWarden knows what is normal for a tool in a project and may ask from now on |
| `anomaly.normal` | something counts as normal from now on (`by`: `you` or `answers`) |
| `anomaly.normal_removed` | you made AgentWarden ask about it again |
| `anomaly.reset` | you had a project forgotten |

No record is written per action or per session: the audit log is permanent, and these four are what
a person would want to see later. They carry the tool's id, the project folder's name and fixed
words, never a path, a command or a file name.

### API (signed-in dashboard only)

| Route | Body / answer |
|---|---|
| `GET /api/anomaly` | `{state: "ok"\|"degraded", notes: [plain], profiles: [{id, tool, tool_name, project, folder, state: "learning"\|"ready", sessions, days, need: {sessions, days}, since, last, learned: [plain], normal: [{key, plain, by, since, everywhere}], can_mark: [{key, plain}]}], open_sessions, behind}` |
| `POST /api/anomaly/profiles/{id}/normal` | `{key}`; 400 for anything that cannot be normal; answers like GET |
| `DELETE /api/anomaly/profiles/{id}/normal/{key}` | asks about it again; answers like GET |
| `POST /api/anomaly/profiles/{id}/reset` | forgets the project; answers like GET |

The security analyst's token and the hook program's token are refused on the three routes that
change something (tested).

## When something is wrong

- **The file is damaged.** It is set aside as `profiles.json.bad-<time>`, a `health.file_damaged`
  event is recorded, and learning starts again. The card says so for 30 days. Until AgentWarden
  knows a project again it does not ask about unusual behaviour there. The fixed rules are not
  affected.
- **The learner is behind or was away.** The card says how far behind it is, and
  `GET /api/health/jobs` lists the job `anomaly` with `behind`, `missed` and `last_error`. If
  records were missed while a session was open (for example the daemon was stopped hard), that
  session teaches nothing.
- **The file cannot be saved.** The card says so; AgentWarden keeps what it learned in memory and
  tries again every 5 seconds.
- **"It says learning for a project I have used for weeks."** Look at the card's notes first. Then
  check: was the file damaged (see above)? Does the tool report its folder (a note says how many
  sessions did not)? Is the project folder a link or junction, or a broad folder from the list
  above? Were the sessions clean (a single blocked action makes a session teach nothing)? Were
  they all on one day?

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
  watching" kinds (opening files next to the project, in AppData, in settings folders) after 3
  sessions on 2 days. It cannot teach anything else.
- Places are judged from the path's text. A link or junction *inside* the project that leads to
  another folder counts as the project. Documents or Desktop moved to another drive by hand (not
  through OneDrive) are not recognised as personal folders; files there count as "elsewhere on
  this PC", which is still asked about, but such a folder can be a project.
- The same project opened from two different folders (a second clone, a subfolder) has two profiles.
- A program running as you can edit `profiles.json`. Guard mode refuses AI tools that try (the whole
  data folder is AgentWarden's own), but that is the tool's hook, not a wall.
- Up to 5 seconds of learning can be lost when the daemon is killed. Sessions open at that moment
  then teach nothing; nothing is counted twice.
- The yes-on-two-days rule needs Guard core to record your answer. Where a tool asks you itself
  and AgentWarden never learns the answer, that session teaches nothing and the answer does not count.
- **Not built in this round:** the alert for sandboxed agents (inside a sandbox the wall settles
  which folders can be reached; the security analyst's rules stay the only source of sandbox
  alerts), rules about bursts of new programs, learning per website, a list of recent unusual
  actions on the card, an on/off switch.
- Until Guard core is merged nothing calls the adviser and nothing writes the records the learner
  reads: this part was tested by calling the adviser the way Guard core will, and by feeding it
  records shaped as the event brief's contract says.
