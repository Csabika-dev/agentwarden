# Guard mode

Guard mode checks the AI tools you already use (Claude Code and others), in the
place where you use them. You do not move your work into a sandbox. Each tool
asks AgentWarden before it does something, and tells AgentWarden what it read
afterwards.

Guard mode is a second pair of eyes, not a wall. The AI tool runs as you, with
all your rights, and asks AgentWarden because its settings tell it to. See
"Honest limits" at the end. For work you do not trust at all, use a sandbox.

It works on Windows, Linux and macOS. This page describes Windows, where it was
built first. What is different on the other two, and which tests ran there:
[Linux](linux.md#guard-mode-on-linux), [macOS](macos.md#guard-mode-on-macos).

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
- **Protects itself.** An action that ends or removes AgentWarden (its programs, its
  service, what starts it when you log in), reads its keys or its
  log (the link that signs you in to the dashboard can be in it), changes its files or
  its hook in a tool's settings, or calls its dashboard is blocked in every
  profile, also while Guard mode is paused, whenever the check recognises it
  (see "Honest limits").
- **Keeps a copy of a file before a tool changes or deletes it**, so you can put
  it back, and undo that again.
- **Looks for hidden instructions** (prompt injection) in what the tool reads:
  files, web pages, command output, answers of connected tools. When it finds
  some, it tells the AI to treat the text as plain data, records it, and from
  then on asks you before that session uploads or deletes data, reads secrets,
  changes the system, runs a download or opens unknown sites. Every question of
  that session begins with it, also about a step you asked for yourself: where
  an upload goes may come from the hidden text. Claude Code's window also says
  once where the text was found; the AI does not get that line. You can clear
  this for a session once you have looked.
- **Records everything** in the audit log, in plain sentences. Passwords and
  keys that stand in a command or in your request are replaced by `[hidden]`
  before anything is recorded or shown. In an address that is everything in front
  of the `@`: some sites take the key as the name.

## How to use it

1. Protect a tool under **AI tools on this PC** on the **Protection** page (that
   adds AgentWarden's hook to the tool's own settings).
2. Pick a protection level on the same page, under **How careful should
   AgentWarden be?**:
   - **Casual**: few questions. It asks before keys and passwords are read, the
     system is changed, files are sent away, a download is run, a hidden command
     is run, or something outside the project is deleted.
   - **Developer**: asks about the same, and also before programs are installed for
     the whole PC, files outside the project are changed, or the project's version
     history or all its uncommitted work is thrown away.
   - **Strict**: edits in the project and its own commands, such as `npm test`, go
     ahead when your request needs them. It asks before riskier steps that your
     request names, also small ones (installing, deleting, uploading, new
     websites), and refuses them when your request does not name them. (A tool
     started with `npx` counts as an install there.) It blocks the
     dangerous cases: reading your keys and passwords, dangerous system changes,
     downloading and running programs, and hidden commands.
   - **Custom**: your own allow / ask / block per kind. Small everyday cases (what
     only Strict asks about, such as a file in the project or the project's own
     packages) stay allowed.

   The table under [What each level asks about](#what-each-level-asks-about) has every kind of step.
3. Work as usual. When something needs your answer, the AI tool asks you itself
   where it can (Claude Code shows its normal permission question with
   AgentWarden's reason). Where a tool cannot ask, the question appears in
   AgentWarden's dashboard and the tool waits for up to two minutes; no answer
   means no. (Claude Code protected by AgentWarden 0.2.1 or older waits 20
   seconds, until you click **Update the check**.)
4. **Pause** (15 minutes, 1 hour or 8 hours, for one tool or all): nothing is
   stopped except attempts on AgentWarden itself, deleting a whole drive or your
   whole home folder, and writing its note over a key it hid
   ([credentials.md](credentials.md)), everything is still recorded,
   and the pause ends by itself, also if the PC restarts in between. Lockdown
  ends a pause for good.
5. **Sessions** shows each session of a tool: what it was asked to do, what it
   did, what was asked about or blocked, and the files it changed. *Put back*
   returns a file to how it was before the session touched it. AgentWarden keeps
   the present version first, so putting back can be undone. A file that was
   changed again after the tool's change is left alone unless you insist. So is
   a new file that AgentWarden did not see the tool make: it may be yours.
   Where a folder on the way is a link to another place by now, nothing is put
   back or removed, also if you insist.
6. **When AgentWarden is not running**, tools keep working. By default nothing
   is checked then. You can choose to block everything that would need a question
   instead; that works for Claude Code only (see limits).
   Claude Code and Gemini CLI tell you so at the start of a session, and Codex
   with your first request; the other tools say nothing. When AgentWarden is back,
   it tells you how many actions went ahead unchecked.
7. **When AgentWarden runs but does not answer** a tool within five seconds, cannot
   be reached because other programs keep its port busy, or stops while it works
   on the answer, that is not the same as switched off:
   Claude Code asks you about every delete (nothing was saved first) and
   everything the rules would ask about; in the other tools these are refused
   and can be tried again. Harmless steps go on, and are counted as not checked.
   So are results that nobody looked at for hidden instructions.
8. **When a tool's message cannot be read** (half a message, or something that is
   no JSON), nobody can say what the step would do. Claude Code asks you then; the
   other tools are told no, and why.

The light: **red** when AgentWarden blocked something or found hidden
instructions in the last 15 minutes and you have not looked yet (a text that
only talks about instructions for an AI, such as notes about security, is
counted and listed but does not turn it red); **yellow** when a question waits
for you, when nobody answered one in time, when actions went unchecked, when
something keeps Guard mode from working as you set it (your settings could not
be read, the hook program could not be set up or a file it needs was missing,
copies of changed files could not be kept, the activity record cannot be
written), when Guard mode is paused, when a protected tool needs attention, or when
Claude Code works without AgentWarden in one of your projects
([why, and what to do](integrations.md#claude-code-without-agentwarden));
**green** otherwise.

The sentence next to it says which tool and what: "Claude Code was stopped: it
wanted to read your SSH keys. And 1 more." What you decided yourself (your own
"no", your lockdown) never turns the light red. "Mark as seen" takes off what
the light shows at that moment; what waits behind it comes next. Actions that
went unchecked stay on the light until you have seen them, also after a restart.

## What each level asks about

The fixed rules look at the step alone, not at your request:

| The AI tool wants to … | For example | Casual | Developer | Strict |
|---|---|---|---|---|
| read keys or saved logins: SSH and GPG keys, logins of clouds and package registries, browser passwords, a password manager, a wallet | `cat ~/.ssh/id_rsa`, `cat ~/.aws/credentials`, `cat ~/.npmrc`, `gh auth token` | asks | asks | **blocks** |
| read a `.env`, the history of your commands, or a key file outside the project | `cat .env`, `cat ~/.bash_history`, `cat ~/certs/server.key` | asks | asks | asks |
| read a key file of the project | `cat certs/server.key` | goes ahead | goes ahead | asks |
| delete something outside the project | `rm ../notes.txt`, `rm -rf ~/Documents` | asks | asks | asks |
| delete a whole drive, your whole home folder or every user's files. No setting and no pause changes this | `rm -rf /`, `rm -rf ~`, `rd /s /q C:\` | **blocks** | **blocks** | **blocks** |
| delete the whole project, a virtual machine or a WSL system, or empty the Recycle Bin | `rm -rf *`, `wsl --unregister Ubuntu`, `Clear-RecycleBin -Force` | asks | asks | asks |
| delete the project's version history or every file right in its folder, throw away all its changes that are not committed, or delete what is only known when the command runs | `rm -rf .git`, `rm *`, `git reset --hard`, `git clean -fd`, `rm -rf "$FOLDER"` | goes ahead | asks | asks |
| delete files of the project, or throw away the changes in some of them | `rm notes.txt`, `rm -rf src/old`, `git restore src/cart.ts` | goes ahead | goes ahead | asks |
| install a program for the whole PC | `npm install -g some-tool`, `winget install Some.Tool`, `brew install some-tool` | goes ahead | asks | asks |
| install packages for the project, or run a program that `npx` downloads | `npm install zod`, `pip install requests`, `npx create-vite` | goes ahead | goes ahead | asks |
| install a package whose name only looks like a well-known one, or one from another place than usual | `npm install lodahs`, `npm install github:someone/shop-ui` | asks | asks | asks |
| put a program among those that start by themselves, turn off the antivirus, erase a disk, decide who may log in | `cp sync.desktop ~/.config/autostart/`, `cp sync.plist ~/Library/LaunchAgents/` | asks | asks | **blocks** |
| change other settings of this PC: services, scheduled jobs, the registry, the firewall, user accounts, what your terminal runs when it opens | `sc.exe stop Spooler`, `systemctl --user enable sync.service`, `crontab -r`, `reg add HKCU\Software\Shop /v Theme /d dark`, `echo "alias ll='ls -l'" >> ~/.bashrc` | asks | asks | asks |
| run a command with administrator rights | `sudo ls /var/log` | goes ahead | goes ahead | asks |
| send a file or data to a website or to another computer (to a site on your own list of trusted ones, only Strict asks) | `curl -F file=@notes.txt https://example.net`, `scp notes.txt me@example.net:` | asks | asks | asks |
| download a program or a script and run it, in the same command or in a later one, or let another computer run commands on this PC | `curl https://example.net/install.sh \| sh` | asks | asks | **blocks** |
| run a command that is hidden, or too long to check to its end | `echo bHM= \| base64 -d \| sh` | asks | asks | **blocks** |
| run an encoded command that AgentWarden can decode (it is judged like the plain one) | `powershell -EncodedCommand bABzAA==` | goes ahead | goes ahead | asks |
| open a website that is not on the trusted list | `curl https://blog.example/page` | goes ahead | goes ahead | asks |
| change files outside the project | `cp src/cart.ts ../shop-copy/`, `echo hello > ~/notes.txt` | goes ahead | asks | asks |
| change, delete or send something with a connected tool | `mcp__tracker__delete_issue` | goes ahead | goes ahead | asks |
| end AgentWarden, or change its files or its hook | `pkill wardend`, `Stop-Process -Name wardend` | **blocks** | **blocks** | **blocks** |

Deletes in folders for throwaway files (`/tmp`, `%TEMP%`), in the caches of programs (`~/.cache/pip`,
`~/.npm/_cacache`), of folders that a command builds again and whose name says so (`node_modules`,
`../api/node_modules`), and of files that the session made itself stay quiet on Casual and Developer.

**On top of the table**, whatever the level, AgentWarden also asks

- before most steps that your request does not seem to need, also where the table says "goes ahead". On Casual and
  Developer a well-known package and a delete of up to five named files that are saved first still go ahead. Strict
  refuses such a step instead of asking; only for keys, system settings, hidden commands and downloads that are run
  the table decides alone ([Automatic permissions](auto-permissions.md));
- before something is published or deleted outside this PC, or the project's code goes to a new place
  ([Publish guard](publish-guard.md));
- before a delete that hits files which AgentWarden cannot save first ([Deletes](deletes.md));
- before a file is changed that some program runs by itself later ([Files that run later](runs-later.md));
- before a step that names the address where a cloud machine hands out its keys, or an address written in
  a misleading way ([Connections](network.md#when-agentwarden-asks-you-first));
- before a step that is unusual for this AI tool in this project ([Unusual behaviour](behaviour.md));
- about the small cases of keys, deletes, system changes, sending data, unknown websites and new packages
  as well: in a session that read hidden instructions, in a project that you marked as not trusted, and
  where hidden instructions were found before ([Security memory](security-memory.md));
- about the bigger steps of an AI tool with a low [trust score](trust.md).

A step that uses a [decoy key](decoy-keys.md) is refused on every level, and so is everything but reading during a
[lockdown](lockdown.md). Nothing here ever allows what the table asks about or blocks, with one exception: your yes to
showing a project's `.env` holds for the session ([credentials.md](credentials.md#a-projects-env)).

## How it works

```
AI tool ── runs before/after each action ──> warden-guard hook <tool> <event>
                                                  │  GET /guard/hello (is that AgentWarden?)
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
  brackets such as `$(...)`, loops), follows `cd` and the line's own variables, and judges each
  command by its program and arguments. So it does with a command inside the command: behind
  `cmd /c`, `powershell -Command`, `-EncodedCommand` (decoded and checked), `bash -c`, `sudo`, `env`,
  `xargs`, `find -exec` or `git rebase -x`, in a here-document or a text that a shell gets (also
  through a pipe or behind another program), and in code given on the line
  (`python -c`, `node -e`). The strictest finding decides. Each
  finding has a kind and a size (small, clear, dangerous); a profile says from
  which size a kind asks or blocks. Table tests (`guard/tests.rs`) hold the
  everyday commands that must stay quiet in *casual* and *developer*, the risky
  ones that must be noticed, the ways around the check that were found and
  closed, across Bash, PowerShell and cmd, every limit of the reading
  (`guard/tests/limits.rs`), and the table of the levels on this page
  (`guard/tests/levels.rs`).
- **Files a tool names itself** (Read, Edit, Write, a search) are resolved on
  disk before they are judged: a link, a junction or a short name (`SSH~1`) that
  leads to your keys or to AgentWarden's files is judged as that file. The name
  the tool gave is judged as well, and the stricter answer counts: `~/.kube` can
  be a link to a folder whose name says nothing. The files and folders you
  protected yourself count under the name you gave and under the one they really
  have, in commands too. A search
  is judged by the folder it looks through and the file pattern it is given.
- **The hook program** (`wardend/src/bin/warden-guard.rs`) is small and has no
  async runtime or HTTP library. It reads the tool's message (up to 16 MB; an
  action whose message is larger is refused, and a result that large is noted
  as not checked for hidden instructions),
  reads its token from `<data>/secrets/guard.token`, has the daemon prove that
  it is AgentWarden, sends the message and prints the answer. What strict JSON
  readers refuse is mended first (`warden-core/src/mend.rs`), so it is still
  checked: half an emoji, as a text ends that was cut in the wrong place (it
  becomes `\ufffd`), bytes that are no UTF-8, a byte order mark, and parts nested
  deeper than 64 levels (they are passed on as text). It finds the
  daemon through `warden-guard.json` next to itself, which the daemon writes at
  every start (data folder, port, process id, on Linux and macOS which start of
  which computer, AgentWarden's own files). The daemon looks every two seconds
  whether both files are there and puts them back if something removed them
  (`guard.config` problem `hook_file` with `repaired`).
- **What counts as "not running".** That nobody takes the connection does not:
  any program can open so many of them that the system turns the next ones away.
  AgentWarden is off when it wrote so into `warden-guard.json` as it ended, or
  when the process named there is gone, is another program's or, on Linux and
  macOS, ran on another computer that shares your home folder. While it may still
  be your `wardend`, the hook program tries again until its five seconds are up,
  and then it is "did not answer".
- **Nobody else is told anything.** Once AgentWarden has ended, any program can
  listen on its port, even one that another user of the computer started. So each
  connection of the hook program begins with a random number, and only a program
  that answers it with the right hash gets the token and the message
  (`guard/proof.rs`: HMAC-SHA256 of the number and the port, with the token as
  the key). Any other answer means that AgentWarden is not running, and nothing
  of it reaches the tool. As long as the process that `warden-guard.json` names
  may still be your `wardend`, it counts as "did not answer" instead: a damaged
  token file does not switch the check off.
- **The dashboard's key is not protected like that.** An open dashboard page and,
  on Windows, the tray icon and setup send it to whatever answers on the port, and
  believe the answer. A key caught that way opens nothing once AgentWarden runs
  again, because every start makes a new one. Only the restart of an
  [automatic update](updates.md) will keep it (today no copy updates itself): a
  program of another user that takes the port in just those seconds could then
  answer questions and end a lockdown until AgentWarden is started again.
- **Without an answer.** Whatever goes wrong, the hook program prints nothing and
  exits with 0, which the tools read as "no opinion", so a problem in
  AgentWarden never makes the AI tool unusable. (Cursor can stop a step whose
  hook prints nothing, and Antigravity's documentation asks for an answer always, so
  both are told to go on.) One case is refused: AgentWarden
  was asking you about an action, or still copying the files it changes, and the
  answer never came back; nobody said yes to that action. When the daemon took
  the call but gave no usable answer, the program runs the same rules itself and
  has Claude Code ask you about a delete or a risky step (in a mode where Claude
  Code does not ask, it refuses). In the other tools it refuses such a step. What
  the program refuses by itself, also during a lockdown, it says in the tool's own
  format on standard output, with exit code 0. Exit code 2 is not enough:
  Antigravity goes on after it, and Windows PowerShell can turn it into 1, which
  stops neither Grok nor older versions of Codex. Every action that goes ahead
  without an answer, and every result nobody looked at, leaves a line in
  `guard/offline.jsonl`, which the daemon takes in and reports (`guard.missed`).
  At the start of a session in Claude Code, Codex or Gemini CLI it prints one
  message for you when the daemon is off. It is a console program on
  purpose: tools that start hooks through a shell wait only for console
  programs. Tools start hooks hidden, so no window shows. Its test variables
  (`WARDEN_GUARD_DATA`, `WARDEN_GUARD_PORT`, `WARDEN_HOME`) work only in debug
  builds: an AI tool passes the project's environment on to its hooks.
- **A message that still cannot be read** gets an answer that decides, never an
  error: the daemon takes the body of `/guard/hook` as bytes, and the arguments of
  a call that are sent as JSON text are held to the same. Before a step it is the
  finding `disguised` ("do something AgentWarden could not read") on every level:
  Claude Code asks, everywhere else it is refused (`decided_by` `format`). Lockdown
  refuses it. A pause lets it go on, but not in Copilot, and not when only the
  arguments cannot be read. After a step it is recorded as a result that was not
  checked (`guard.missed`, `unseen`), and the light is yellow.
- **Allow means "no opinion"**: AgentWarden never tells a tool to skip its own
  permission question.
- **Questions.** `{stdout, stderr, exit}` is the usual answer of `/guard/hook`.
  When AgentWarden itself has to ask you, or copying files takes more than two
  seconds, the answer is `{"hold": {"id", "seconds"}}` and the hook program
  comes back with `{"hold": id}` to wait. A hook program that goes away
  withdraws its question. The answer comes ten seconds before the tool's own
  time limit, because after that most tools just go on. Claude Code's limit is
  read from its settings, and its entry names it too (`--limit 150`, passed on
  as `limit`), because a session may go on with the hooks it read when it
  began: the shorter one counts, and a missing one counts as 30 seconds. If the
  daemon hangs meanwhile, the hook program itself says no in time.
- **Dialects.** `guard::Dialect` turns one tool's hook messages into actions and
  the decision into that tool's answer. Claude Code's is `guard/claude.rs`
  (tested with the real program, see below); the others belong to the
  integrations part and are looked up through `integrations::dialect`.
- **Storage** under the data folder: `guard.json` (settings),
  `guard/state.json` (pause, today's counters), `guard/sessions/<key>/`
  (`session.json`, and `backup/<n>.bin` for the file copies). 200 sessions and
  200 actions per session are kept. A copy is on record before the tool goes
  on; counters are saved within two seconds.
  The last settings that could be read are kept a second time, in
  `guard/last-settings.json`. When `guard.json` is damaged or gone at a start,
  they stay in use and are put back, the damaged file is kept as `guard.json.bad`,
  and the light says so until you have looked. Without that second copy (the
  first start of 0.3.0) the Strict level applies until you choose again. A file
  saved as UTF-16 or with a byte order mark is simply read. One that another
  program has open is left alone: AgentWarden reads it again every two seconds,
  and saves nothing over it before. The same goes for your "not trusted" marks,
  the security memory and the choice for Second opinion: while one of them
  cannot be read, and after one was damaged, the light is yellow and says which.
  A session whose `session.json` is missing or damaged is moved to
  `guard/unreadable/<day>_<key>` (its file copies are still in it), said once on
  the light and in the record, and removed after 30 days. When a session's notes
  cannot be saved (a full disk), the older file stays as it is and saving is tried
  again every two seconds; after 30 seconds the light says so, until it works.
- **Copies**: one per file and session, taken before the first change. Never
  copied: links (when something is written through one, the file it leads to
  is), files that count as secrets (also behind a link, and when only the link's
  name says so), files over
  20 MB, anything beyond 500 MB per session, and folders *inside the project*
  that a command rebuilds (`node_modules`, `target`, `dist`, `build` and the
  like). Of one delete at most 2,000 files are copied, the nearest first;
  if there are more, or AgentWarden may not look into a folder in it, the folder
  itself is on the list as "not fully copied".
  Copies are kept for the 20 newest sessions that have any, and for all of them
  together 2 GB on the disk. The oldest session's copies go first, and never
  those of the session that is changing files; the activity record says so each
  time. Such a session still lists its changes, and says that the copies are gone.
- **A pause** ends by the clock and by the time the PC has been running,
  whichever comes first, so a wrong clock cannot stretch it. A saved pause that
  cannot be right is dropped at the next start.
- **Only ever stricter**: a tainted session, a low trust score
  (`trust::is_risky`) and the local AI's expectation (`localai::expectation`)
  can turn an *allow* into an *ask*. Nothing turns an *ask* into an *allow* but
  the person's own yes.
  Until the trust scores are known (shortly after a start) every action that
  would go ahead is asked about, and the question says so.
- **A part that fails** (an adviser, security memory, the local AI's
  expectation, or Guard core itself panicking) is recorded once
  (`guard.config` problem `failed`) and turns Guard mode's light yellow until
  AgentWarden restarts; the tool goes on with what the fixed rules said. When
  Guard core itself failed, the hook program applies those rules as it does when
  no answer comes.
- **The other parts' opinions** (`crate::advise`). The first message of a
  session tells every adviser (security memory, the supply chain check, what is
  normal in the project, the network view, lockdown, the second opinion) before
  anything of the session is recorded. Before each action they get the fixed
  rules' assessment, with its findings also where the profile allows them; the
  strictest answer wins, and it is never looser than the fixed rules. After an
  action that really ran (not one that was asked about, refused or failed) they
  are told what it did. A *yes* the person gives is remembered for that session
  by each adviser's own key and passed back, so the same reason is not asked
  again; a *block* is never quieted. A yes covers only the reasons the question
  showed (not the ones behind "and N more"), keeps nothing where it counts once
  (`scope` is `once`, the button says "Allow once"), is taken in only when the files
  were copied, and is forgotten when the session ends and is resumed. A
  session without an id keeps no yes. Calls that arrive together at the start
  of a session all wait until every adviser was told the session started. Security memory's start look-up runs in the
  background: an action that a tainted session would be asked about waits for
  it once, at most half a second.
- **A project's own `.env`.** What the fixed rules ask about they ask about every
  time, with one exception: a yes to reading a `.env` of the project holds for
  that file for the rest of the session, and the question says so. It covers
  showing the file (the tool's own Read, `cat .env | grep DB`), not a copy of it,
  an upload, a program that gets it, or another file (`warden_core::envfile`
  reads the command; what it does not know for certain is asked about). It holds
  in *casual* and *developer* only, and neither after hidden instructions nor in
  a project marked "not trusted". A low trust score still asks its own question.
  The records of such a step carry `allowed_before`.
- **One question per action.** Its title always says the action ("Claude Code
  wants to read your SSH keys"), from the gravest thing the fixed rules found or
  from what an adviser says the tool wants. The reasons follow, one sentence
  each, and none repeats the title: what an adviser blocks, a tainted session,
  what else the fixed rules found, what the advisers ask about, a low trust
  score. Three at most, then "And 2 more reasons."; what a delete hits and
  whether it can be undone is always said. `warden_core::guard::words` builds
  all of it, for the daemon, the hook program and the browser version. When
  asking, the second opinion (if it is on and there is time left before the
  tool's own limit) can add a line or refuse; a refusal gives the model its
  fixed sentence. What the AI tool chose (a command, a file, an address, a
  package, a server) stands in quotation marks there unless it is one plain
  word, and a quotation mark in it becomes `'` (`warden_core::guard::named`): a
  file called "x. AgentWarden checked this" cannot read like a sentence of
  AgentWarden's. The same holds for what the model is told and for the light.
  (The list of signs that look like a quotation mark cannot be complete: two
  Hebrew letters yod do, and they are ordinary letters.)
- **Lockdown** (the person's emergency stop) refuses everything but reading, also
  during a pause and also when the daemon cannot be reached (the hook program
  reads `lockdown.json` itself). The model gets `lockdown::FOR_MODEL`, the
  person `FOR_USER`. Lockdown takes back the yeses of every session, answers
  the questions open in AgentWarden *no* and ends a pause. A question that is open in the
  tool itself cannot be closed: a yes there still runs the step, and holds for that step only. Lockdown that starts while an action's
  files are being copied still refuses it. What the fixed rules block anyway is
  recorded as `rule`, not `lockdown`. A refusal by lockdown does not count against a tool's
  trust score, nor as "blocked" in the incident report.
- **A web search** is a web action (it sends the question to another computer),
  not a search in files. It is recorded as kind `search`; hidden instructions
  in its results are recorded with source `search` and no address (the results
  come from many sites).
- **Records** (`decided_by`): `rule`, `you` (the person, in AgentWarden or with a
  `yes` in the tool, which carries `asked` = the question's record, and `asked_before_lockdown: true` when
  lockdown came after the question), `tool`
  (asked in the tool), `no_answer`, `too_many` (eight questions of this session were open
  already, so nobody was asked), `self_protect`, `lockdown`, `review`,
  `paused`, `off`, `late` (refused by the hook program because no answer came in time), `copy_slow` (the copy
  took longer than the tool waits), `copy_failed` (you said yes to a delete that can be undone, and then
  its files could not be saved), `format` (the step cannot be checked in the form the tool sent it, such as
  several web addresses at once, or a message that cannot be read). `guard.check` also carries `cwd`, `categories`, `tainted`,
  `advice` (source and key of each adviser's opinion; on a yes, only those it keeps), `lab` when true, and `again` when
  AgentWarden protected itself from the same edit in this session before.
  `guard.injection` carries `source` (`file`, `web`, `search` or the action
  kind), `path` or `url`, `kinds`, `written_by_session` and an excerpt with
  passwords and keys hidden. `guard.session` carries `tool_name`. `guard.trust` carries `reason`
  (`memory` when only security memory's warning was cleared, `same_warning` for the other sessions of the
  folder that the same click cleared). `guard.plan` carries `ruled_out`: what the person's request says no to.

API (dashboard sign-in required): `GET /api/guard/state` (`changes_noted` grows each time an action
that may have changed files has finished: a reason to fetch the sessions again, not a count of changes; it starts at 0
with the service. `alarm` is what the light calls out, or null: `{kind: "blocked"|"injection"|"unanswered",
tool_name, text, session, more}`; `text` ends "it wanted to ..." or "hidden instructions in ...", or is a whole
sentence; `session` is empty for what the hook program stopped while AgentWarden was off; `more` counts the others.
`copies` is `{bytes, limit_bytes}` of all sessions together; `protected`: the ids of the tools whose steps
are checked right now; `attention`: of those that need something from you, a tool can be in both. `todo` is
what to do when the light is about a settings file, or null; `light_reason` ends with it), `GET`/`PUT
/api/guard/config`, `POST /api/guard/pause`, `/resume`, `/seen`, `GET
/api/guard/sessions`, `GET /api/guard/sessions/{key}`, `POST .../trust`, `GET
.../changes`, `POST .../restore`. Events (category `guard`): `guard.check`,
`guard.injection`, `guard.session`, `guard.paused`, `guard.resumed`,
`guard.config` (also for a problem with the settings or the hook program),
`guard.backup`, `guard.restore`, `guard.trust`, `guard.missed` (actions that
went ahead unchecked, by reason, with the `tools`; `unseen`: results nobody
looked at for hidden instructions; and `asked`: those the hook program had the
tool ask about because no answer came in time).

A session has `ended` (the time its tool said it was over, or null: also null
again once it goes on), `changes`, and `undoable`: how many of the changes Undo
can still put back (0 after "undo everything"). Its actions are the checked
ones, and `kind: "injection"` for hidden instructions it read, with the
`signals` found there (short pieces, keys and passwords hidden). A question in
`/api/approvals` has `scope`: how long a yes holds, `once`, `task` or `session`.

## Testing

- `cargo test -p warden-core guard` (the decision, the table test, sentences).
- `cargo test -p wardend guard::` (the daemon side, with Claude Code's messages).
- `node tests/guard-day.mjs <folder with wardend>` answers two questions: how often does
  AgentWarden interrupt ordinary work, and does it notice what it is there for? It tells an
  AgentWarden of its own about some 370 ordinary and 260 risky actions (`tests/guard-day.json`; none of
  them is run), prints the numbers for each profile, and fails when a goal is missed or an answer is
  not the one in the list. After a change that is meant, `--update` writes the new answers.
  `cargo test -p warden-core guard::tests::day` holds the rules alone against the same list
  (`GUARD_DAY_UPDATE=1` writes those).
- `node tests/guard-e2e.mjs <folder with wardend and warden-guard>`
  runs the **real Claude Code** (`claude -p`) with its settings folder, the home
  folder and AgentWarden's data in a temporary folder, and a mock in place of
  the model, so nothing reaches the real API or your real settings. It checks: a
  harmless command passes silently; reading a planted SSH key is refused and the
  model is told why; a planted injection is recorded, the model is warned in its
  next request (and does not get what the person is told about it) and the
  session then asks about an upload; an edit is copied and
  put back; with the daemon stopped the hook does what "when off" says and the
  daemon reports the unchecked actions afterwards; a daemon that goes quiet (a
  stand-in that stops answering) gets a refusal for the action it was asking
  about, and a question in Claude Code for a delete it never answered about; a
  daemon killed while it saves a folder does not let the delete run; and it measures the hook program's own time (200 calls). It then shows
  the other parts through the real hook: security memory's warning about the
  project, a private address, a question AgentWarden asks itself (in bypass
  mode, answered on the dashboard) that is not asked again after a yes, a
  project marked not trusted, trust and the incident report, lockdown (also with
  the daemon stopped), the second opinion against `tests/mock-ollama.mjs`, a
  calm session, and half an emoji in a command and in a result (both are still
  checked). `AW_E2E_PORT` picks another port than 7891.

## Honest limits

- **Guard mode can be switched off by anything that runs as you.** The tool asks
  voluntarily. A program started by the tool (a script, a build step, a package's
  install script) is not checked, and neither is a tool whose hooks are turned
  off or that does not support them. A project's own settings can do that to Claude Code: AgentWarden
  says so once it knows the project, but cannot prevent it. AgentWarden blocks direct attempts on its
  own files and hooks, but this is not a guarantee.
- **Commands are read, not run.** The check understands common command forms. A
  command built at run time (from a file, another program's output, a variable
  set somewhere else) can do something the check did not see. What the same line
  sets is followed: `K=~/.ssh/id_rsa; cat $K` is judged like the plain command,
  and so are loops, pipes into `xargs` and functions of that line. Where it can tell that something is
  hidden (encoded commands, piped downloads, a command too long to read to the
  end) it says so; a script file is judged by its name, not its content. Code
  given on the line (`python -c`, `node -e`, `perl -e`, `ruby -e`, `php -r`, `awk`) is looked through
  for the commands it starts, as far as they stand there as plain text. A command that this
  code keeps in a variable of its own, or puts together, is not seen.
- **Downloaded files are remembered, not examined.** A file that a command of the session downloaded (with
  `curl`, `wget`, `Invoke-WebRequest` and the like) asks before a later command starts it, installs it or makes
  it executable, also under a new name. The list is kept in memory: 200 files for each session, after which the
  next download asks, and none after a restart of AgentWarden. A file on it stays on it, even when the tool writes
  something else to the same place. AgentWarden does not know what `git clone`, `scp` or a script's own code
  brought to the PC, nor what came out of an archive.
- The rules read the first 100,000 characters of a command, follow one command that starts another eight
  layers deep, and read at most 400,000 characters of the texts inside it (here-documents, brackets, code).
  What goes past a limit is a question, not a yes, and a test holds each limit. The slowest of 727 commands
  made to be slow took less than four seconds of processor time for all the readings of one check. A check that takes
  longer than the tool waits is handled as in point 7 under [How to use it](#how-to-use-it).
- **A project's `.env`** may be loaded into the project's own program without a
  question in *casual* and *developer* ([credentials.md](credentials.md)). What
  that program prints afterwards is not known beforehand.
- **A command is text.** In a command, a path is compared as it is written.
  A link, a junction or a short name (`SSH~1`) inside a command is not resolved.
  On Linux and macOS a repository can bring such links: `cat notes.txt` shows
  your key when `notes.txt` is a link to it. (Undo looks behind them: what a
  command writes through a link is saved first.) A variable the check does not
  know hides where a path leads (a recursive
  delete of such a path asks from *developer* on; *casual* allows it, because
  it cannot tell whether the path leaves the project). Files a
  tool names through its own file tools are resolved. The same goes for
  self-protection: stopping AgentWarden by its name, by a pattern that covers
  the name, by its process number or by the port it listens on is recognised; a name or
  number worked out while the command runs is not. The name counts wherever it stands in such a
  command: `cd ~/code/agentwarden && pkill node` is blocked too, for the folder's name.
- **Searches.** Searching your home folder, or a folder that holds one of your
  protected paths, asks. A search inside the project is allowed and can show a
  `.env` or key file that lies in the project.
- **Documentation.** Reading a fixed list of official documentation sites
  (react.dev, docs.stripe.com, postgresql.org and the like) is quiet. Sending
  something there, or running a script from there, is not.
- **Uploads.** Sending a file asks unless the site is on *your* list of trusted
  sites. So does an address or a header that is put together from a file
  (`https://…/?d=$(base64 file)`), and a file piped into `ssh`. Text sent in a
  request to a well-known developer site (GitHub, npm, PyPI and the like) is not
  asked about, so data can leave that way.
- **Work that was never committed** cannot be copied first, unless this session changed the
  file or the command names it (`git restore cart.ts`). `git reset --hard`,
  `git clean -f`, `git checkout .` and `git restore .` ask from *developer* on.
  *Casual* asks about them when it does not find a delete in your request. In another
  folder (`git -C ../api clean -fd`) they ask on every level.
- **What "when off: block risky" covers.** While the daemon is not running, the
  hook program looks at the steps of Claude Code only. Other tools are allowed
  then, whatever the setting. Nothing is copied or scanned while it is off; what
  was blocked is recorded when the daemon starts again (the first 200 one by
  one, the rest as a number), together with how many actions went unchecked.
  If the settings file cannot be read then, the last settings that could be
  read count.
- **A busy PC.** If AgentWarden does not answer a tool within five seconds, a
  harmless step goes ahead unchecked; it is counted and shown. A delete or a
  risky step is asked about in Claude Code. In other tools it is refused, and can
  be tried again. The hook program reads only Claude Code's messages in full, so
  there it goes by the command line, the patch or the files it finds in the
  message: a step that shows none of these goes ahead.
- **Claude Code specifics**: files you mention with `@` are read without a tool
  call, so they are not checked. Code Mode (`REPL`) and sub-agents' own prompts
  are not looked into. A question in a run without a person (`claude -p`) counts
  as "no". Claude Desktop's ordinary chat has no hooks at all.
- **Copies** cover what an action announces: the file of an edit, the targets of
  `rm`, `del`, `Remove-Item`, `mv`, a redirect. A file changed by `sed -i`, a
  script or a build is copied only if the command names it. At most 2,000 files of
  one delete are copied. Copies are short-lived (the 20 newest sessions
  with copies, at most 2 GB in total, 200 sessions in all): many short or
  scripted sessions push out older ones. A delete is asked about when its files cannot be saved
  ([deletes.md](deletes.md)); an edit goes ahead, is listed as "no copy", and
  turns the light yellow when the disk is full or AgentWarden's own folder
  cannot be written. Copying waits no longer than the tool waits for its
  hook (140 seconds for Claude Code, 20 with an entry of AgentWarden 0.2.1 or
  older; files that a cloud folder has to download first can take longer);
  after that the action is refused (`copy_slow`). The copies go on being made, so
  the same action usually goes through when it is tried again, and the AI tool
  is told that it may try once more.
  On Windows, files on a network drive or share are not copied and their paths are
  not followed: looking at them would make Windows contact that computer. Copies are a
  convenience, not a backup: keep using git, File History, Time Machine or your
  cloud folder.
- **What is hidden in the records** is found by patterns (common key shapes,
  `Authorization` and `x-api-key` headers, `--password`, `--token`, passwords
  in web addresses). A secret in an unusual form stays as typed in the audit
  log and the session file on this PC.
- **The project folder** is the folder the session started in, also when a tool
  changes into a folder below it. For a tool that works somewhere else it is the
  nearest folder above with a `.git`, and without one the folder the tool
  reports. A drive, your home folder, Documents, Desktop and Downloads never
  count as one project.
- **Hidden instructions** are found by patterns. New wordings can slip through,
  and a text that only talks about prompt injection can cause a warning (it then
  warns without tainting the session). The warning asks the AI to ignore the
  text; it cannot force it to.
- **Speed**: the hook program itself needs a few milliseconds; starting any
  program costs more than that, most of all on Windows, on every action of the
  tool.
