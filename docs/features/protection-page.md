# Protection page

The page a person sees first: is AgentWarden watching my AI tools, does anything need me,
and what did the tools do. It belongs to [Guard mode](guard.md).

## What it does

From top to bottom: the light, what needs a decision, the last sessions, the AI tools, and then one
row each for the level, the local AI and lockdown. A card that has nothing to say is not shown. Until
a tool is protected the page stays short: one big button, and those rows without their details. On a
PC without any AI tool that button leads to [Test your protection](testlab.md#check-guard-mode).
From a window width of 1600 px on there are two columns: what happens now (the light, what needs a
decision, the sessions) on the left, what is set up once on the right. The order for the keyboard and
for screen readers stays the same.

- **The light.** One picture and one sentence: *Lockdown is on since 09:39* (red padlock; it wins over
  every other state), *Protection is on* (green shield), *Something is waiting for you* (yellow
  triangle: a question is open), *Something needs a look* (red square with a cross), *Protection is
  paused until 15:20* (pause sign), *Nothing is protected yet* (grey, dashed), or in AgentWarden's own demo
  *This is the demo*, with the way to its agent: the demo checks none of your AI tools. A gap in the
  protection is yellow and says what it is and what to do: *Protection is not complete* (with how to
  restart AgentWarden, when only that helps), *2 actions of Codex were not checked* and *Some actions
  may not have been checked* (with *Open Activity*, which knows when), *Some changes cannot be undone*
  and *The activity record is not complete* (with AgentWarden's data folder, where the disk may be
  full), *An AI tool is not checked* (its settings file keeps the check from running: what to change in it,
  with *Copy the path*), *Not checked everywhere* (a project's own settings switch the checks off: its row
  below says where), *A question was not answered in time*. A pause does not hide such a gap. Without the service
  the light is grey: *AgentWarden is not running* or, after a restart, *Not connected*, each with what
  to do. Each state has its own shape and words, so it does not depend on colour.
  The sentence under it is the service's own (`light_reason` of `/api/guard/state`): "Claude Code was
  stopped: it wanted to … And 2 more." Below it: what was checked, asked and blocked today (nothing
  that is zero), and the latest event with *Undo* when it changed files, else *Show details*. An event
  the light has just named is not said again.
  Two buttons at most, what helps first comes first: *See what happened* (the session of `alarm`;
  *Open Activity* for what was stopped while AgentWarden was off, which belongs to no session), *Mark as
  seen* (red) or *Got it* (yellow), *Pause protection*, *Turn protection back on*, *Protect Claude Code*
  / *Protect 3 AI tools*, and without any AI tool *Try pretend attacks* (opens *Test your protection*,
  where nothing starts by itself) with *Check again*. Where two others come first, *Pause protection* is a row
  of the settings below, so it can always be reached. A waiting question has no button here: its answers
  are in the bar above, and the light says so. Marking something as seen takes off only what the light
  shows: what waited behind it comes next. A problem that only a restart mends (`problem_stays`) has no
  such button.
  During lockdown the card also names every sandbox that could not be paused, says to answer a question that is
  open in an AI tool with No, folds what still works
  and what lockdown cannot stop, and has *End lockdown*. The service refuses pausing and resuming then,
  so those buttons are not shown.
- **Needs your decision (n).** One card, one row per item: sessions that read hidden instructions
  (*See what it read*, *Clear the warning*), sessions that work where security memory remembers some
  (*Show why*, *Clear the warning*, *It was a false alarm*), AI tools whose protection stopped working, or
  whose check has to be written again (*Protect again*), projects in which Claude Code works without
  AgentWarden (the file and the line, *Copy the path*, *This is on purpose*; of more than four, the others
  share a row), a changed activity record, AI add-ons, connections that stand out, sandboxes still paused
  after a lockdown, a local AI that is on but not working, and updates.
  Only the first row has a green button. Other parts give their rows with `notice()`, see below. During
  lockdown *Clear the warning* is not shown: the service refuses it then. Undo keeps working, only in
  the safer direction: a change already put back is not undone again until lockdown ends.
  A session that is over has no row. What memory remembers about a folder is one row, however many sessions
  work there: *Clear the warning* clears it in all of them with one request (`POST .../trust`), and memory
  counts that as one look.
  Questions that wait for an answer stay in the bar above every page, so they are answered in one place.
  The bar shows two of them and says how many more there are (*1 more question*), which leads to this
  page: here all of them are shown. On the page of a sandbox its own questions come first.
- **Recent sessions.** The last three (all on request): tool and project, the task, when it was active
  or that it has finished, counts, and a mark only where something is unusual. The newest running session
  says in one sentence what its task may do. Buttons: *Undo changes (n)* (or "Undone: n changes" when
  nothing is left), *Open the report* (after a block or a warning), *Show details*. Below the list: how
  much space the copies for Undo use (`copies` of the state).
- **AI tools on this PC.** Drawn by the integrations part (`AW.integrations.section()`): one row per
  tool, with *Details and limits*, where *Remove protection* is too. Tools that are not on this PC are
  folded. A gap in a tool's protection is always visible under its name, also a project in which it works without
  AgentWarden because you said that this is on purpose (*Warn me again* is in the details), and so is what a newer check
  would bring, with *Update the check* (`update` of the tool): nothing is wrong then, so it is not yellow.
- **How careful should AgentWarden be?** Casual, Developer or Strict (and *My own rules* when there are
  some), with what the chosen one means. Choosing saves. *Adjust the rules* opens a form: Allow / Ask
  me / Block for each kind of action (turning AgentWarden off is always blocked), trusted websites,
  extra files to protect, trusted programs, looking for hidden instructions, backups before changes, and
  what happens when AgentWarden is not running. Changing a rule says that saving switches to your own
  rules. After a change to Strict or back, the message names the tools whose check was written for the other
  level, and their rows have *Protect again*.
- **Local AI**: one line (`AW.review.row()`) with a button to the page *Local AI*.
- **In an emergency**: one line with *Lockdown: stop new actions* (`AW.lockdown.control()`).
- The note that this is not a wall, with *Run in a sandbox* and *Test your protection* (unless the light
  has the button that leads there).

A session opens in place of the overview (*Back to Protection* returns, with the focus where it
was):

- after a warning: the hidden instructions themselves, as text, next to *Clear the warning* (the
  service cuts a piece out around every sign it finds; pieces that overlap are put together);
- the session: what was asked, its plan, what the local AI expected, folder, times and counts;
- **Security memory**, when memory remembers hidden instructions where the session works
  (`memory.hit` of the session): memory's sentence, what it makes the session do, *Clear the
  warning* (when that is why it asks), *This was a false alarm* (`POST /api/memory/{id}/dismiss`)
  and *Open Memory*;
- a note when the project is marked as not trusted (`AW.chain.markedFor(cwd)`), with *Trust this
  project again* (`PUT /api/chain/projects {path, state: "trusted"}` for the marked folder);
- **Files it changed**, grouped per file, the most recent first, the first 50 (all on request).
  Each file: *Remove* (created), *Put back* (changed), *Bring back* (deleted), or why it cannot
  be undone. Undo starts from the oldest change that is not undone yet, so a file the AI tool
  changed again after an earlier Undo can be put back again. A file changed several times lists its changes, each with its own Put back. *Undo
  everything* says what it will do before it does it, counted in files, and its toast counts files
  too (the service's `files`). Files the service skipped are listed once each with the reason, and *Undo these too* sends `force: true` after a second question;
- **What it did**: what mattered (blocked, asked, warnings, with the reason) or everything
  (the last 200 actions; the same harmless step again and again is one row that opens to the time of
  each). Each row says who decided, from `decided_by`: your rules (when they
  blocked), you, the AI tool's own question, nobody in time, AgentWarden protecting itself,
  lockdown, the second opinion, a pause, a step AgentWarden cannot check in the form it was sent,
  AgentWarden not running or not answering in time (then: let the
  AI tool try it again), copies that took too long, or copies that could not be saved after your yes. A
  reason that the sentence already gives is not repeated;
- its trust score (`AW.trust.card('session', key)`).

The pause dialog offers 15 minutes, 1 hour or 8 hours, shows the end time of each, and (with
more than one protected tool) which tool. The confirm button says the end time. A pause of one
tool names it: *Protection for Codex CLI is paused until 15:20*.

## How to use it

Open AgentWarden. It starts on this page; a page that you load again stays where it was.
*Protection* is always the first entry in the menu, above the
sandboxes. The pages that go into detail (Activity, Connections, AI add-ons, Keys, Trust scores,
Memory) are listed below them under *Look closer*, then *Local AI* and *Settings* under *Set up*. On
a narrow screen the *Menu* button in the row above the page opens the list. A link that ends in
`#protection` (for example `/auth?t=<token>#protection` from the tray or setup) always opens it;
the browser keeps the `#protection` through the sign-in redirect.

The sidebar entry shows a word next to the name when the light is not green: *Look*, *Waiting* (only
for a question), *Check*, *Paused* or *Lockdown*.

## How it works

`crates/wardend/static/ui-guard.js`, through `window.AW` only:

- `AW.registerPage('protection', 'Protection', view, { badge, main: true })`. `main` puts a page
  in the top group of the sidebar. The group, order and word of every other page stand in one table,
  `NAV` in `index.html`; a page that is not in it comes last under *Look closer*. `under: 'protection'`
  keeps a page out of the sidebar: the page it names leads to it and stays marked (*Test your
  protection*, `ui-attacklab.js`).
- Lockdown comes from `AW.lockdown.on()` (true, false, or null while not known); the lockdown
  script repaints the page when it changes.
- Polls `GET /api/guard/state` every 4 s while the page is shown, every 20 s otherwise (for the
  sidebar word), and every 60 s if the service has no such route. The wait is chosen again after
  every look and when the page is shown, so opening the page never keeps a 20 s wait. Sessions are fetched again
  only when the state changed, or on a `guard` / `integration` event (the first at once, so that no question
  waits under a green light, then at most every 2 s; an `approval` event only looks at the state). No event says that a command has finished, so the
  state's `changes_noted` grows when one that may have changed files has: that is what brings *Undo changes* after a slow delete. It stops after a 401, like the rest of the dashboard.
- Routes used: everything under `/api/guard/...` and `GET /api/integrations`.
  A route that answers 404 hides its part of the page; other errors are shown in place with the
  service's message, and the last good data stays. After a failed undo the file list is loaded
  again, since part of it may have been done.
- Settings are saved as "read the stored config, change my fields, PUT it", so settings changed
  elsewhere (the local AI model) are kept. The form does that rule by rule and website by website: a website
  that *Always allow* added while the form was open is still there after *Save changes*, and what you changed
  and have not saved survives a change made elsewhere, also when you leave the page and come back.
- `protected` of the state are the tools whose steps are checked, `attention` those that need something from
  you. STOP ALL names a tool that is only among the second: it does not ask AgentWarden, so lockdown cannot
  reach it.
- The *Adjust the rules* form is built once per stored version and never rebuilt while it has
  unsaved changes, so polling cannot touch what someone is typing.
- `AW.hooks.approvalKinds.guard` draws a question from a protected tool: "Claude Code in webshop
  wants to …" (from `tool_name`, else the session). The full command is shown.
- `AW.guard.openSession(key)` lets other parts (incident report, notifications) open a session.
- The layout follows the width of the page's column, not of the window (container queries): beside the
  sidebar a window of 900 px leaves 580. Only the size of buttons on a touch screen follows the window.
- Everything from the service is shown as text. Characters that reverse text direction are
  replaced by `�`, so `evil‮gpj.exe` cannot pass as `evilexe.jpg`. This includes the full
  command in a guard question, where a reversed piece could make a command look harmless.
- *Save changes* in *Adjust the rules* first adds a website that was typed but not added with
  *Add*; if it is not a valid site it stops there with the message, instead of dropping it.

Two small edits to `index.html`, marked `[feature U]`: a hook `AW.hooks.ready` (runs once when
the sandbox list is first known: a page loaded again at a sandbox that is gone moves to this
page), and the toast after "Always allow" on a guard question no longer says "for this sandbox".

### What other parts need to know

- A part that has something to decide gives `AW.<part>.notice()`: null, a row, or a list of rows
  `{ id, title, text, detail, rank, buttons: [{ id, label, icon, onclick }] }`. The top of `ui-guard.js`
  says what each field does.
- `AW.integrations.section()` is called on every update of the page,
  like the Overview cards: return a new element drawn from your own state, or always the same
  element (it is then left alone). An element whose inputs hold state of their own is replaced
  on the next update unless it is focused.
- A guard question in `/api/approvals` should have `kind: "guard"`, and `tool_name` and
  `session` (the session key) if possible. Without `kind: "guard"` the general card shows the
  session key where a sandbox name would be. Its `advice` (`[{source, key}]`, the opinions whose
  reason the person is shown) makes the card offer *Trust this project again* next to the
  answer when `source` is `chain`.
- `restored` of a change is read as true or false; the answer of `restore` gives `restored`
  (changes) and `files` (the files they belong to); the toast uses `files`.

## Testing

```
node tests/ui-guard-check.mjs --port 7895 --out %TEMP%\aw-ui-check
```

It starts `tests/ui-mock.mjs` itself when nothing answers on that port.

`tests/ui-mock.mjs` serves the real `index.html` and `ui-*.js` and answers the routes above in
these states: `first` (nothing protected; `one`, `none` and `other-system`, a system without Guard mode,
are other first starts), `fine`, `linux` and `macos` (the same day on these systems),
`quiet` (three finished sessions), `decision` and `questions` (waiting questions), `blocked`, `stopped`,
`injection` (also a tool that needs attention), `memory`, `unanswered`, `missed`, `gap`, `no_start`, `copies`,
`trouble` (everything at once), `lockdown`, `paused`, `many` (10 sessions, 154 changes, 200
actions), `long` (very long names, paths and commands, a file name with a reversing character),
`errors` (every route answers 500) and `bare` (no Guard mode routes at all). `blocked` also has a
file that was put back and then changed again, and one whose undo fails half way; `decision`
has a command with a text-reversing character. `&parts=1` adds
stand-ins for the integrations and incident parts; `&os=linux` or `&os=macos` shows any state as on that
system; `/mock/link?s=down` and `s=out` play a service that
is gone or was restarted (the head of the file lists every flag); `&sandboxes=1` adds a sandbox. It is
test data and is never used by the product.

`tests/ui-guard-check.mjs` drives headless Microsoft Edge (no window): every state at 1280, 900
and 390 pixels in light and dark (checks the headline, no script errors, nothing wider than the
screen, and saves a screenshot), the start page rules, the stand-ins, pause / resume / seen /
trust, undo of one file, skipped files and *Undo these too*, undo everything, profiles and own
rules, and keyboard only (reach and answer the question, open and close the pause dialog with
Escape, open a session and go back, choose a profile with the arrow keys). As on Linux and as on
macOS it reads the page in a first start, on an ordinary day, with a gap in the protection and while the service is
gone: no sentence may name the Start menu, the icon next to the clock or a path of Windows. It also reads
the card *Notifications* in Settings there. With
`--token <api token>` it opens the real service instead and checks the page there. `--quick`
skips the loads of every state at every width (about a minute instead of five). A step that
throws counts as a failure and the run goes on, so Edge is always closed at the end.

`tests/ui-pages-check.mjs` checks the page and the other parts' pages against the real service:

```
node tests/ui-pages-check.mjs <folder with wardend.exe> [--port 7913] [--out <folder>] [--shots 0] [--keep]
```

It makes a scratch folder in `%TEMP%` (home, data, agent folder; `WARDEN_HOME` and
`CLAUDE_CONFIG_DIR` point there, Ollama is the mock in `tests/mock-ollama.mjs`), starts the debug
daemon and headless Edge without windows, and creates real state through the service's routes in
these steps: nothing protected; Claude Code protected with one quiet session (and Undo
everything, whose question and toast must count the same files); actions that went unchecked
(lines in `guard/offline.jsonl`, as the hook program writes them) and the yellow "failed" light;
a block, hidden instructions, an upload the second opinion (the mock local AI) refuses, the
cloud metadata address named by a tool, the project's `CLAUDE.md` with hidden orders and the
project marked as not trusted, a new session that security memory warns, a Codex question that
carries the "not trusted" mark (*Trust this project again* on the card), a sandbox with the
scripted agent `tests/lockdown-agent.js`, and Second opinion on while the local AI is off; then
the sessions one by one (who decided, memory's card, *This was a false alarm* and *Trust this
project again* clicked); lockdown on, with a command posted to the hook and an Undo that must
still work, and off again, with the session and the incident report of what lockdown refused.
In each step it opens Protection, Connections, AI add-ons, Trust scores,
Memory, Second opinion and Settings (and the incident report and a session in the third) at 1280
and 390 pixels in light and dark, and fails on a script error in the console, anything wider than
the screen at 390 (measured against the emulated width: with mobile emulation the page's own
width grows to fit), a focus ring that cannot be seen, a missing piece (the other parts' cards
where there is something to say and not where everything is fine, the trust badges of the
sessions, the trust card of a session, the AI tools section made once) or a sentence that does
not fit the state (during lockdown, what the page says about the AI tools must match what the
hook answered). Then it stops what it started, by its own handles, and deletes the scratch folder.

## Limits

- Checked against the real service with hook messages posted the way the hook program sends
  them, not with a real AI tool asking its own questions. The connections card is shown there
  from an address named in a hook message; a connection the watcher sees is shown only when the
  check itself runs under an AI tool. A part of the check that fails, and copies that take
  longer than the tool can wait, cannot be caused from outside: the yellow "failed" light is
  checked with the daemon's real state and only its light changed, and the `copy_slow` wording
  only in unit tests.
- The yellow "failed" and "hook_file" lights (part of the checking failed; the program the AI
  tools call could not be set up) stay until AgentWarden is restarted: the service keeps them
  on purpose, so the page offers no *Mark as seen* for them.
- The file list shows what the AI tool announced. A program it started can change other files
  without AgentWarden knowing; the page says so.
- Grouping changes per file uses the path without regard to case (Windows). Undo of a file goes
  back to before the first change of the session; earlier versions are under "Show its changes".
- Times are shown in the browser's local time and language format.
- Without the integrations part, *Nothing is protected yet* asks to choose AI tools, but the
  plain list cannot protect anything: choosing is done in that part's section.
- Choosing profiles quickly on a very slow service could, in theory, show "Saved" for a card
  while an earlier choice is still being saved; the cards then show what is stored.
