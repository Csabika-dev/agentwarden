# Protection page

The page a person sees first: is AgentWarden watching my AI tools, does anything need me,
and what did the tools do. It belongs to Guard mode (see `docs/dev/EVENT-BRIEF.md`).

## What it does

From top to bottom: the light, the tools, what is waiting, and only then the rest. A card that
has nothing to say is not shown, so when everything is fine the page is short.

- **The light.** One picture and one sentence: *Lockdown is on* (red padlock; it wins over every
  other state; see below for what it says), *Protection is on* (green shield), *Something is
  waiting for you* (yellow triangle), *Something needs a look* (red square with a cross),
  *Protection is paused until 15:20* (pause sign), or *Nothing is protected yet* (grey, dashed).
  Each state has its own shape and words, so it does not depend on colour. Below it: what was
  checked, asked and blocked today, and the latest event with a link to its session.
  Buttons: *Answer the question* (moves the focus to the waiting question in the bar at the
  top), *Mark as seen* (red light, and a yellow light that reports a problem rather than a
  question, a pause or a tool to repair, such as actions that went unchecked; not for a problem
  only a restart mends, which `/api/guard/state` marks with `problem_stays`), *Pause* and *Turn protection back on*. During lockdown the
  light shows lockdown, not what *Mark as seen* would clear, and the service refuses pausing and
  resuming, so these buttons and the latest event are not shown then.
  The lockdown sentence says that sandboxes are frozen and stay paused after lockdown ends,
  until each one is resumed, and (with a protected AI tool) that those tools may only read:
  Guard core refuses everything else during lockdown, and the page check proves it with a hook
  message. `ui-lockdown.js` says the same in its notice and its *End lockdown* question.
- **Lockdown** (`AW.lockdown.control()`), right below the light while lockdown is on: what was
  frozen and *End lockdown*.
- **Your AI tools.** Drawn by the integrations part (`AW.integrations.section()`, asked for once
  per visit; it keeps itself up to date). Each protected tool shows its trust badge. Until that
  part is there, a plain read-only list of the tools and their status.
- **Needs your decision.** Sessions that read something with hidden instructions for the AI
  ("See what it read" opens the session at *What it did*, "It is harmless"), sessions that work
  where security memory remembers hidden instructions and read nothing of the kind themselves
  ("… works where hidden instructions were found before", with memory's sentence; "Show why",
  "I checked it"), and AI tools whose
  protection stopped working ("Go to your AI tools" moves the focus to that list). During
  lockdown *It is harmless* (and *Clear the warning* in a session) is not shown: the service
  refuses it then. The rules stay; while lockdown is on the service answers them with
  "Lockdown is on, so this is switched off. End lockdown first.", which the page shows. Undo
  keeps working during lockdown, only in the safer direction: a change already put back is
  not undone again until lockdown ends (that would bring back what the AI tool wrote).
  Questions that wait for an answer stay in the approval bar above every page, so they are
  answered in one place.
- **Cards of other parts that only appear when there is something to look at**, in this order:
  AI add-ons that changed (`AW.chain.card()`), connections that stand out (`AW.netwatch.card()`:
  a connection the watcher saw, or the cloud metadata, a link-local address or AgentWarden's own
  port named by a protected tool before it acted, in the last 24 hours; "AgentWarden flagged it
  N times" counts the flags, not questions shown),
  memory that needs a look (`AW.memory.card()`), Second opinion when it is on but not working
  (`AW.review.card()`), and an update that is available, running or failed, or a release that
  was refused in the last 7 days (`AW.update.notice()`; the full updates card, with every
  refusal, stays in Settings). Each returns null when it has nothing to say.
- **Recent sessions.** Not shown before anything is protected (the light already says what to
  do). The last five (all on request): tool, project, the task, when, what was
  blocked, warnings, questions, the trust badge (`AW.trust.badge('session', key)`) and a mark
  when the project folder holds an AI add-on that is not trusted (`AW.chain.badge(cwd)`). Buttons: *Undo changes (n)*, *Open the report* (when there was a
  block or a warning and the incident part is there), *Show details*.
- **How careful should AgentWarden be?** Three cards from the service's profiles (with "My own
  rules" as a fourth when there are some). Choosing a card saves it. *Adjust the rules* opens a
  form: Allow / Ask me / Block for each kind of action (turning AgentWarden off is always
  blocked), trusted websites, extra files to protect, trusted programs, looking for hidden
  instructions, backups before changes, and what happens when AgentWarden is not running.
  Changing a rule says that saving switches to your own rules.
- **Local AI** (`AW.localai.card()`), when that part is there.
- **In an emergency**: *Lockdown: stop everything* (`AW.lockdown.control()`) while lockdown is
  off.
- **What this can and cannot do.** Guard mode is not a wall; for work you do not trust, use a
  sandbox (button).

A session opens in place of the overview (*Back to Protection* returns, with the focus where it
was):

- the session: tool, folder, what was asked, what the local AI expected, times, counts, and its
  trust score (`AW.trust.card('session', key)`);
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
  (the last 200 actions). Each row says who decided, from `decided_by`: your rules (when they
  blocked), you, the AI tool's own question, nobody in time, AgentWarden protecting itself,
  lockdown, the second opinion, a pause, AgentWarden not running, or copies that took too long.

The pause dialog offers 15 minutes, 1 hour or 8 hours, shows the end time of each, and (with
more than one protected tool) which tool. The confirm button says the end time. A pause of one
tool names it: *Protection for Codex CLI is paused until 15:20*.

## How to use it

Open AgentWarden. Without sandboxes it starts on this page; with sandboxes it starts as before
on the newest sandbox. *Protection* is always the first entry in the sidebar, above the
sandboxes; the pages that go into detail (Activity, Connections, AI add-ons, Keys, Trust scores,
Memory) are listed under *Look closer*, and *Local AI* and *Settings* under *Set up*. On a narrow
screen the list opens with the *Menu* button in the row above the page. A link that ends in
`#protection` (for example `/auth?t=<token>#protection` from the tray or setup) always opens it;
the browser keeps the `#protection` through the sign-in redirect.

The sidebar entry shows a word next to the name when the light is not green: *Look*, *Waiting*
or *Paused*.

## How it works

`crates/wardend/static/ui-guard.js`, through `window.AW` only:

- `AW.registerPage('protection', 'Protection', view, { badge, main: true })`. `main` puts a page
  in the top group of the sidebar. The group, order and word of every other page stand in one table,
  `NAV` in `index.html`; a page that is not in it comes last under *Look closer*.
- Lockdown comes from `AW.lockdown.on()` (true, false, or null while not known); the lockdown
  script repaints the page when it changes.
- Polls `GET /api/guard/state` every 4 s while the page is shown, every 20 s otherwise (for the
  sidebar word), and every 60 s if the service has no such route. The wait is chosen again after
  every look and when the page is shown, so opening the page never keeps a 20 s wait. Sessions are fetched again
  only when the state changed, or on a `guard` / `integration` event (at most every 2 s; an
  `approval` event only looks at the state). No event says that a command has finished, so the
  state's `changes_noted` grows when one that may have changed files has: that is what brings *Undo changes* after a slow delete. It stops after a 401, like the rest of the dashboard.
- Routes used: everything under `/api/guard/...` and `GET /api/integrations` from the event brief.
  A route that answers 404 hides its part of the page; other errors are shown in place with the
  service's message, and the last good data stays. After a failed undo the file list is loaded
  again, since part of it may have been done.
- Settings are saved as "read the stored config, change my fields, PUT it", so settings changed
  elsewhere (the local AI model) are kept.
- The *Adjust the rules* form is built once per stored version and never rebuilt while it has
  unsaved changes, so polling cannot touch what someone is typing.
- `AW.hooks.approvalKinds.guard` draws a question from a protected tool: "Claude Code in webshop
  wants to …" (from `tool_name`, else the session). The full command is shown.
- `AW.guard.openSession(key)` lets other parts (incident report, notifications) open a session.
- Everything from the service is shown as text. Characters that reverse text direction are
  replaced by `�`, so `evil‮gpj.exe` cannot pass as `evilexe.jpg`. This includes the full
  command in a guard question, where a reversed piece could make a command look harmless.
- *Save changes* in *Adjust the rules* first adds a website that was typed but not added with
  *Add*; if it is not a valid site it stops there with the message, instead of dropping it.

Two small edits to `index.html`, marked `[feature U]`: a hook `AW.hooks.ready` (runs once when
the sandbox list is first known, so the start page can be chosen without a flash of another
page), and the toast after "Always allow" on a guard question no longer says "for this sandbox".

### What other parts need to know

- `AW.integrations.section()` and `AW.localai.card()` are called on every update of the page,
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
node tests/ui-mock.mjs 7895
node tests/ui-guard-check.mjs --port 7895 --out %TEMP%\aw-ui-check
```

`tests/ui-mock.mjs` serves the real `index.html` and `ui-*.js` and answers the brief's routes in
these states: `first` (nothing protected), `fine`, `decision` (a waiting question), `blocked`,
`injection` (also a tool that needs attention), `paused`, `many` (10 sessions, 154 changes, 200
actions), `long` (very long names, paths and commands, a file name with a reversing character),
`errors` (every route answers 500) and `bare` (no Guard mode routes at all). `blocked` also has a
file that was put back and then changed again, and one whose undo fails half way; `decision`
has a command with a text-reversing character. `&parts=1` adds
stand-ins for the integrations, local AI and incident parts; `&sandboxes=1` adds a sandbox. It is
test data and is never used by the product.

`tests/ui-guard-check.mjs` drives headless Microsoft Edge (no window): every state at 1280, 900
and 390 pixels in light and dark (checks the headline, no script errors, nothing wider than the
screen, and saves a screenshot), the start page rules, the stand-ins, pause / resume / seen /
trust, undo of one file, skipped files and *Undo these too*, undo everything, profiles and own
rules, and keyboard only (reach and answer the question, open and close the pause dialog with
Escape, open a session and go back, choose a profile with the arrow keys). With
`--token <api token>` it opens the real service instead and checks the page there. `--quick`
skips the 60 loads of every state at every width (about 25 s instead of 2 minutes). A step that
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
  plain list cannot protect anything: choosing is done in part I's section.
- Choosing profiles quickly on a very slow service could, in theory, show "Saved" for a card
  while an earlier choice is still being saved; the cards then show what is stored.
