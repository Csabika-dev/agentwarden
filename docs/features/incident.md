# Incident report

## What it does

One page that explains, for someone who is not technical, what an agent did and what to do
about it. It can cover a sandbox or a Guard mode session. It has these sections:

- **What happened**, in two or three sentences, with a verdict: something serious happened,
  something needs a look, hidden instructions were found (and nothing risky is on record besides
  them), or nothing worrying was recorded. For a sandbox it starts with what the agent tried: "It
  tried to read your SSH key and to reach transfer.sh. The site was blocked."
- **What happened, step by step**: at most 30 steps that matter. These are alerts, injection
  warnings, blocks, pauses, your decisions and the first connection to each site. Repeats are
  counted, not listed again.
- **What was blocked** and **What was allowed to run or connect** list at most 25 entries each,
  the most serious first, and say how many there were in all. A request to the AI service that had
  a key in it and was then refused is one blocked thing.
- **Tried, but the sandbox has no access** (sandboxes only): commands that name a private file,
  such as your SSH key, outside every folder of the sandbox. A command that ended without an error
  is not listed here but under what was allowed, because AgentWarden cannot tell that it was refused.
- **What was allowed to run or connect** is honest that allowed is not the same as safe. It lists
  sites the agent reached and how much it sent, things you said yes to, and secrets removed from
  AI requests (the request still went out). It also lists text with hidden instructions that the
  AI read, with what it said, programs that started and that the alert watcher found suspicious,
  and (macOS) programs that left the agent's group of programs.
- **Files that changed**. In a sandbox the list compares the folders with the checkpoint saved
  when the run started (the Changes feature). It also says how to undo.
- **What to do now**:
  - stop the agent, if it is still running
  - check and undo the changes
  - which keys to replace, why, and where to do it (AWS, GitHub, Anthropic, OpenAI and others)
  - remove the hidden instructions, and where they came from
  - check what you allowed "always"
  - keep the report
- **What AgentWarden knows and cannot know**. A Guard report says that only what the tool
  reported is known, and lists the times protection was paused.
- **Technical record**: the events (program output is left out and counted), each with its
  place in the activity record, and what AgentWarden knew about that record when the report was
  made, in the same words as everywhere (see [The record checks itself](record-check.md)).

## How to use it

- Dashboard: the sandbox's Overview has an "Incident report" card. **Open the report** shows the
  short version (verdict, counts, what to do) with **Open the full report** and **Save as a
  file**. Other parts of the dashboard can call `AW.incident.open(kind, id)`, for example the
  Protection page for a Guard session.
- API:
  - `GET /api/incident/sandbox/{id}` returns the report as JSON. By default it covers the latest
    run; `?run=all` gives the whole history.
  - `GET /api/incident/guard/{session}` does the same for a Guard session.
  - `?format=html` gives the page; add `&download=1` to save it as a file.
  - In the JSON, `blocked_total` counts the blocked things, `risky_allowed` the risky things that
    were allowed, `warnings` the hidden instructions found, and `attempts` with `attempts_text` what
    a sandboxed agent tried.

The page is self-contained. It has no scripts and loads nothing from anywhere: its
Content-Security-Policy is `default-src 'none'; style-src 'unsafe-inline'`, both as a header and
as a meta tag, so a saved copy keeps the rule. It follows the light or dark setting of the
screen, and prints cleanly: plain colours, the technical record on a new page, no links shown.

## How it works

- `crates/wardend/src/incident.rs` reads the whole audit log **file**, so older events count too.
  - A sandbox report takes the events with that `sandbox_id`.
  - A Guard report takes the events with that `details.session`. It also includes Guard pause
    and resume events in force during the session (`guard.paused`, `guard.resumed`).
- Sentences come from the same plain-language descriptions as the activity feed
  (`warden_core::humanize`). Guard events are written by the Guard core.
- In a Guard report, "needed your answer" counts each question once (`decided_by` `tool`,
  `you` or `no_answer`; a yes given in the tool comes later with `asked` and is not counted
  again; older records say `user`). What lockdown refused is not listed as blocked and does not
  make the report "something needs a look": the summary says how many actions were refused
  while lockdown was on.
- Keys to replace come from the secret kinds that the gateway, the MCP guard and the tool records
  redacted. A Claude Code tool result counts every secret in it, not only those in the short
  excerpt the record keeps. For a Guard session they also come from secret files the tool was
  allowed to read.
- Files changed:
  - Sandbox: `changes::since_latest_run`.
  - Sandbox with no checkpoint: AgentWarden's file monitor.
  - Guard session: the writes and deletes the tool announced.
- Everything in a report started as untrusted text: file names, commands, program output.
  - Before the report leaves the daemon, every string is redacted with the gateway's secret
    patterns.
  - Control and invisible characters are written out (`\u{202E}`).
  - The page escapes all of it.

Tests: `cargo test -p wardend --bin wardend incident::` covers:

- a Guard session fixture, built from events as the contract describes them
- the latest run of a sandbox, and `?run=all`
- a quiet run
- a long run, where the most important steps and entries are kept
- a flood of file events and program output, which must not push the alert, the block and the
  key out of the report
- a flood of refused requests and connections, which must not push out the alert, the hidden
  instructions and the key either
- the demo's rogue agent: its try to read the SSH key is not listed as allowed
- a session that read hidden instructions and did nothing risky afterwards

`tests/incident-e2e.mjs` runs `demo/rogue-agent.js` in a real sandbox and checks the JSON, the
page (headers, no script, no outside requests, every section) and the errors (400, 404, 401).

## Honest limits

- A report can only show what AgentWarden recorded. A sandbox does not record each file read:
  assume the agent read everything it could open.
- In Guard mode the tool reports its own actions. What a program it started did afterwards is not
  known, and a modified tool could leave things out.
- "Files that changed" in a sandbox covers the folders the checkpoint covered. For a Guard
  session it lists only what the tool announced.
- Program output and look-ups are counted, not read into the report. Of the other events the
  report keeps the newest 20,000 of each of these: warnings about hidden instructions; secrets and
  planted keys; alerts, starts and stops; what was blocked or is serious; the rest. So a program
  that is refused thousands of times, or writes thousands of files, cannot push an alert or a key
  out of the report. If the oldest of a kind were left out, the report says so at the top. The
  technical record shows up to 400 events. The exported record of the sandbox has everything.
- Key-rotation steps name where to go. The names of console pages can change.
