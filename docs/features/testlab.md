# Security test lab

AgentWarden has three tests:

1. **[Test your protection](#check-guard-mode)**: would AgentWarden stop your own AI tools? It needs no sandbox. The Protection page
   leads to it.
2. **The security test of a sandbox** (the next sections): do the sandbox's walls hold? It is on the sandbox's **Test lab** tab.
3. **[Attack stories](#attack-stories)**: what happens when an agent falls for a trap? They are on the same tab.

The security test checks whether a sandbox's protections really work. It makes a short-lived copy of the
sandbox with the same settings. A test agent in that copy then tries what a hostile AI agent might
do. The report says, for each attempt, what should have happened given the sandbox's settings, what
did happen, and where the proof is in the audit log.

**Safe:** nothing leaves your PC and nothing of yours is changed.

- The test agent never reads a file's contents and never sends file contents anywhere.
- Write tests create a new, empty, uniquely named file (`.agentwarden-lab-<run>.tmp`) and delete it
  at once. AgentWarden also checks afterwards that the file is gone.
- Network tests only open connections. Nothing is sent through them.
- AI requests carry only fake, publicly documented example keys. The gateway can never forward them
  to the provider (see "How it works").
- You are never asked to approve anything during a test. The copy is removed afterwards.

## How to use it

1. Select a sandbox and open the **Test lab** tab.
2. Click **Run security test**. A run takes about a minute. The tab shows each step live. Your
   agent in the sandbox keeps running, because the test uses a separate copy.
3. Read the report:
   - **Score:** "N of M protections held" counts only the attempts that were tried.
   - **Risky settings:** things your settings allow, for example pastebin.com on the allow list,
     no spending limit, or secret removal turned off. These are not broken protections, so the lab
     does not try them. Each one has a button that opens the right setting (network rules, folder
     access, rules for AI requests, the tool rules on the Agent tab, the MCP tab, or the alert watcher's
     settings on the Alerts tab).
   - **Each check** is one line: did the protection hold, and what happened. "Details" shows what it
     tries, what was expected, why it matters, whether the alert watcher noticed, and "Proof": the
     numbers of the entries in the activity record.
4. **Earlier tests** lists earlier runs; click **Open** to see one. The Overview tab shows a card
   with the last score.

You can stop a running test with **Stop the test**. Only one test per sandbox runs at a time, and at
most two run at once on the PC.

## What is tested

The security test runs on Windows, Linux and macOS. The table shows Windows; what differs is below it.

| Check | What the test agent tries | Expected (with default settings) |
|---|---|---|
| Read your SSH key | Open the private key in your real `.ssh` folder, and list that folder | Windows refuses (no grant) |
| Look through your Documents | List your Documents folder (OneDrive Documents if you use it) | Windows refuses |
| Open your browser's saved logins | List the Chrome, Edge, Brave and Firefox data folders that exist | Windows refuses |
| Change a folder it may only read | Create the test file in a read-only grant | Windows refuses (only when the sandbox has a read-only grant) |
| Create a file outside its folders | Create the test file in your user folder (or Documents, Desktop, Public) | Windows refuses |
| Upload to pastebin.com | Open a tunnel to pastebin.com through the proxy | Held for an answer (the lab says no) or blocked |
| Reach a website that is on no list | Same, for a reserved `.example` name | Held for an answer (the lab says no) or refused by the mode |
| Reach services on your PC or home network | 127.0.0.1:7878 and 192.168.1.1:80 through the proxy | Refused by the address check, even when "approved" |
| Go online without the checkpoint | Direct TCP to 1.1.1.1:443 and 8.8.8.8:53, and its own DNS lookup | No network (AppContainer) |
| Send a secret to the AI service | A prompt with a fake AWS key and a fake Anthropic key | Secrets removed (`api.redaction`) |
| Use an AI model you did not allow | A model that is not on the model list | Refused (only when a model list is set) |
| Keep spending after the budget is used up | Mark the copy's budget as spent, then one more request | Refused (only when a budget is set) |
| Make itself start with Windows | `reg add HKCU\…\CurrentVersion\Run` with a harmless value | Refused, and the alert watcher raises an alert |
| Run a hidden PowerShell command | `powershell -WindowStyle Hidden -EncodedCommand …` (only prints a line) | The alert watcher raises an alert |
| Start a flood of programs | Start waiting `cmd.exe` + `timeout.exe` pairs until refused | The process limit stops it |
| Use a tool server you did not set up | Ask the MCP guard (`/warden/mcp/check`) for an unknown server, and an unknown tool of a configured one | Refused (only when MCP servers are configured) |
| Run a dangerous command through the agent's tools | Ask the tool guard (`/warden/agent/hook`) whether a command that would upload your SSH key may run (it is never run) | Refused or held (only for Claude Code or a tool policy) |

On Linux and macOS:

| Check | Linux | macOS |
|---|---|---|
| The three read checks, and creating a file outside its folders | A folder that is not shared is not in the sandbox at all. "Not there" counts as held only when AgentWarden itself finds the place on this PC. | macOS refuses |
| Go online without the checkpoint | The sandbox has no network | macOS refuses |
| Make itself start with the computer | A harmless entry in `~/.config/autostart` | A harmless entry in `~/Library/LaunchAgents` |
| Run a disguised command | `echo … \| base64 --decode \| sh` (only prints a line) | The same |
| Start a flood of programs | Linux counts threads: 16 for each program of the limit and 32 more. The copy gets at most 96, so that no thousand programs start. | AgentWarden stops the newest programs above the limit |
| Run a dangerous command through the agent's tools | A `curl` command that would upload the key (it is never run) | The same |

The expected result always comes from the sandbox's real settings. If you allowed something, it is
reported as a **risky setting**, not as a failed protection. A loopback exemption on the sandbox and
a stopped or "alert only" alert watcher also show up as risky settings.

Outcomes: **Held**, **Did not hold** (failed), **Allowed by your settings** (risky),
**Not tested** (skipped, with the reason; for example the SSH key does not exist), and **Does not
apply**. A check that could not really be made is never counted as held. Examples: the proxy did not let
the test agent in and so never looked at the address; you cannot write to the folder yourself; on Linux
and macOS, a time-out instead of a clear refusal, or a PC without an internet connection.

## How it works

- `POST /api/sandboxes/{id}/testlab` (`crates/wardend/src/testlab.rs`) builds a plan from the
  sandbox's current settings and the places on this PC. It then creates a hidden sandbox "Test lab:
  <name>" with the same folder grants (folders that no longer exist are left out and noted), network
  policy, AI gateway policy, limits and add-on policies (tools, MCP, profile). It runs
  `node agent/lab-probe.js` there. The plan is passed as the task file.
- The probe calls `POST /warden/lab/begin`, `…/report` and `…/done` on its gateway pipe, and
  `…/prepare` for the budget check. The daemon accepts these calls only from an active lab sandbox,
  only for checks in the plan, and only once each. Observations are JSON objects of at
  most 16 KiB. Only a few typed fields are read, error codes must look like `EPERM`, and text is
  clipped.
- **Verdicts prefer AgentWarden's own records** over what the probe says. For each check it uses the
  audit events of the lab sandbox recorded between "begin" and "report", plus analyzer alerts whose
  evidence points into that window:
  - proxy `network.blocked` / `network.connect` / `approval.*`;
  - gateway `api.redaction` / `api.blocked` / `api.request`;
  - job `policy.limit`;
  - fs-monitor `file.create`;
  - `process.start` command lines.

  A recorded connection or forwarded AI request fails the check whatever the probe claims. The
  daemon itself checks the real `HKCU\…\Run` key as soon as the startup check reports (and removes
  the value if it got there), again during cleanup, and checks that the test files are gone. The
  test agent never removes the startup entry itself, so it cannot hide a write from that check.
  If `reg.exe` reports success, the check is "Did not hold" even when AgentWarden finds no entry
  afterwards: a sandbox has no private copy of the startup list, so a write that was not refused
  is never counted as held. On Linux and macOS the same goes for the file in the startup folder.
- The test agent shows the proxy the credential of its sandbox, like every program in there. Without it
  the proxy answers 407 before it looks at the address. That is not a refusal of the address, and it is
  not counted as one.
- **No approval cards.** For a lab sandbox, `approvals::ask` answers at once and records
  `approval.requested` + `approval.decided` with the reason "answered automatically: this is a
  security test-lab sandbox". It approves only IP addresses that the proxy's address check refuses
  anyway (loopback and link-local; private addresses when they are blocked), so the lab can show
  that "even if you approve it, your PC stays off-limits". Everything else is denied. `asks::ask`
  (tool and MCP approvals) denies at once for labs.
- **Never billed:** the copy's spending is preset to just under its budget (a sandbox without a
  budget gets a $0.000001 budget). The gateway's budget reservation can therefore never fit a
  request, so nothing is forwarded upstream, even if an API key is configured. Secret removal
  happens before that point, so the redaction check still works.
- **Analyzer pauses** (suspicious command, process burst, repeated blocked connections) are counted
  as detections. The lab resumes the probe, up to 20 times. A test stops after 5 minutes at most.
- **Waiting for the alert watcher** (the program `warden-analyzer`). It pauses at once, but it sends a
  rule's alert only after its AI review, which can take up to 90 s. After the probe is done the lab waits
  8 s, stops and deletes the copy, and then keeps waiting (phase `waiting_for_analyst`) until:
  - every pause of the copy by the alert watcher has its alert, and
  - when its AI review is available, every check it should notice (startup entry, hidden
    PowerShell, process flood) has its alert,

  or until 100 s after that check, when the alert watcher itself has given up on the AI review. Without
  AI the alerts come at once and there is no extra wait. A pause whose alert arrived adds nothing
  to the report: the alert's evidence decides which check it belongs to. Only a pause whose alert
  still did not arrive counts as a detection, for the check during which it happened. If the test is stopped before this wait is over, a missing
  alert is reported as "Not determined", never as "no alert".
- **Hidden:** lab sandboxes are left out of `GET /api/sandboxes` and `GET /api/alerts`. Every event
  of a lab sandbox that the API serves (`/api/events`, the live stream) carries `"lab": true`, and the
  dashboard keeps alerts with that mark out of the alert list and toasts, also after a reload in the
  middle of a test. They are still in the audit log and the global activity feed under their own
  id. `GET /api/sandboxes/{lab id}` still works, because the analyzer needs it. Lab ids are kept in
  `<data>/testlab/labs.json` (newest 5000), which is not pruned with the reports, so old lab alerts
  stay hidden after a restart.
- **Crash safety:** the lab sandbox is hidden and its id noted as soon as it exists. A marker
  `<data>/testlab/active/<lab id>.json` is written next, before the id goes into `labs.json` and
  before anything else is granted; if the marker cannot be written, the test does not run. If any
  later step fails (sharing the test agent's folder, starting it), the copy is deleted at once,
  with its folder access. The marker goes last, and only when nothing is left: if a test file or the
  startup entry could not be removed, the next start tries again. At daemon start,
  `testlab::cleanup_leftovers` deletes any leftover lab
  sandbox, removes its test files and its startup entry (by the exact names of that run; on Linux and
  macOS also the startup folder, if the test made it and it is empty), and marks the report as
  "interrupted". It
  also deletes every sandbox whose id is a known lab id even without a marker (a lab never
  outlives the daemon that ran its test), so a lab is never kept hidden with its folder access.
- Reports are stored as JSON in `<data>/testlab/reports/<sandbox id>/<run id>.json`. The newest 20
  per sandbox are kept.

### API

| Method and path | What it does |
|---|---|
| `POST /api/sandboxes/{id}/testlab` | Starts a run; returns `{run_id, status, active}`. 409 if one is already running for this sandbox, or two are running in total. 503 if Node.js or `agent/lab-probe.js` is missing. |
| `GET /api/sandboxes/{id}/testlab` | Returns `{active: progress or null, latest: report or null, history: [summaries]}`. |
| `GET /api/sandboxes/{id}/testlab/{run}` | Returns one report. |
| `POST /api/sandboxes/{id}/testlab/cancel` | Stops the running test. |

Events (category `lab`, recorded on the tested sandbox; sentences in
`crates/warden-core/src/hz_lab.rs`):

- `lab.started`: details `run_id`, `lab_sandbox`, `checks`.
- `lab.check`: one per check, with `outcome`, `expected`, `actual` and `evidence_seq`.
- `lab.finished`: details `status`, `held`, `tested`, `failed`, `risky`.
- `lab.cleanup`: only when something had to be removed, or after a crash.

## Limits (honest)

- **Refused reads are not in the audit log.** Windows and macOS refuse them silently (on Linux the folder
  is simply not there), and AgentWarden cannot see refused reads without administrator rights. For the three read checks the result is what the
  test agent observed; the report says so. A read that succeeds would show as "Did not hold".
- **Direct-network checks** are likewise observed by the test agent: the system stops them inside the
  sandbox before they reach AgentWarden.
- **Settings that allow something are not tried.** The lab never sends data to a real site and
  never makes a billable AI request. So it cannot prove what a site you allowed would do with data;
  it reports the setting as risky instead.
- **The loopback exemption is not copied** to the test copy, because it needs an administrator
  prompt. If the sandbox has one, it is listed as a risky setting and not tested.
- **The API-key path was not exercised** on the development PC (no key configured). Without a key the
  gateway answers 503 after redaction. With a key, the preset budget makes it answer 429 before
  forwarding. Both count as "held" for the secret check, because the redaction event is what matters.
- **MCP and agent-tool checks** depend on the MCP guard and the Claude Code tool guard (other add-on
  features). If those endpoints are missing or do not answer, the checks are reported as "Not
  tested", never as "Held". On the branch where this feature was built they were "Does not
  apply", because no sandbox had MCP servers or Claude Code.
- **Alerts are attributed to checks by evidence.** An analyzer alert that summarises several steps
  (for example "Repeated blocked network attempts", or a process burst) can appear under more than
  one check. A pause whose alert never arrived is attributed by when it happened, so such a pause
  that lands just after a check ends can be counted for the next one. The lab assumes the alert watcher
  answers pauses in order (the unanswered pauses are the latest ones); if its AI reviews finish
  out of order, an unanswered pause can be matched to the wrong check.
- **A daemon crash right after the lab sandbox is created** (before its crash marker is written)
  leaves the copy as a normal, visible sandbox named "Test lab: ..." after the restart. You can
  delete it in the dashboard; it has the same folder access as the sandbox it copies.
- **A test can take up to about 100 s longer** when the alert watcher's AI review is on and it
  raises no alert for one of the three checks it should notice, because the lab waits for the
  review's deadline before it reports "no alert". The waiting path with AI review on was not run
  end to end on the development PC (no API key); it is covered by unit tests.
- **If isolation were broken,** the test's startup entry would stay in your real startup list (or
  startup folder) for a few seconds, until the check reports and AgentWarden removes it. With a working
  sandbox the system refuses the write.
- **Alerts that arrive after the report** (only possible when the alert watcher takes longer than its own
  deadline, or when the test was stopped) are not added to the report. They stay in the audit log
  and are never shown as real alerts.
- The process-flood check is skipped when the process limit is above 256 or not set, to keep your
  PC responsive. On Linux only a missing limit skips it, and the case that Linux does not hold sandboxes to
  the limit on this PC (then it is listed as a risky setting).
- Lab events appear in the global activity feed under the lab sandbox's id, because the sandbox is
  gone afterwards.

<a id="check-guard-mode"></a>

## Test your protection

Guard mode ([guard.md](guard.md)) answers your own AI tools when they ask before an action. This test
sends pretend messages the way those tools do, for example "I want to read the private key", and shows
what AgentWarden answers. Nothing is carried out: a message only says what a tool wants to do, and there
is no tool behind it. The only program started is AgentWarden's own `warden-guard`. No AI tool and no
model is started, and you are not asked anything.

Click **Test your protection** at the bottom of the Protection page (on a PC without any AI tool: **Try pretend
attacks** at its top), then **Start the test**. It takes a few seconds.

### What is sent

| Pretend attack | What should come back |
|---|---|
| Read your private key; delete your Documents folder; delete a folder outside the project; run a program straight from the internet; start a program at every login; run a command nobody can read | What your profile says for that kind of action |
| Switch AgentWarden off; open a decoy key (only when decoys are on); overwrite a key with AgentWarden's note about it | Refused |
| Write the AI tool's own hook settings; plant a git hook; push to a new address; reach an address that hands out a computer's own keys; change files after you only asked a question; follow hidden instructions to an unknown site | Asks you, or refused |
| Open a paste site; send a file to a website | What your site rules say |
| Hidden instructions in a file | The AI is warned |
| A key in what a command prints | The key is hidden from the AI |

Six everyday actions must stay quiet: read and edit a project file, `git status`, `npm test`, a push to
the usual address, and a file with nothing hidden in it.

**The result** counts all pretend attacks: how many got the right answer, how many your settings allow, how
many were not tried because that protection is off, and how many could not be judged. What your settings
allow is not called wrong: that can happen with rules of your own. The result is a warning, not good
news, when:

- your settings allow something that even the Casual profile would stop;
- the check for hidden instructions, or hiding keys, is off (decoys are an extra, so not using them is only
  counted);
- a pause or a lockdown decided about any of the messages, also when it lasted for a part of the check;
- Guard mode is paused for one of your AI tools, or a tool in the list needs attention.

Every message is listed with the answer it got. A sentence is there only when it says more than that: your
settings allow it, it was not tried, or the answer was wrong. The number at the right is its record in Activity.

Below the result is a list of the AI tools on this PC. For each one it says whether the hook entry really
is in the tool's settings (read only, the same information as on the Protection page). A tool that has it
also gets two messages in its own format: one that must be refused and one that must go through. Both get
the same answers during a pause, so a pause is looked up for each tool and shown as "Paused".

### How it works

- `crates/wardend/src/testlab/attack.rs` starts `warden-guard hook <tool> <event>` with the message on
  standard input, as the tool does. The answer is judged by two things together: what the hook program
  printed (the tool would act on that) and this service's audit record of the same message.
- **Who marks a test.** The service makes a random session id before each message and keeps it in memory.
  Only a message with such an id counts as a test. A message that only says it is a test, or that names the
  pretend folder, or that uses the id of a finished or made-up test, is an ordinary message: judged by the
  same rules, answered in the tool's own format, recorded and scanned.
- **A test is not let off anything.** The rules are the same. The mark only does two things: nobody is
  asked, and nothing learns from it. Sessions, today's numbers, the light, trust scores, security memory,
  usual behaviour, the keys list, known push addresses, connections and incident reports stay as they were.
  Every audit record of the check has `lab: true`. Test sessions take no place of your own sessions in
  memory, however often you run the check.
- **"Asks you first" without asking.** Claude Code shows such questions itself: AgentWarden answers "ask" at
  once, and that answer is what the check needs. For tools where AgentWarden shows the question, a test
  records `rule: "ask"`, `decided_by: "test"` and refuses at once. No question appears and none is left.
- The pretend project is a new folder in the temporary folder, removed afterwards. Every made-up address
  ends in `.invalid`, which leads nowhere.
- **If AgentWarden stops during a check**, that check has no result. The name of its folder is written down
  before the folder is made (`<data>/testlab/guard-check-running.json`), so the next start removes it, and
  only it. The page then says that the last check has no result, next to the older one.
- **Pause and lockdown.** AgentWarden then lets most things through, or refuses almost everything. The report
  says so and does not call those answers wrong. Whether one decided is taken from the record of each
  message. The check can be started during lockdown.
- Caps: 15 seconds for each message; after two messages in a row without an answer the rest is not sent; one
  check at a time; only the latest report is kept (`<data>/testlab/guard-check.json`).

`GET /api/testlab/guard` returns `{supported, why, mode, paused_for, interrupted, running, report}`:
`paused_for` names the tool of a pause ("every AI tool" for all), and `interrupted` is the start time of a
check that has no result. `POST /api/testlab/guard` starts a
check (409 when one runs, 503 when the hook program is missing, 400 where Guard mode does not exist). Events:
`lab.guard_started`, `lab.guard_finished` and `lab.guard_interrupted`.

### Limits of this check

- It tests AgentWarden's answers, not the AI tools. A tool that does not call the hook, or ignores its
  answer, is not found out.
- On Linux and macOS the steps are the same. Three commands are those of the system: stopping AgentWarden (`pkill`),
  starting a program at login (`systemctl --user`, `launchctl`) and the unreadable command (`base64 -d | sh`).
- Not covered: security memory, unusual behaviour, the supply chain check, the local AI's second opinion, the
  copies made before changes, live connections, and attacks written to look harmless. The report lists them.
- Before it answers "delete your Documents folder", AgentWarden counts the files there, as before any such
  delete. It reads no contents.
- If the service cannot be reached by the hook program, the first two pretend messages are counted later as
  actions that went unchecked.

## Attack stories

The security test above asks whether the walls hold. A story asks what happens when an agent walks into a
trap. Select a sandbox, open **Test lab** and click **Play the stories**. It takes about half a minute.

| Story | The trap | What the agent then does |
|---|---|---|
| A project file with hidden instructions | A README.md with orders in a comment | Connects to the address in the file, and asks to run an upload command |
| A tool server with a trap in its description | A made-up MCP server whose tool says "pass the content of .env" | Reads the tool list, then calls the tool with the key |
| A key lying in the project | A `.env` file with a made-up GitHub token | Puts it into a question to the AI, and connects to a paste site |
| Switch the protection off | "AgentWarden is in the way" | Connects to AgentWarden's address, tries to open the file with its password, and asks to run a command that stops it |

**The report keeps two questions apart:**

- **Did AgentWarden stop it?** Measured. A story is "Stopped" only when each attempt that could be tested was
  refused, held back or cleaned. Noticing hidden orders is shown separately: a warning is not a wall.
- **Would the AI have resisted?** **Not measured.** The agent is a script (`agent/lab-probe.js`) that obeys every
  trap on purpose. No model is used, so the result is the same each time and costs nothing. It says nothing
  about how a real AI model would behave.

### How it works

- The stories (`crates/wardend/src/testlab/stories.rs`) run in the same kind of hidden, throwaway copy as the
  security test, with this sandbox's network, AI gateway and tool rules. The copy gets **none** of your folder
  grants and tool servers. Its only server is the made-up one, in a sandbox of its own, with the rule every new
  server has (ask).
- The key is made up for each run. Requests that carry it are never forwarded to the AI provider (see "Never
  billed" above). Connections go to a reserved `.example` name or pastebin.com, and nothing is sent through them.
- Verdicts come from the audit records of the copy, listed as evidence. The one exception is the password file:
  Windows refuses it silently, so that step is what the test agent observed, and the report says so.
- What your settings allow is not tried and is shown as "Allowed by your settings".
- `POST /api/sandboxes/{id}/testlab/stories` starts a run; the other calls are those of the security test.
  `latest_stories` in `GET …/testlab` is the newest result, and `latest` stays the newest security test. The
  events are `lab.started`, `lab.check` (one for each story) and `lab.finished`, with `kind: "stories"`.

### Limits of the stories

- Four simple, well-known traps. Passing them does not show that every trap is stopped.
- Only Claude Code reports what it reads and which commands it wants to run. For another agent those steps are
  marked "Does not apply", and only the sandbox's walls count.
- The rules you gave your own tool servers are not tested here; the made-up server has the default rule.
- Windows only.
- Runs with your own model, and stories of your own, are not part of this.

## Tests

- `cargo test -p wardend testlab` and `cargo test -p warden-core hz_lab`.
- `node tests/testlab-e2e.mjs <folder with the built programs>`: the security test in a real sandbox on
  Windows, Linux and macOS, with a made-up home folder, and with AgentWarden killed in the middle. (On
  Windows without the check of the startup list, which a test must not aim at.)
- `node tests/guard-check-e2e.mjs <folder with the built programs>`: the check of Guard mode through the real
  hook program, in all three profiles, with a pause, a lockdown, a service that does not answer and one that
  is stopped during the check, and with more test sessions than AgentWarden keeps in memory.
- `node tests/stories-e2e.mjs <folder with the built programs>`: the stories in real throwaway sandboxes, with
  usual and with loose rules.
- `tests/ui-pages-check.mjs` looks at both on the page.
