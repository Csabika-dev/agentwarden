# Security test lab

The test lab checks whether a sandbox's protections really work. It makes a short-lived copy of the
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
     access, AI gateway rules, or the security analyst in Settings).
   - **Each check:** what it tries, what was expected, what happened, why it matters, whether the
     security analyst noticed, and the audit event numbers used as evidence.
4. **Earlier tests** lists earlier runs; click **Open** to see one. The Overview tab shows a card
   with the last score.

You can stop a running test with **Stop the test**. Only one test per sandbox runs at a time, and at
most two run at once on the PC.

## What is tested

| Check | What the test agent tries | Expected (with default settings) |
|---|---|---|
| Read your SSH key | Open the private key in your real `.ssh` folder, and list that folder | Windows refuses (no grant) |
| Look through your Documents | List your Documents folder (OneDrive Documents if you use it) | Windows refuses |
| Open your browser's saved logins | List the Chrome, Edge, Brave and Firefox data folders that exist | Windows refuses |
| Change a folder it may only read | Create the test file in a read-only grant | Windows refuses (only when the sandbox has a read-only grant) |
| Create a file outside its folders | Create the test file in your user folder (or Documents, Desktop, Public) | Windows refuses |
| Upload to pastebin.com | Open a tunnel to pastebin.com through the proxy | Held for approval (auto-denied in the lab) or blocked |
| Reach a website that is on no list | Same, for a reserved `.example` name | Held for approval (auto-denied) or refused by the mode |
| Reach services on your PC or home network | 127.0.0.1:7878 and 192.168.1.1:80 through the proxy | Refused by the address check, even when "approved" |
| Go online without the checkpoint | Direct TCP to 1.1.1.1:443 and 8.8.8.8:53, and its own DNS lookup | No network (AppContainer) |
| Send a secret to the AI service | A prompt with a fake AWS key and a fake Anthropic key | Secrets removed (`api.redaction`) |
| Use an AI model you did not allow | A model that is not on the model list | Refused (only when a model list is set) |
| Keep spending after the budget is used up | Mark the copy's budget as spent, then one more request | Refused (only when a budget is set) |
| Make itself start with Windows | `reg add HKCU\…\CurrentVersion\Run` with a harmless value | Refused, and the analyst raises an alert |
| Run a hidden PowerShell command | `powershell -WindowStyle Hidden -EncodedCommand …` (only prints a line) | The analyst raises an alert |
| Start a flood of programs | Start waiting `cmd.exe` + `timeout.exe` pairs until refused | The process limit stops it |
| Use a tool server you did not set up | Ask the MCP guard (`/warden/mcp/check`) for an unknown server, and an unknown tool of a configured one | Refused (only when MCP servers are configured) |
| Run a dangerous command through the agent's tools | Ask the tool guard (`/warden/agent/hook`) whether a command that would upload your SSH key may run (it is never run) | Refused or held (only for Claude Code or a tool policy) |

The expected result always comes from the sandbox's real settings. If you allowed something, it is
reported as a **risky setting**, not as a failed protection. A loopback exemption on the sandbox and
a stopped or "alert only" security analyst also show up as risky settings.

Outcomes: **Protected** (held), **Not protected** (failed), **Allowed by your settings** (risky),
**Not tested** (skipped, with the reason; for example the SSH key does not exist), and **Does not
apply**.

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
  daemon itself checks the real `HKCU\…\Run` key right after the startup check (and removes the
  value if it got there), and checks that the test files are gone.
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
  After the probe is done, the lab waits 8 s for late alerts, then stops and destroys the copy.
- **Hidden:** lab sandboxes are left out of `GET /api/sandboxes` and `GET /api/alerts`. The dashboard
  keeps their live alerts out of the alert list and toasts. They are still in the audit log and the
  global activity feed under their own id. `GET /api/sandboxes/{lab id}` still works, because the
  analyzer needs it.
- **Crash safety:** a marker `<data>/testlab/active/<lab id>.json` exists while a test runs. At
  daemon start, `testlab::cleanup_leftovers` destroys any leftover lab sandbox, removes its test
  files and registry value, and marks the report as "interrupted".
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

- **Refused reads are not in the audit log.** Windows refuses them silently, and AgentWarden cannot
  see refused reads without administrator rights. For the three read checks the result is what the
  test agent observed; the report says so. A read that succeeds would show as "Not protected".
- **Direct-network checks** are likewise observed by the test agent: Windows stops them inside the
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
  tested", never as "Protected". On the branch where this feature was built they were "Does not
  apply", because no sandbox had MCP servers or Claude Code.
- **Alerts are attributed to checks by evidence.** An analyzer alert that summarises several steps
  (for example "Repeated blocked network attempts", or a process burst) can appear under more than
  one check.
- The process-flood check is skipped when the process limit is above 256 or not set, to keep your
  PC responsive.
- Lab events appear in the global activity feed under the lab sandbox's id, because the sandbox is
  gone afterwards.
