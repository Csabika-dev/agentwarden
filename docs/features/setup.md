# Easy setup: Protect my PC, profiles and task-based permissions

## What it does

**Protect my PC** sets up a sandbox for you. You do not have to know which folders or websites an agent needs.

1. Choose the agent. Agents found on this PC come first, with Claude Code at the top.
2. Describe the task in your own words, for example "Make me a website for my Minecraft server". You can also choose a project folder.
3. AgentWarden suggests the permissions the task needs and shows them in plain words, each with a checkbox:
   - the folders it may use, and whether it may change them;
   - the websites it may visit without asking;
   - what it will never see;
   - a security profile and a low-impact switch.
4. Click **Protect and start**, or **Create only**. Nothing changes on your PC until you click one of them.

For the Minecraft example, the suggestion is:

- read and change the project folder;
- visit npm, GitHub and nodejs.org;
- ask you before visiting any other website;
- never see Documents and the other personal folders, SSH keys, browser passwords, app settings, your AgentWarden API key or your home network.

**Advanced settings** opens the usual New sandbox dialog with everything you reviewed already filled in.

The flow also adds:

- **Security profiles**: Casual, Developer, Strict, Research and Custom. Each is a complete set of defaults: website rules, AI spending limit, model list, and computer-use limits.
- **Friendly folders**: Documents, Downloads, Desktop, Pictures, Music and Videos, offered by name. They are found where Windows really keeps them, including OneDrive.
- **Native folder picker**: the Windows "choose a folder" window. You can also type a path instead.
- **Low-impact (gaming) mode**: the agent gets at most 15% of the processor, 1.5 GB of memory and 32 programs, at *below normal* priority, so games and apps stay smooth. The New sandbox dialog has the same switch.
- **AI agents on this PC**: a card on the welcome screen and in Settings. It lists the agents that were found, each with a one-click **Protect** button.
- A **Protection settings** card on each sandbox's Overview tab. It shows the profile, the low-impact mode, and what you approved.

## How to use it

- Click **Protect my PC** at the top of the sidebar. The same button is on the welcome screen, and each agent in **AI agents on this PC** has its own **Protect** button.
- **With an Anthropic API key** (Settings), Claude (`claude-opus-5-5`) reads the task and suggests the permissions. One suggestion costs a few cents. It is limited to 30 suggestions per hour.
- **Without a key**, built-in rules suggest the permissions from the words in the task. They recognise web, Python, Rust, Go, Java, .NET, Ruby, PHP and git work, as well as research tasks, personal folders that are named, and "in the background / while I play".
- If Claude cannot be reached, the dialog says so and uses the built-in rules.

## How it works

The code is in:

- `crates/wardend/src/setup.rs` (API, profiles, rules, validation);
- `setup/ai.rs` (the Claude request) and `setup/win.rs` (known folders and the picker);
- `crates/warden-core/src/hz_setup.rs` (event sentences);
- `crates/wardend/static/ui-setup.js` (dashboard).

### API

All endpoints need the dashboard token. Every POST is refused with the analyzer's token.

| Endpoint | Purpose |
|---|---|
| `GET /api/setup/profiles` | The five profiles. Also: the low-impact numbers, `ai_available`, `ai_model` and `picker_available`. |
| `GET /api/setup/folders` | The six known folders: `{id, label, path, exists, note, onedrive}`. |
| `POST /api/setup/check-folder {path}` | `{ok, folder:{path,name}}` or `{ok:false, problem}`. |
| `POST /api/setup/pick-folder {title?, start?}` | Opens the Windows folder window in front of other windows. Returns `{ok, folder}`, `{ok:false, problem, picked}` or `{cancelled:true}`. Gives 409 if a folder window is already open. |
| `POST /api/setup/propose {task, agent:{kind, command?}, project?}` | Returns a proposal (shape below) and records `setup.proposed`. **Applies nothing.** |
| `POST /api/setup/apply {...}` | Checks every value again, creates the sandbox, records `setup.approved`, and optionally starts it. |

Proposal: `{summary, profile, folders:[{known|path, label, access, why, personal, checked}], network:{mode, allow:[{domain, why, checked}], block, block_private}, tools, low_impact, never:[{what, why}], notes, removed:[{what, why}], source:"ai"|"rules", ai_error?, budget_usd}`.

The profile name is stored in `ext.profile.name`, where feature A reads tool defaults from. `tools` is the suggested default for an agent's own tools. AgentWarden's Claude Code support applies it, and this feature does not enforce it.

Apply body: `{name, agent:{kind, command?, model?}, task, project?, profile, folders:[{known|path, access}], allow:[domain], low_impact, budget_usd?, summary, source, start}`.

- When the project folder is granted, it is also passed as `agent.project`. Feature A reads it, and builds without that field ignore it.
- The sandbox keeps a server-built record of what was approved in `ext.profile.proposal`.

### Security: everything from the AI or the browser is untrusted

**Asking Claude**

- The task is sent as untrusted data inside a `<task>` fence, and a `</task>` inside it cannot close the fence.
- Only the agent's name and the project folder's *name* are sent. Its path and your other files are not.
- The reply must follow a closed JSON schema.

**Checking the reply**, before anything is shown:

- Text is cleaned of control and invisible/bidi characters and size-limited.
- Lists are capped: 8 folders, 15 websites, 40 items scanned.
- The profile must be one of the four offered.
- Folders must be `project` (only if you chose one) or a known personal folder id. Paths, `..`, and access other than read/write are dropped.
- A personal folder is ticked **only if your task names it**, so text planted in the task cannot quietly open your files. Otherwise it is offered unticked.
- Websites must be plain host names. These are dropped:
  - `*`, other wildcards, IP addresses, single labels and local names;
  - known data-leak and tunnel sites (the shared suspicious list);
  - catch-all hosting suffixes such as `amazonaws.com`, `github.io` or `workers.dev`.
- The mandatory "never" items are always included. Claude's own notes are labelled "Claude's note".
- Everything that was refused is listed in `removed` with the reason, and the dialog shows that list.

**Checks on every folder**, whether picked, typed or from the AI, with the same rules on propose and on apply. Refused:

- whole drives and network shares;
- Windows, Program Files and ProgramData;
- the whole user folder or any folder above it, and other accounts' folders;
- `AppData` and dot-folders in the profile (`.ssh`, `.aws`, `.config`, …);
- any `.ssh`/`.gnupg`/`.aws`/`.azure`/`.kube`/`.docker` folder anywhere;
- AgentWarden's data folder and any folder that contains it.

**Apply checks everything again** and does not trust the proposal:

- profile id;
- agent kind and model syntax;
- command size;
- ≤ 12 folders;
- ≤ 50 websites, each passing the same website check (a typed `pastebin.com` gets a plain 400 that points to Advanced settings);
- budget 0–1000 USD;
- task ≤ 8000 characters.

Only then is a normal `CreateReq` built and passed through the usual sandbox creation, with its own checks.

### Low-impact mode

`Limits.low_priority` (`#[serde(default)]`, so old sandbox files still load) sets `JOB_OBJECT_LIMIT_PRIORITY_CLASS` = `BELOW_NORMAL_PRIORITY_CLASS` on the sandbox's Job Object (`warden-platform/src/windows.rs`). It therefore applies to every process in the job, children included. Low-impact limits are `min(profile, 1536 MB / 15% / 32 processes)` and never raise a smaller limit.

### Events

| Action | Sentence (example) | Tone |
|---|---|---|
| `setup.proposed` | "Claude suggested permissions for “Make me a website…” (Developer profile): changes in 1 folder, 2 websites. 9 suggestions were left out because they were not safe or not valid. Nothing was changed yet." | info; warning if anything was removed |
| `setup.approved` | "You approved the permissions for “Minecraft site” (Developer profile): changes in 1 folder, 2 websites, low-impact mode on." | ok |

`setup.proposed` details include the task (first 300 characters), the source, what was removed, any AI error, and the AI tokens and cost.

## Testing

- Unit tests:
  - in `setup.rs`: profiles, low-impact limits, the rules engine, website checks, folder safety, the on-disk folder check, text cleaning, AI-output validation with a crafted malicious reply, and apply re-validation;
  - in `setup/ai.rs`: request shape, the task fence, reply parsing, the hourly allowance;
  - in `setup/win.rs`: known folders;
  - in `hz_setup.rs`: sentences and tones.
- End to end:
  - `tests/setup-e2e.mjs rules|ai` against a test daemon. In the `ai` mode, `tests/setup-mock-ai.mjs` acts as the Messages API, with `ANTHROPIC_API_KEY=test-key` and `WARDEN_UPSTREAM` pointing at it.
  - The `ai` run creates real sandboxes from an approved proposal and starts a multi-threaded CPU-bound command agent. It then checks on the real processes that the agent and its child run at BelowNormal priority and stay under the 15% CPU share. The control sandbox without low-impact runs at Normal priority and uses clearly more CPU.

## Limits (honest)

- **The folder picker needs a desktop session.** It opens on the desktop of the PC that runs the AgentWarden service. If AgentWarden runs as a service with no desktop, or the dashboard is opened from another PC, use the typed path.
- **The project folder name is sent to Anthropic** when Claude makes the suggestion, together with the task and the agent's name. Your files and the folder's path are not sent.
- **The suggestion can be wrong.** It is a starting point. You approve every item, and any other website still triggers an approval request in Ask mode.
- **The rules engine is keyword-based** and English-only. Unusual tasks get the Casual profile and no websites, and the agent then asks you as it goes.
- **Local preview servers**: an agent can start a dev server inside its sandbox for its own tests. You cannot open that preview in your browser in this build, and the dialog says so.
- **Some limits are fixed at creation.** Low-impact mode and the other computer-use limits are set when the sandbox is created. Folders, websites and the spending limit can be changed later.
- **Profile tool defaults** (`tools`, `ext.profile.name`) only take effect for agents whose support reads them (Claude Code, feature A).
- **Advanced settings copies values into the classic dialog.** An exact-host rule (`=host`) becomes a normal domain rule there, which includes its subdomains.
- **Codex and Gemini CLI**: the rules suggest `api.openai.com` or `generativelanguage.googleapis.com` for them. AgentWarden sees those connections, but it cannot limit what those AI services cost.
