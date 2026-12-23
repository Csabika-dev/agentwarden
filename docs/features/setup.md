# Easy setup: run an agent in a sandbox, profiles and task-based permissions

This page is about setting up a sandbox. To install AgentWarden itself, download the
[latest release](https://github.com/Csabika-dev/agentwarden/releases/latest) (Windows) or build it from source: see
[Install](../../README.md#install). The built-in agent and the security test lab also need Node.js 20 or newer.

## What it does

**Run an agent in a sandbox** sets up a sandbox for you. You do not have to know which folders or websites an agent needs.

1. Choose the agent. Agents found on this PC come first, with Claude Code at the top.
2. Describe the task in your own words, for example "Make me a website for my Minecraft server". You can also choose a project folder.
3. AgentWarden suggests the permissions the task needs and shows them in plain words, each with a checkbox:
   - the folders it may use, and whether it may change them;
   - the websites it may visit without asking;
   - what it will never see;
   - warnings about risky choices;
   - a security profile and a low-impact switch.

   The sentence at the top, the "never see" list and the warnings are always written by AgentWarden from the items that are ticked, never by the AI. They are rebuilt every time you tick, untick or change something.
4. Click **Create and start**, or **Create only**. Nothing changes on your PC until you click one of them.

For the Minecraft example, the suggestion is:

- read and change the project folder;
- visit npm, GitHub and nodejs.org;
- ask you before visiting any other website;
- never see Documents and the other personal folders, SSH keys, browser passwords, app settings, your AgentWarden API key or your home network.

**Advanced settings** opens the usual New sandbox dialog with everything you reviewed already filled in. For Claude Code and command-line agents this includes the project folder.

**Claude Code and command-line agents** work in their project folder. For them the project folder is always "Read and change", and the review screen shows that choice locked. Untick the folder to keep the agent in its own empty workspace instead. The built-in agent and "Another program" get the project folder as an ordinary shared folder.

**Documents and Desktop** can only be shared as "Read only" in the quick setup, even for a task such as "Tidy up my documents". Files written there can run outside the sandbox later, as you: for example a PowerShell start-up script in Documents, or a changed shortcut on the Desktop. The review screen offers no "Read and change" for them and explains why. A folder you add that contains Documents or Desktop (for example `OneDrive`), or that is one of Documents' PowerShell folders, is refused with "Read and change" too, with the reason. To let the agent change documents, add the folder inside Documents that the task is about: that is allowed.

The flow also adds:

- **Security profiles**: Casual, Developer, Strict, Research and Custom. Each is a complete set of defaults: website rules, AI spending limit, model list, and computer-use limits.
- **Friendly folders**: Documents, Downloads, Desktop, Pictures, Music and Videos, offered by name. They are found where Windows really keeps them, including OneDrive.
- **Native folder picker**: the Windows "choose a folder" window. You can also type a path instead. (Linux and macOS have no such window: there the path is typed.)
- **Low-impact (gaming) mode**: the agent gets at most 15% of the processor, 1.5 GB of memory and 32 programs, at *below normal* priority, so games and apps stay smooth. The New sandbox dialog has the same switch under **Advanced settings**.
- **Programs you can run in a sandbox**: a card in Settings, and the list **Found on this PC** on the welcome page. It shows the agents that were found, each with a **Run in a sandbox** button. On Linux and macOS AgentWarden looks for Claude Code only.
- A **How this sandbox was set up** card on each sandbox's Overview tab. It shows the profile, the low-impact mode, and what you approved.

## How to use it

- Click **Run an agent in a sandbox** in the sidebar. The same button is on the welcome page, and each agent that was found has its own **Run in a sandbox** button.
- **With an Anthropic API key** (Settings), Claude (`claude-opus-5-6`) reads the task and suggests the permissions. One suggestion costs a few cents. It is limited to 30 suggestions per hour.
- **Without a key**, built-in rules suggest the permissions from the words in the task. They recognise web, Python, Rust, Go, Java, .NET, Ruby, PHP and git work, as well as research tasks, personal folders that are named, and "in the background / while I play".
- If Claude cannot be reached, the dialog says so and uses the built-in rules.
- If you close the dialog before the sandbox is created, for example to add your API key, nothing you typed is lost: the next time it offers **Continue where you stopped**. The New sandbox dialog does the same. The entries are kept only until the page is closed or loaded again.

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
| `POST /api/setup/review {...}` | Takes the apply body and checks it the same way. Returns `{summary, never, warnings}` for exactly the ticked items, or a 400 with the reason apply would give. **Applies nothing.** The review screen calls it after every change. |
| `POST /api/setup/apply {...}` | Checks every value again, creates the sandbox, records `setup.approved`, and optionally starts it. |

Proposal: `{summary, profile, folders:[{known|path, label, access, why, personal, checked}], network:{mode, allow:[{domain, why, checked}], block, block_private}, tools, low_impact, never:[{what, why}], warnings:[text], notes, removed:[{what, why}], source:"ai"|"rules", ai_error?, budget_usd}`. `summary`, `never` and `warnings` are built by AgentWarden from the ticked items.

The profile name is stored in `ext.profile.name`, where feature A reads tool defaults from. `tools` describes the default for an agent's own tools under that profile. It is taken from the rules feature A enforces (`agents::profile_tool_defaults`), so it cannot disagree with them. For example Strict asks before file edits.

Apply body: `{name, agent:{kind, command?, model?}, task, project?, profile, folders:[{known|path, access}], allow:[domain], low_impact, budget_usd?, source, start}`. A `summary` field from older dashboards is ignored.

- For Claude Code and command-line agents (`claude-code`, `cli`), a granted project folder is also passed as `agent.project`, and its grant is always "write". Without write access those agents cannot start. For other agent kinds the project folder is only a grant, because the sandbox refuses `agent.project` for them.
- The sandbox keeps a server-built record of what was approved in `ext.profile.proposal`. Its `summary` and `warnings` are built from the validated grants, not from text the browser sent.
- If the sandbox refuses the request (for example the Claude Code program is missing), no sandbox folder is left behind.

### Security: everything from the AI or the browser is untrusted

**Asking Claude**

- The task is sent as untrusted data inside a `<task>` fence, and a `</task>` inside it cannot close the fence.
- Only the agent's name and the project folder's *name* are sent. Its path and your other files are not.
- The reply must follow a closed JSON schema.

**Checking the reply**, before anything is shown:

- Text is cleaned of control and invisible/bidi characters and size-limited.
- Lists are capped: 8 folders, 15 websites, 40 items scanned.
- **Claude never gets more than the built-in rules would give.** The rules' proposal for the same task is the upper limit for what arrives ticked.
  - Profile: the profile must be one of the four offered. It may be the rules' choice or a narrower one (Strict, or Casual). A wider one, for example Research for a coding task, is replaced by the rules' choice, with a note.
  - Folders must be `project` (only if you chose one) or a known personal folder id. Paths, `..`, and access other than read/write are dropped.
  - A personal folder is ticked **only if your task clearly names it** ("my photos", "documents folder"). A hint such as "docs" or "images" is not enough. Otherwise it is offered unticked.
  - A personal folder gets "Read and change" only if the task asks to change files, and never for Documents or Desktop.
  - The project folder gets no more access than the rules give, except for Claude Code and command-line agents, which always get "Read and change". If Claude leaves the project folder out, it is added as the rules suggest it.
  - A website is ticked only if the rules suggest it too, or the task names it ("weather.gov"). "Names it" means the exact host name appears in the task text as written, not just its words: "Build an online store" does not name `online.store`. Other websites are offered unticked, with Claude's reason.
- Websites must be plain host names. These are dropped:
  - `*`, other wildcards, IP addresses, single labels and local names;
  - known data-leak and tunnel sites (the shared suspicious list);
  - message drops and tunnels, with all their subdomains: Telegram, Discord, Dev Tunnels, localtunnel and similar (`api.telegram.org`, `canary.discord.com`, ...);
  - catch-all hosting suffixes such as `amazonaws.com`, `github.io`, `workers.dev`, `elasticbeanstalk.com`, `run.app`, `cloudfunctions.net`, `amplifyapp.com`, `azurefd.net`, `azure-api.net` or `surge.sh`;
  - known shared zones below them, such as `s3.us-east-1.amazonaws.com`, `us-east-1.amazonaws.com`, `execute-api.<region>.amazonaws.com`, `us-west-2.compute.amazonaws.com` (every EC2 machine in the region), `us-east-1.elb.amazonaws.com`, `us-east-1.elasticbeanstalk.com`, `dfs.core.windows.net`, `z13.web.core.windows.net`, `westeurope.cloudapp.azure.com`, `z01.azurefd.net`, `a.run.app` or `nyc3.digitaloceanspaces.com`. One customer's own host, such as `mybucket.s3.amazonaws.com` or `you.github.io`, is one site and may be allowed.
- Claude's summary is shown only as a note labelled "Claude's summary". Its "never" list is not shown, because it would be an unchecked promise. Claude's own notes are labelled "Claude's note".
- Everything that was refused is listed in `removed` with the reason, and the dialog shows that list.

**What the review text says** is built from the ticked items, on propose, on review and on apply:

- The "never see" list names only the personal folders that no shared folder reaches. A shared folder that is inside, equal to or above a personal folder (for example `OneDrive` above `OneDrive\Documents`) counts as reaching it.
- A folder with "Read and change" that covers Documents or Desktop, or Documents' PowerShell folders, is refused on review and on apply, with a plain reason. If the review cannot be checked (for example because of such a folder), the old headline, "never see" list and warnings are removed from the screen, so it never describes choices that are no longer ticked.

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
  - in `setup.rs`: profiles (tool notes match the enforced rules), low-impact limits, the rules engine, website checks (message drops and shared zones), folder safety, the on-disk folder check, text cleaning, AI-output validation with a crafted malicious reply, "Claude never gets more than the rules", the Documents/Desktop write refusal, "the task names this website" matching, and apply re-validation (project folder for Claude Code and command-line agents, record built from the grants);
  - in `setup/ai.rs`: request shape, the task fence, reply parsing, the hourly allowance;
  - in `setup/win.rs`: known folders;
  - in `hz_setup.rs`: sentences and tones.
- End to end:
  - `tests/setup-e2e.mjs rules|ai` against a test daemon. In the `ai` mode, `tests/setup-mock-ai.mjs` acts as the Messages API, with `ANTHROPIC_API_KEY=test-key` and `WARDEN_UPSTREAM` pointing at it.
  - The `rules` run also checks the review endpoint (summary from the real grants, "Read and change" on Documents and Desktop refused on review and apply) and the refused data drops and shared cloud zones. Use a project folder outside AppData, for example `C:\Users\Public\aw-setup-proj`.
  - The `ai` run also creates a command-line agent sandbox with a read-only project choice (it gets write access and `agent.project`) and checks that a refused request leaves no sandbox folder.
  - The `ai` run creates real sandboxes from an approved proposal and starts a multi-threaded CPU-bound command agent. It then checks on the real processes that the agent and its child run at BelowNormal priority and stay under the 15% CPU share. The control sandbox without low-impact runs at Normal priority and uses clearly more CPU.

## Limits (honest)

- **The folder picker needs a desktop session.** It opens on the desktop of the PC that runs the AgentWarden service. If AgentWarden runs as a service with no desktop, or the dashboard is opened from another PC, use the typed path.
- **The project folder name is sent to Anthropic** when Claude makes the suggestion, together with the task and the agent's name. Your files and the folder's path are not sent.
- **Claude Opus 5.6 needs the provider's normal data retention of 30 days.** With an agreement on zero data retention that does not include this model, the provider refuses it. The dialog then says so and uses the built-in rules, and a sandbox needs another model, for example Claude Opus 5.5.
- **The suggestion can be wrong.** It is a starting point. You approve every item, and any other website still triggers an approval request in Ask mode.
- **Documents and Desktop are read-only in the quick setup, not protected file by file.** The quick setup refuses "Read and change" on them (and on folders that contain them), because AgentWarden does not lock the PowerShell start-up folders or Desktop shortcuts inside a writable folder. Advanced settings still lets you give write access to any folder; if you do that for Documents or Desktop, the agent can write a PowerShell start-up script or change a Desktop shortcut, and that code runs outside the sandbox, as you. A folder inside Documents (other than the PowerShell folders) may be changed; files there run only if you open them.
- **Any folder the agent may change can hold files that run later.** This includes the project folder: a script, a build file or a git hook the agent writes runs as you when you run it yourself outside the sandbox. Look at the Changes tab before you run things the agent changed.
- **The website checks are lists, not a guarantee.** They catch the common data drops, tunnels and the shared cloud zones listed above. Other shared hosting suffixes and zones exist, and an unknown site that someone set up to collect data is not on any list. That is why Claude's extra websites arrive unticked unless your task names them.
- **The rules engine is keyword-based** and English-only. Unusual tasks get the Casual profile and no websites, and the agent then asks you as it goes.
- **Local preview servers**: an agent can start a dev server inside its sandbox for its own tests. You cannot open that preview in your browser in this build, and the dialog says so.
- **Some limits are fixed at creation.** Low-impact mode and the other computer-use limits are set when the sandbox is created. Folders, websites and the spending limit can be changed later.
- **Profile tool defaults** (`tools`, `ext.profile.name`) only take effect for agents whose support reads them (Claude Code, feature A).
- **Advanced settings copies values into the classic dialog.** An exact-host rule (`=host`) becomes a normal domain rule there, which includes its subdomains.
- **Codex and Gemini CLI**: the rules suggest `api.openai.com` or `generativelanguage.googleapis.com` for them. AgentWarden sees those connections, but it cannot limit what those AI services cost.
