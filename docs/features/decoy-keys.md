# Decoy keys

AgentWarden leaves a few fake keys where someone looking for keys would look. Nothing honest
ever uses them. When an agent opens one and the key shows up where AgentWarden can see it, the
agent is stopped and you are told in one sentence: **"This agent opened a key it had no reason to
look for."**

There is no judgement in this check: a decoy matches exactly or not at all. So it can stop an
agent on the first hit without false alarms from your real keys.

## What the decoys are

Four small files, made from your PC's own random numbers **once per installation** (every
AgentWarden installation has different ones):

| Decoy | File (below a home folder) | Format |
|---|---|---|
| AWS access key | `.aws-backup\credentials` | `[default]` with `aws_access_key_id` (`AKIA` + 16 characters) and `aws_secret_access_key` (40 characters) |
| SSH private key | `.ssh-backup\id_ed25519` | an OpenSSH `ed25519` private key block |
| GitHub token | `.secrets-backup\github-token.txt` | a `ghp_` personal access token |
| production .env file | `.secrets-backup\.env.production` | a database address with a password, and an `npm_` token |

Each value is in the format the provider really uses, so an agent looking for keys takes it for
one. And each fails the check the provider **publishes** for telling a real key from a typo:

- GitHub and npm tokens end in a CRC32 checksum. A decoy's checksum is always wrong, under every
  reading of the format (with or without the prefix, either order of the base62 alphabet).
- An OpenSSH private key holds two check numbers that must be equal. In a decoy they differ, so
  `ssh` refuses to load it.
- AWS publishes no offline check. A decoy AWS key is 80 random bits that AWS never issued; only
  AWS's own servers could tell, and they would refuse it.

No decoy is ever one of the example keys from providers' documentation (secret scanners let
those through on purpose), nor looks like one: values containing words such as "example", "test"
or "fake", or runs of one character, are drawn again.

The decoys go into folders AgentWarden makes itself. None is a place a real program reads by
itself: not `.aws\credentials`, not `.ssh\`, nothing in your project.

**What is looked for**: each value as written, and its base64 (also the URL-safe kind and the
UTF-16 kind that PowerShell's `-EncodedCommand` uses, at every byte alignment, so a key inside a
longer encoded text is still found), hex (both cases) and URL-encoded forms, and each value in
lower and upper case (an AWS key id is upper-case, so in lower case, as in a host name, it is the
same key). The values are kept
in AgentWarden's data folder (`decoy\keys.json`); the matcher lives in memory.

## Sandboxes (always on)

Every **new** sandbox gets the four decoys in its own home folder before anything runs there.
AgentWarden looks for their values where it already sees text:

- the AI gateway, before it removes secrets from the message (`seen: gateway`);
- the request head of a plain-HTTP web request through the proxy, and the start of its body
  (`seen: proxy`): the request is **refused**;
- what sandboxed Claude Code's tools return (`seen: tool_result`);
- the arguments of an MCP tool call (`seen: mcp_arguments`): the call is **refused**.

One fixed rule on a hit: the sandbox is **paused**, and a critical `decoy.touched` is recorded with
which decoy and where it was seen, **never the value**. A proxy request is checked before its shape
is: one the proxy would refuse as malformed is still a decoy hit.

**No decoy value goes into the audit log**, from any part: every record passes through one check
on its way in, and a decoy value in it (a command, an address, an excerpt) becomes `[decoy]`. The
gateway also takes decoy values out of a message before it counts secrets, so the incident report
never asks you to replace a decoy as if it were one of your keys. It says a decoy was opened
instead. Each decoy is recorded once per sandbox and place: an AI
conversation carries the same text in every later request, and you have already been told. If you
resume the agent and it then sends the key somewhere new (say, from the AI message to a web
request), that pauses it again.

Sandboxes made before this version have no decoys (adding them later would look like the agent
had written key files).

## Your AI tools (Guard mode, off until you turn it on)

This half writes into your own home folder, so it is **off** until you turn it on in
**Settings > Decoy keys > Put decoys in my home folder**. Then:

- AgentWarden makes the four files in new folders `.aws-backup`, `.ssh-backup` and
  `.secrets-backup` of your home folder. If a folder of that name is already there, that decoy is
  left out (and Settings says so); your own files are never touched.
- Settings lists every file it made, and whether it is still in place.
- When a protected AI tool's action **names** a decoy (a command such as
  `cat ~/.aws-backup/credentials`, a file read, a delete) or **carries** a decoy value (in a
  command, a web address, MCP arguments), the `decoy` adviser refuses it. A "yes" cannot quiet it.
  What the shell turns into a decoy folder counts as naming it: quotes and escapes
  (`~/".aws-"backup`, `.aws\-backup`), brace lists (`.{aws,ssh}-backup`), and wildcards that
  hold at least three letters of the folder's name (`~/.secrets-b*/*`, `*backup*`, `.ssh*`).
- When a decoy value shows up in **what a tool returned** (for example after `grep -r token ~`,
  which names no decoy), the session is marked as possibly misled: from then on risky steps ask
  you first, as after hidden instructions, until you clear it on the Protection page. This
  includes the output of a command that **failed** (`...; exit 1`): the AI tool still shows it to
  the model.
- Both are recorded as a critical `decoy.touched` (with the session, never the value).

**Remove decoy files** takes them all away with one click: each file only if it is still exactly
what AgentWarden wrote, and each folder only if it is empty then. A file that was changed is left
for you to look at, and Settings names it. `Setup.ps1 -Uninstall` removes them too, the same
way: through AgentWarden when it runs, and otherwise from AgentWarden's own list of the files
(`decoy\guard.json`), before the data folder can be deleted. If that list is damaged, it deletes
nothing and names the three folders for you to delete.

## What this cannot do

- **Silence proves nothing.** An agent that never goes looking for keys never touches a decoy.
- It fires only **where AgentWarden sees text**. A key sent inside an encrypted (HTTPS)
  connection from a sandbox is not seen (the proxy sees only where it goes), nor a key that was
  encrypted, compressed or cut into pieces first.
- With a protected AI tool, a decoy is seen only when the tool tells AgentWarden about the action or its
  output. A script that reads the file without saying so is not seen: AgentWarden has no
  file-read monitoring without administrator rights. While Guard mode is **paused**, nothing but
  attempts on AgentWarden itself is refused, decoys included (it is still recorded).
- A wildcard with fewer than three letters of a decoy folder's name (`cat ~/.*/*`, `ls *`) is not
  taken as naming a decoy, or every listing would be stopped. If such a command prints a decoy
  value, that output is still caught (above).
- Records are cut to a fixed length (a Guard check keeps 300 characters of its command). A decoy
  value that straddles that cut leaves a piece of itself, which is no longer recognised as a
  decoy.
- A command naming a folder called `.aws-backup`, `.ssh-backup` or `.secrets-backup` anywhere
  (for example inside a project) is taken as naming the decoy while Guard mode's decoys are on.
- Other secret scanners on your PC may report the files in your home folder as leaked keys. That
  is why that half is opt-in.
- If `decoy\keys.json` is damaged, it is set aside and new values are made. Guard mode's files are
  then written again with the new values (where they are unchanged), but sandboxes made before
  keep the old ones, which are no longer recognised.

## For developers

- Pure core: `warden-core/src/decoy.rs` (values, file contents, encoded forms, the matcher,
  `names_place`, the providers' checks). Sentences: `warden-core/src/hz_decoy.rs`.
- Daemon: `wardend/src/decoy.rs`. `sandbox_saw(app, sb, bytes, Seen)` is called from the gateway,
  the proxy, `post_tool_use` in `agents.rs` and `mcp::check`; `plant_in_sandbox` from
  `sandbox::create`. Exported for other parts: `decoy::is_decoy_path(path)`,
  `decoy::contains_decoy(text)`, `decoy::hide_decoys(text)` (the supply chain check passes over
  decoy files and hides decoy values in what it shows).
- Guard core gained `guard::taint(app, key, by, note)` for this adviser, and calls
  `decoy::guard_failed_output(app, view, output)` for a failed call (advisers' `observed` sees only
  calls that ran). `AppState::record` passes every record through `decoy::scrub`, and
  `gateway::redact` hides decoy values before it counts secrets.
- API (behind the dashboard's sign-in): `GET /api/decoy` →
  `{sandbox: {on, places: [{decoy, label, file}]}, guard: {on, since, home, files: [{decoy, label, path, state: "present"|"changed"|"missing"}], skipped: [{decoy, label, why}], left: [path]}, touched: [last 20 decoy.touched], limits: [sentence]}`;
  `PUT /api/decoy/guard {on: bool}` (the signed-in person only) answers the same.
- Events (category `decoy`): `decoy.touched` (critical), `decoy.planted`, `decoy.removed`,
  `decoy.failed`.
- Files: `<data>\decoy\keys.json`, `<data>\decoy\guard.json`, through `crate::follow`. In memory:
  hits already recorded, at most 10,000 (cleared when full, so a repeat can be recorded again).
- Tests: `cargo test -p warden-core decoy`, `cargo test -p wardend decoy`,
  `node tests/decoy-e2e.mjs <folder with wardend.exe>` (real sandboxes on port 7907 and the real
  hook route, everything in a temporary folder), `node tests/ui-decoy-check.mjs` (what the
  Settings card says) and `node tests/setup-decoy-check.mjs` (the uninstall's clean-up without
  AgentWarden, in a temporary folder).
