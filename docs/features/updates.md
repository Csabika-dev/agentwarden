# Automatic updates

An installed copy of AgentWarden keeps itself up to date. It looks for a new version once a day,
downloads it, checks that it really comes from AgentWarden's publisher, and installs it when
nothing is running. If the new version does not start properly, AgentWarden goes back to the
version it had.

**Safe by design:**

- Updates come only from this project's releases on GitHub (`Csabika-dev/agentwarden`), over HTTPS.
- A release is installed only if its list of files is signed with a publisher key that is built
  into the program. Anything else is refused and written to the audit log as a high-severity event.
- The request says nothing about you or your PC: no id, no installed version, no history.
- AgentWarden never installs an older version than the one it has.
- The previous version is kept on disk, and comes back by itself if the new one fails.

## How to use it

Open **Settings**. The **Updates** card shows the installed version, what is going on in one
sentence, and these choices:

| Choice | What happens |
|---|---|
| **Install by itself** (default) | New versions are downloaded, checked and installed when nothing is running. |
| **Ask me first** | The card tells you there is a new version. Nothing is downloaded until you click **Download and install**. |
| **Off** | AgentWarden does not look for new versions. You get no security fixes until you turn it back on. |

- **Check now** looks for a new version right away.
- **Install now** appears when a version is downloaded and checked. Installing restarts
  AgentWarden for a few seconds. An open dashboard page stays signed in.
- An update waits while a security test is under way, while a sandbox is running or paused, while
  a question from an agent is waiting for your answer, and until the AI tools that Guard mode
  watches have been quiet for 5 minutes. The card says what it is waiting for. If a checked
  update has to wait longer than a day, that is written to the audit log (`update.held_back`).
- If a release was refused, the card says which one and why. Nothing was changed.
- If an update failed, the card says so, and whether every file is back as it was. That version
  is not installed again by itself; **Try again** installs it once more, and a newer version is
  installed normally. A version that this copy is too old for has no **Try again**: it needs a
  new setup run.
- The card says "up to date" only after a look that worked. If AgentWarden could not look, it
  says so, and "Last looked" is the last time the update server answered.

Only an installed copy (in `%LOCALAPPDATA%\Programs\AgentWarden`, made by `Setup.ps1`) updates
itself. A copy that runs from the source folder, or from the unpacked download without installing it,
says so: "Updates: this copy was not installed by Setup, so it does not update itself. ..." On Linux and
macOS no copy updates itself, and the card says what to do: get the new download, or the new source code with
git, and run its `setup.sh`.

The choice is stored in `<data>\update.json` (`{"mode": "auto" | "notify" | "off"}`). If that file
is there but cannot be read, AgentWarden behaves like **Ask me first** and the card asks you to
choose again: the choice may have been **Off**, and then nothing must install by itself.

**Today no publisher key is built in, so no copy updates itself.** The card says so and tells you to download the new
version and run its `Setup.cmd`. Such a copy never asks GitHub, so the releases there raise no alarm.

## For the publisher: making a release

There are two things to publish: the downloads for people, which need no key, and the signed files that installed copies
fetch by themselves.

**The downloads:** push the commit of the new version as the branch `release-candidate`. GitHub runs its tests on it,
[package-windows.yml](../../.github/workflows/package-windows.yml) makes the zip for Windows with `Package.ps1` (see
[tray-and-setup.md](tray-and-setup.md#the-download)), and [packages.yml](../../.github/workflows/packages.yml) makes the four for
Linux and macOS. Each one is installed, updated and removed there. (These checks delete things: do not run them on your own PC.)
When all is green, fetch `windows-x64`, `linux-x64`, `linux-arm64`, `macos-arm64` and `macos-x64` with `gh run download` (a name that ends in `-unchecked` is the file
from before its check, only for a look), merge the commit into `main` without squashing it (the downloads name it), and attach them
to the release. For a release that is out already, start `packages.yml` by hand with its tag. If GitHub
has no free Mac with an Apple chip, `packages.yml` can make that one download on an Intel Mac (`apple_chip_from_intel`), but it
cannot start the programs there.

**The signed files:** `Release.ps1` builds the programs, writes the signed list of files and prints the command that
publishes the release. It never publishes anything itself.

1. Once: `powershell -ExecutionPolicy Bypass -File .\Release.ps1 -NewKey`
   - This makes the publisher key pair. The private key goes to
     `%LOCALAPPDATA%\AgentWarden-Publisher\publisher.key` (or `-KeyFile`). It is encrypted with
     Windows DPAPI, so it opens only on your Windows account. It is never printed, never written
     to a log and never passed on a command line. A key file inside the repository is refused, and
     an existing key file is never overwritten.
   - It prints the public key. Put it into `PUBLISHER_KEYS` in `crates/wardend/src/update/mod.rs`.
     Until a key is there, installed copies show "This build cannot update itself".
   - A copy of the key file is **not** a backup: it opens only on this Windows account on this
     PC. For a spare, make a second key on another PC or account (`-NewKey` there) and put its
     public key into `PUBLISHER_KEYS` too, before the first release. See "If the publisher key is
     lost" below.
2. For every release: set the version in `Cargo.toml` (`[workspace.package]`), then run
   `powershell -ExecutionPolicy Bypass -File .\Release.ps1`.
   - The files go to `%TEMP%\agentwarden-release\<version>` (or `-Out`), never into the repository.
     The folder is emptied first, so `-Out` must be new, empty, or hold only an earlier run's
     release files. Any other folder is refused, and nothing in it is touched.
   - The script checks the result the same way an installed copy does.
   - `-From DIR` uses programs that are already built. The version still comes from `Cargo.toml`,
     so use this only with programs built from the same source.
   - `-MinVersion X` sets the oldest version that may update to this release directly.
3. Run the printed `gh release create v<version> …` command. The tag must be `v<version>`.

To change the key later, add the new public key to `PUBLISHER_KEYS` beside the old one, release
that version signed with the old key, and sign later releases with the new one. A signature file
can hold up to 8 signatures (one per line).

**If the publisher key is lost** (a new PC, a new Windows account, a reset password):

- With a spare key in `PUBLISHER_KEYS`: sign the next release with the spare. Nothing else changes.
- Without one: installed copies can never be updated again. Make a new key, build a version with
  its public key, and tell people to run `Setup.ps1` from that version. This is why the spare
  belongs in the very first release.

**If the key may have been copied by someone else:** release a version at once that no longer has
that public key in `PUBLISHER_KEYS`, signed with the other key. Copies that have not taken that
update yet still trust the old key.

`warden-release.exe` is the small tool behind the script: `new-key`, `public-key`, `manifest`,
`sign`, `verify`. It uses the same checking code as the updater.

## How it works

The code is in `crates/wardend/src/update/`:

| File | What it does |
|---|---|
| `manifest.rs` | The signed list of a release's files, and the rules for accepting it. No I/O. |
| `source.rs` | Fetches from GitHub, and nothing else. |
| `install.rs` | Switches the program files, restarts, and goes back if the new version fails. |
| `mod.rs` | The daemon's side: when to check, the API, and recovery at start. |

### What a release is

A GitHub release with the tag `v<version>` and these files:

- `agentwarden-manifest.json`: `format`, `product`, `version`, `min_version`, and for every file
  its `path`, `size` and `sha256`.
- `agentwarden-manifest.sig`: an Ed25519 signature over
  `"agentwarden release manifest v1\n"` followed by the exact bytes of the manifest, as hex.
- The program files, as plain files.

### Looking for a release

- When: 20 to 120 seconds after start, then every 24 hours plus up to one more hour (both random,
  so that not every PC asks at the same moment), and on **Check now**. If GitHub cannot be
  reached, the next try is about an hour later.
- How: `https://github.com/<repository>/releases/latest/download/<file>`. This needs no GitHub
  API and no account. The address GitHub redirects to contains the release's tag.
- Redirects are followed one by one, at most 5, and only to `github.com`,
  `release-assets.githubusercontent.com` and `objects.githubusercontent.com`, only over HTTPS.
  Certificates are checked by Windows. If Windows or the environment sets a proxy, it is used.
- Limits: 256 KiB for the manifest, 4 KiB for the signature, 256 MiB per file, 1 GiB per release;
  30 seconds for small requests, 30 minutes per file, and a download that stops for 60 seconds is
  given up.
- The request carries a fixed `User-Agent: AgentWarden-Updater` and nothing else of its own.

### What is refused

The signature is checked before the manifest is read. Then every rule below must hold. A refusal
is recorded as `update.refused` (high severity) with a code, once per release and reason.

| Code | Meaning |
|---|---|
| `unsigned` | There is no signature. |
| `bad_signature` | The signature does not fit a built-in publisher key (also: the manifest was changed after signing). |
| `bad_manifest` | The manifest is not valid, lists a file twice, or does not contain `wardend.exe`. |
| `wrong_product` | The manifest is for another program. |
| `path_not_allowed` | A file is not on the fixed list of program files (this also stops `..\` and absolute paths). |
| `too_large` | The manifest, a file or the whole release is larger than the limits. |
| `mixed_version` | The release's tag and its manifest name different versions. |
| `older_version` | The release is older than the installed version. |
| `redirect_refused` | A download was sent to a server that is not GitHub. |
| `missing_file` | A listed file is not in the release. |
| `size_mismatch` | A file is shorter or longer than the signed size (truncated, padded, or another file). |
| `hash_mismatch` | A file has the right size but is not the file the publisher signed. |

The same version as the installed one is simply "up to date". A release whose `min_version` is
newer than the installed version is not installed; the card says to run setup again.

The fixed list of program files: `wardend.exe`, `warden-analyzer.exe`, `warden-bridge.exe`,
`warden-mcp.exe`, `warden-guard.exe`, `warden-tray.exe`, `agent/agent.mjs`, `agent/lab-probe.js`.

### Installing

Everything happens inside the install folder, in `update\`:

```
update\staging\<version>\   downloaded files, checked against the signed list
update\previous\<version>\  the version that was replaced (one is kept)
update\journal.json         what a switch is doing, written before every step
update\update.log           what the updater did, in plain lines
```

1. **Download** each file to `staging`, stopping at the signed size and comparing the SHA-256.
   A cut connection is an error to retry, not a refusal: the next try is 15 minutes later, then
   twice as long after every further failure in a row (up to a day), or at once when you click.
   Every try starts the file from the beginning.
2. **Wait** until nothing is running (see "How to use it"). The mode is looked at again after the
   download: a change to **Ask me first** or **Off** in the meantime is respected.
3. **Switch.** The journal is written first. Each file is checked once more, then replaced. The
   old file gets a second name in `previous`, and the new file is renamed over the installed one.
   That rename is atomic, so the file at each path (for example the hook program that AI tools
   start at any time) is always a complete file, old or new, and is never missing. `wardend.exe`
   is switched last. A file that another program (antivirus, a backup) holds for a moment is
   tried again for 2 seconds before the switch gives up and puts the old files back. If it cannot
   put every file back either, the journal stays, the card says so, and the next start finishes
   the job. No new update starts while a journal is there.
4. **Restart.** The daemon starts a helper (`wardend.exe --finish-update <install folder>`, run
   from the old copy in `previous`) and exits. The helper waits for the old daemon to end, then
   starts the new one with the same arguments (without `--open`, so no browser window opens),
   hidden. The new daemon keeps the dashboard's sign-in from before the restart, so an open page
   goes on working. Every other start makes a new one.
5. **Health check.** The helper asks the new daemon for `/api/status` and needs two answers that
   name the new version, within 3 minutes (a first start can be slow). A daemon that stops
   instead of starting is noticed after 10 seconds.
6. **Roll back** if that fails: the helper stops the daemon it started, puts the old files back
   (`wardend.exe` first), starts the old version, and the card and the audit log say what
   happened. The old version is started as soon as `wardend.exe` is back, even if another file is
   still stuck; the daemon then finishes putting the rest back.

Two rules keep the helper and the journal from being turned against you:

- The helper only works when it runs from `update\previous\<version>\` inside the folder it is
  given. Started from anywhere else, or with no folder, it ends with exit code 2 before it reads
  or writes anything. So the installed program cannot be pointed at another folder that holds a
  made-up journal.
- A journal is used only if it names two plain versions and only files from the fixed list of
  program files, with SHA-256 checksums. Anything else is set aside as `journal.bad` and ignored,
  so nothing in a journal can point outside the install folder.

The daemon and the helper remember each other by process id **and** start time, because Windows
hands a process id out again quickly: another program that got the same id is not taken for them.

If the PC loses power or a process is stopped at any step, the journal says how far the switch
got. The daemon that starts next reads it. An old daemon undoes a half-done switch. A new daemon
finishes it. A new daemon whose helper is gone confirms itself after 15 seconds. An old daemon
that finds a half-done rollback finishes it.

### API and events

| Call | What it does |
|---|---|
| `GET /api/update` | `{mode, current, latest, state, checked, notes_url, error, waiting_for}` plus `message` (the one sentence), `refused` (`{version, code, reason, at}` or null), `can_install` (whether `POST /api/update/install` has something to do) and `test_source`. |
| `PUT /api/update/config` | `{mode}`: `auto`, `notify` or `off`. |
| `POST /api/update/check` | Look now. |
| `POST /api/update/install` | Download and install the available version (also after a failure). |

`state` is one of `up_to_date`, `available`, `downloading`, `ready`, `installing`, `failed`, `off`,
`unsupported`. The three changing calls need the dashboard's own session; the analyzer's token is
refused.

Events (category `update`): `update.checked`, `update.available`, `update.verified`,
`update.refused` (high severity), `update.installed`, `update.rolled_back`, `update.failed`
(the switch itself failed; `undone` says whether every file is back), `update.held_back` (a
checked update has waited longer than a day; once per wait), and `update.config` when the mode is
changed. A refusal is recorded once for as long as the same bad release stays; when it was gone
and comes back, it is recorded again.

The dashboard part is `crates/wardend/static/ui-update.js`. It adds `AW.update.card()` and shows
the card on the Settings page.

### The signature

Ed25519 with the `ed25519-dalek` crate (version 2, strict verification). It is the one new
dependency: a widely used and audited implementation, and Windows 10 has no Ed25519 of its own.

## Testing

Tests never use GitHub, the real install folder or the registry.

- Unit tests: `cargo test -p wardend update::` and `cargo test -p warden-core hz_update`.
- The card: `node tests/update-card-check.mjs` runs the card's code against a stand-in for the
  dashboard (no browser) and checks the badge, the buttons and the notes for each state.
- End to end: `tests/update-e2e.mjs` runs a real daemon as a simulated installed copy in a
  scratch folder (`WARDEN_HOME` points there) against `tests/mock-release-server.mjs`, a local
  server that answers like GitHub's release addresses and can serve broken releases on request.
  It covers every refusal, a full update (with the dashboard's sign-in kept), rollback, a kill
  of the daemon or the helper in the middle of every step, what the card says when the server is
  down or a release has no file list, a mode change during the download, the automatic look and
  the three modes without a click, a rollback with a file that stays stuck, misuse of the helper,
  and `Release.ps1`.

```
node tests/update-e2e.mjs <old dir> <old version> <new dir> <new version> <scratch dir> [port] [scenario,...]
```

The test needs real builds of two versions. For the second one, copy the source to a scratch
folder (`git archive HEAD | tar -x -C <folder>`), change `version` under `[workspace.package]` in
its `Cargo.toml`, and build it there. Put each version's `wardend.exe`, `warden-analyzer.exe`,
`warden-bridge.exe` and `warden-mcp.exe` into one folder (`strip` makes debug builds much smaller).

### Test-only switches

These exist for the test above and do nothing in a normal copy. They work only when the file
`<data>\update-test-mode` exists, and the Updates card then shows a "Test mode" warning.

| Environment variable | Effect |
|---|---|
| `WARDEN_UPDATE_TEST_SOURCE` | Fetch from this address instead of GitHub. Only `http://127.0.0.1:<port>` or `localhost` is accepted. |
| `WARDEN_UPDATE_TEST_KEY` | The publisher key to trust (hex), instead of the built-in list. |
| `WARDEN_UPDATE_TEST_PAUSE` | Stop at a named step until the test deletes `update\paused-<step>`. |

## Honest limits

- **No publisher key is built in yet.** The project owner has to run `Release.ps1 -NewKey` and add
  the public key. Until then every installed copy says it cannot update itself.
- **The signature proves who published a release, not that the release is good.** Whoever has the
  private key can publish anything. Keep the key file and your Windows account safe.
- **The private key is protected by your Windows account, and by nothing else.** Every program
  that runs as you on that PC can ask Windows to open the key file. Do not run AI agents or
  untrusted programs on the account that signs releases.
- **"The guarded AI tools are quiet" is read from the audit log** (the newest `guard` record). It
  is as good as Guard mode's records are, and an AI tool that is open but has asked nothing for
  5 minutes counts as quiet. This wait was tested with made-up records, not with an AI tool at work.
- **The day after which a waiting update is recorded** counts from when it was checked in this
  run of the daemon. A restart starts it again.
- **A download never continues where it stopped.** On a line that is too slow for a file, it
  starts over, less and less often.
- **A release without a file list** is reported on the card as "cannot be installed
  automatically", not as a refused release, so it raises no alarm. How GitHub answers in exactly that case was only tested with the local stand-in.
- **The check for "nothing is running" and the switch are not one step.** A sandbox that is
  started in the instant between them is stopped by the restart.
- **During the restart (a few seconds) the daemon does not answer.** The hook program is there
  the whole time, but its question to the daemon fails, and it then does what its "when
  AgentWarden is off" setting says.
- **The health check is simple:** the new daemon answers `/api/status` twice with the right
  version. A version that starts and breaks later is not rolled back. A new version that needs
  longer than 3 minutes to answer is taken out again.
- **The dashboard's sign-in is kept across an update restart**, so it is not renewed at that one
  restart. It lives in `<data>\secrets\api.token`, as before.
- **Two cases need a person.** If the helper is stopped before it has put `wardend.exe` back and
  the new program cannot run at all, nothing starts by itself; run `Setup.ps1` again (the old
  programs are in `update\previous`). And the helper can only stop a daemon it started itself: if
  something else (for example the tray) starts the new daemon first and it hangs, the helper
  cannot stop it. It still puts the old files back, but the old version can only start once
  that program has ended.
- **Only the files on the fixed list are updated.** `agent\package.json` and `node_modules` are
  not. A release that needs a new program file or new Node packages needs a new setup run, and
  `min_version` is the way to say so.
- **The newest release only.** GitHub's "latest" release is what is offered. There is no channel
  for test versions and no way to pick a version.
- **If the key is lost or stolen** there is no remote way to replace it: a new key reaches
  installed copies only through an update signed with the old one.
- **Someone who can already change files as you** (write to the data folder and set the daemon's
  environment) can turn on the test switches and feed the daemon a release from this PC. That
  person could also replace the program files directly, so this gives them nothing new.
- **The Updates card was tested without a browser** (its logic against a stand-in for the
  dashboard), so its look on the Settings page has not been checked by eye.
