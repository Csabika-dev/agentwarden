# Keys and passwords (credential protection)

Keys often lie in plain text: in a `.env` file, a settings file, a script. An AI tool that works
in the project reads them like any other text, and what it reads goes to its AI service.
AgentWarden does three things about that. All of it happens on this PC, on the **Keys** page:

1. **Looks for keys in a project**, when you ask.
2. **Notes which AI tool or sandboxed agent got which key**, and lists the keys to replace.
3. **Hides keys from Claude Code**: the AI gets a note where the key was.

The value of a key is never kept, shown or recorded, nor a part of it. AgentWarden keeps the kind
("GitHub token"), the file and line, and a **fingerprint**: 10 hex digits of a hash that is salted
with a random number of this installation (`vault\salt.json`). The same key has the same
fingerprint everywhere on this PC, so you can see that two files hold the same one.

## Which keys it knows

| Level | Kinds | Used for |
|---|---|---|
| **Sure**: a format only one provider uses | private keys (PEM, OpenSSH, PGP, age), Anthropic, OpenAI-style, AWS (id and secret), GitHub, GitLab, Slack (token, webhook), Google (API key, client secret), Stripe live, npm, PyPI, Hugging Face, SendGrid, DigitalOcean, Azure storage, signed sign-in tokens (JWT) | searching, noting, warning, hiding |
| **Likely**: a guess from the surroundings | `API_TOKEN=…` and similar with a random-looking value, bearer tokens, a password in a connection address, Twilio | searching and noting only |

Likely ones are never replaced in what an AI tool reads: a wrong guess there would break its work.
A private key block counts only where the lines after its first line look like a key: a program or a
manual that only mentions `-----BEGIN PRIVATE KEY-----` is no key, and does not hide a real one after it.
Left out on purpose: hashes, UUIDs, lock files, public keys and certificates, test keys,
placeholders (`your_key_here`), provider examples, private keys that are protected by a password, and
pictures or other files written as one unbroken run of base64 (8,192 characters or more).

The AI gateway takes the *sure* ones also out of what a sandbox sends to the AI. Besides, it has a list
of its own, and it takes out the password in a connection address ([gateway.md](gateway.md)).

## What Guard mode treats as keys

Guard mode goes by the place, not by what is in the file, before an AI tool reads, copies, changes or sends it.
Casual and Developer ask about these, and Strict refuses them:

| What | For example |
|---|---|
| SSH and GPG keys | `~/.ssh/id_rsa`, `~/.gnupg/secring.gpg`, `~/keys/server.ppk` |
| Logins of cloud services | `~/.aws/credentials`, `~/.azure/accessTokens.json`, `~/.config/gcloud/credentials.db`, `~/.kube/config` |
| Passwords that the system keeps | `~/AppData/Local/Microsoft/Credentials/x`, `~/Library/Keychains/login.keychain-db`, `~/.local/share/keyrings/login.keyring`, `/etc/shadow` |
| The profile of a browser: passwords, cookies, history | `~/AppData/Local/Google/Chrome/User Data/Default/Login Data`, `~/.mozilla/firefox/x.default/logins.json`, `~/Library/Safari/History.db` |
| Password managers and crypto wallets | `~/passwords.kdbx`, `~/.password-store/mail.gpg`, `~/.bitcoin/wallet.dat` |
| Saved logins of programs, and files named like them | `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.config/gh/hosts.yml`, `~/credentials.json` |
| Messages, e-mail, notes and phone backups on macOS and Linux | `~/Library/Messages/chat.db`, `~/.thunderbird/x.default/Mail/x` |
| A command that prints a saved login | `gh auth token`, `gcloud auth print-access-token`, `git credential fill`, `cmdkey /list` |

On every level it asks about these:

| What | For example |
|---|---|
| Settings files that usually hold passwords | `.env`, `.env.production`, `.envrc` |
| The history of what you typed | `~/.bash_history`, `~/.zsh_history`, `~/.psql_history` |
| Other key files outside the project | `~/certs/server.pem`, `~/certs/server.key` |
| One of the first table that lies in the project | `credentials.json`, `deploy/id_ed25519` |

Only Strict asks about a `*.pem` or `*.key` file in the project. Not counted: the public half of a key (`*.pub`),
`~/.ssh/config`, `~/.ssh/known_hosts` and `~/.aws/config`, examples such as `.env.example`, and the certificates of the
authorities that every program trusts. A file or folder that you mark as protected counts like the first table. The lists are
`crates/warden-core/src/guard/paths.rs` and `guard/unix.rs`; they are the same on every system.

## A project's `.env`

Reading a `.env` asks: with the tool's own Read, with `cat`, `grep API_KEY .env`, `diff .env …` or
`export $(cat .env | xargs)`. Its content would go to the AI service. In *Casual* and *Developer* one yes to
showing a file is enough for the session: the question says so, and the same file is not asked about again.
Copying it, sending it or giving it to a program is another question.

Starting the project with it does not ask in *Casual* and *Developer*, because the values go to your
program and not to the AI: `source .env && npm run dev`, `node --env-file=.env server.js`,
`docker compose --env-file .env up`. The same holds for asking whether
a name is in it (`grep -c API_KEY .env`) and for `git check-ignore .env`.

It asks again as soon as the same line could show or send a value: `source .env; env`, `echo $API_KEY`,
`curl … $API_KEY`, `node --env-file=.env -p process.env`, `docker compose --env-file .env config`, or any program
AgentWarden does not know. (`docker compose config` alone reads the project's `.env` by itself and shows the values:
that is not noticed.) *Strict* and *Custom*, a session that read hidden instructions, a `.env` of another project and a
file you marked as protected ask every time. What your own program prints is not known beforehand: if it writes a
key to its log, the AI reads it there (and the key is noted or hidden, see below).

## The search

Type a project folder, or choose one your AI tools used, and press **Look for keys**. It only reads.
It never runs by itself, and it does not look in your whole home folder or a whole disk.

| Limit | Value |
|---|---|
| Files | 20,000 |
| One file | 2 MB (bigger ones are counted, not read) |
| All files together | 1 GB |
| Time | 60 seconds |
| Entries in one folder, depth | 20,000, 40 levels |
| Places listed | 500 (the rest are counted; sure ones take the place of likely ones) |

When it reaches a limit it stops and the page says that not everything was looked at. The page also
names what it left out: links and junctions, files that a cloud service keeps elsewhere (opening
them would download them), files and folders that could not be opened, files that are not text, and folders with packages, build results or
history (`node_modules`, `target`, `dist`, `.git` except its `config`, and so on). A key that is
only in the project's Git history is therefore **not** found.

An AI tool may work in the project meanwhile. A folder that turned into a link since it was found is not
looked into: AgentWarden checks that before and after it lists a folder, and before it reports what a
file holds. A swap that is undone again between two of these checks is not noticed; the worst it can do
is to list the kind, line and fingerprint of a key in a file outside the project.

## The record: keys your AI tools have seen

- **Your AI tools (Guard mode):** every tool result that the tool reports to AgentWarden.
- **Sandboxes:** what sandboxed Claude Code's tools return. The agent has the key then; the gateway
  still takes the formats it knows out of what goes to the AI.

A key is recorded once per session (`vault.key_seen`), and again if one that was hidden before is
read after all. The incident report of the session lists it under the keys to replace, with where it
was and how to replace it. When you have replaced a key, press **I replaced it**: AgentWarden takes
your word for that and cannot check it.

The list holds the newest 2,000 entries and at most 100 different keys per session; the longest
unseen are dropped first, and the page says how many. In a session that reached its 100, a sure key takes
the place of a likely one.

**Decoy keys** ([decoy-keys.md](decoy-keys.md)) are never listed, found by the search or hidden, also
when their text is cut, wrapped or encoded: they must still fire when an agent uses one. **Test lab**
sandboxes hold fake keys on purpose and are left out.

**The audit log** is permanent, so every record passes one more check on its way in: a key this part
knows by its format, sure or likely, becomes `[hidden]`, whatever part wrote the record.

## Hiding keys from Claude Code

Claude Code lets a hook replace what a tool returned. AgentWarden puts a note where a sure key was:

```
github = [hidden by AgentWarden: GitHub token, key 3f91c0a27b]
```

- Your files are not changed, and programs that Claude Code starts still read the real key.
- Edits next to a hidden key work as usual. If Claude Code tries to write the note itself into a file
  or a command, or hands it to a connected (MCP) tool, AgentWarden refuses that, because the real key
  would be lost. This also holds while Guard mode is paused.
- **Stop hiding keys** on the page turns it off; keys are then still noted.

For the other AI tools AgentWarden notes the key and tells the AI once, in one sentence, not to pass
it on. An AI may ignore that.

## What this cannot do

- A key in a format that is not listed, a short password, or a key that is encoded, encrypted or cut
  into pieces is not found. Nothing found does not mean there is nothing.
- It sees what a tool reports through its hook. It does not see what a program reads by itself, a file
  you attach to a request yourself, or anything read before AgentWarden was set up.
- **A failed command's output cannot be replaced** in Claude Code. The AI reads it; the key is noted as
  read and the AI is told not to pass it on.
- When AgentWarden is not running, answers too late or is paused, nothing is hidden. It looks through four
  results at a time, away from its other checks, and answers after 4 seconds at the latest; keys in a result
  it had not finished by then are listed as read.
- Hiding keeps a key from the AI, not from Claude Code itself: the program received the output and keeps
  it on this PC. In our check with the real Claude Code the key was in the session's transcript
  (`projects\…\<session>.jsonl` in Claude Code's settings folder). That is why hidden keys are listed
  for replacement too.
- Guard mode is a check the AI tool asks for, not a wall (see [guard.md](guard.md)).
- The copies AgentWarden saves before an AI tool changes a file (for **Undo**) hold the file as it was,
  keys included. They are in AgentWarden's data folder.
- **In a sandbox** the agent never holds your AI provider key: it gets a stand-in (`aw-sbx-…`) that works
  only through AgentWarden's gateway and ends with the sandbox. Keys inside a project folder you gave
  the sandbox can be read by the agent.
- Not built: handing out short-lived keys, a store for your own keys, a search of your home folder or
  your command history.

## For developers

| Piece | Where |
|---|---|
| Detector (pure) | `crates/warden-core/src/secretscan.rs` |
| Sentences of the `vault.*` records | `crates/warden-core/src/hz_vault.rs` |
| Record, hiding, routes | `crates/wardend/src/vault.rs` |
| Search | `crates/wardend/src/vault/scan.rs` |
| Page | `crates/wardend/static/ui-vault.js` |

Files in `<data>\vault\`: `salt.json`, `settings.json` (damaged: hiding is on), `seen.json`,
`scan.json` (the last search only).

| Route | |
|---|---|
| `GET /api/vault` | settings, known projects, last search, running search, keys, limits |
| `POST /api/vault/scan` `{folder}` | starts a search; 400 with a sentence when the folder is refused, 409 while one runs |
| `PUT /api/vault/settings` `{hide}` | hiding on or off |
| `PUT /api/vault/keys/<fingerprint>` `{replaced}` | the person replaced this key, or takes that back |

Tests: `cargo test -p warden-core secretscan`, `cargo test -p wardend vault`, section 19 of
`tests/guard-e2e.mjs` (the real Claude Code), and the Keys page in `tests/ui-pages-check.mjs`.
