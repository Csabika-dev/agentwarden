# Network view

The **Connections** page shows what each agent contacted on the network, in one place: agents in a
sandbox and the AI tools you use outside one. It also makes AgentWarden ask you before a protected
AI tool contacts an address it has no everyday reason to contact.

Two very different levels are shown side by side, and the page says which is which:

| | Agent in a sandbox | AI tool outside a sandbox |
|---|---|---|
| Label on the page | **Enforced: sandbox** | **Seen only: runs outside a sandbox** |
| How AgentWarden knows | Every connection goes through AgentWarden's proxy. There is no other way out. | AgentWarden reads this computer's list of open connections every few seconds. |
| Can AgentWarden refuse a connection? | Yes, and the refusals are listed with the reason. | No. A connection is seen after it exists. Nothing is filtered or stopped. |
| Is the list complete? | Yes. | No. A connection that opens and closes between two looks is missed. |
| Site names | Known (the agent asks the proxy by name). | Only an address and a port. A name is known only when the tool named the site before acting. |

## How to use it

Open **Connections** in the sidebar.

- **A sandbox's card** lists each site with the number of connections AgentWarden carried, the
  number it refused, and why it last refused.
- **An AI tool's card** has two lists:
  - *Connections seen*: address, port, the program that connected (the tool itself or a program it
    started, such as `git.exe` or `curl.exe`), how often, and a note when the address stands out.
  - *Sites it said it would contact*: the sites the tool named before a web call or in a command.
    This is the only point where AgentWarden can step in for such a tool, and the list shows where
    it wanted your yes first.
- The line at the top says whether AgentWarden is watching, when it last looked, and how many other
  open connections come from programs that are not under a known AI tool (those are counted, never
  listed).

There is nothing to switch on and nothing to configure. Nothing on this page stops a program; the
emergency stop is on the Protection page.

### When AgentWarden asks you first

Before a protected AI tool (Guard mode) makes a web call, runs a command or calls a connected tool
(MCP), AgentWarden reads the addresses in it and asks when one of them is:

| Address | Example | Asks in |
|---|---|---|
| The cloud metadata address. It hands out the keys of a cloud account. | `169.254.169.254`, `metadata.google.internal` | every profile |
| A link-local address: it only exists on your own cable or Wi-Fi. | `169.254.7.7`, `fe80::1` | every profile |
| An address written so that programs read it differently, which is a common way to hide where a request goes. | `http://999.1.1.1/`, a host with a hidden `@` or `/` | every profile |
| AgentWarden's own port on this computer. | `http://127.0.0.1:7878/api/...` | every profile |
| A device on your home or company network. | `192.168.1.1`, `10.0.0.5` | the **strict** profile only |

Private addresses do not ask in the casual and developer profiles: routers, company servers,
Docker and WSL would make AgentWarden nag all day. In strict, an address on your trusted sites list
does not ask either. Trusting never quiets a metadata or link-local address.

The address is recognised however it is written. All of these are `169.254.169.254`, and all of them
ask: `2852039166`, `0xA9FEA9FE`, `0251.0376.0251.0376`, `169.254.43518`, `[::ffff:a9fe:a9fe]`,
`169.254.169.254.nip.io`, `github.com@169.254.169.254`, `%31%36%39.254.169.254`. The question shows
the usual spelling next to the one that was used.

It is one question per action. This check hands its reason to Guard mode, which puts every reason
into a single question. A yes covers that address for the rest of the session.
**This check can only make an answer stricter.** The strongest thing it says is "ask". It never
allows something the fixed rules would ask about or block, and it never blocks by itself.

Your own computer stays quiet: `localhost:3000` and friends never ask.

## How it works

| Piece | File |
|---|---|
| Reading addresses, deciding, attributing a connection to a tool, the capped list (no I/O) | `crates/warden-core/src/netwatch.rs` |
| Windows' connection table and process list | `crates/warden-platform/src/netstat.rs` |
| The watcher, the adviser, the list on disk, the routes | `crates/wardend/src/netwatch.rs` |
| Sentences for the audit records | `crates/warden-core/src/hz_netwatch.rs` |
| The page | `crates/wardend/static/ui-netwatch.js` |

**Sandboxes.** The proxy already records every connection and refusal of a sandbox in the audit
log. A background job (`follow::spawn`) folds the `network.connect`, `network.http` and
`network.blocked` records into the list, once each, also across restarts. Sandboxes of the security
test lab are left out.

**AI tools outside a sandbox.** Every 3 seconds the watcher takes one look: Windows' TCP table with
the owning process of each connection, and the list of running programs with the program that
started each. For every open connection to another computer it walks from the connecting program up
through the programs that started it. If one of them is a known AI tool, the connection is listed
under that tool. Otherwise it is "not attributed": counted, not listed. If a look takes longer than
250 ms three times in a row (a PC with thousands of connections, or a very busy one), the watcher
looks every 15 seconds instead and goes back when looking is quick again.

A tool is recognised by the file name of its program: `claude.exe`, `codex.exe`, `gemini.exe`,
`antigravity.exe`, `cursor.exe`, `cursor-agent.exe`, `grok.exe`, `copilot.exe`. The list is built
from the tools' documentation and usual install names; only `claude.exe` was checked on a real
install.

A step up the process tree is only taken when the parent provably started before the child. Windows
keeps a parent's process number after that program has ended and may hand the number to a new,
unrelated program; without this check that program would look like the parent.

AgentWarden's own programs (the hook program, the MCP gateway) talk to the daemon all the time and
are not listed. They are recognised by their full path, not their name.

**Before an action.** The adviser (`crate::advise`) runs while the AI tool waits, so it uses memory
only: no disk, no network, no DNS lookup. It works on the text of the web address or command.

**What is stored.** `<data>\netwatch\connections.json`, read with `follow::load` (a damaged file is
set aside and reported, never fatal) and written with `follow::save` at most every 30 seconds.

- At most 50 agents and 200 entries per agent (about 3 MB at the very most). When full, the entry
  that was not seen for longest goes first, and the card says how many were dropped.
- Nothing older than 30 days.
- Per entry: address or site name, port, program file name, counts, first and last time, the flag.
  No command lines, no page contents, no data. Host names are kept only when they are plain host
  names. In a program's file name everything but letters, digits, dot, dash and underscore becomes an
  underscore, and it is cut at 60 characters, so a file name cannot carry a sentence into a record.
- Up to 30 seconds of new entries can be lost when the daemon stops.

**What goes into the audit log.** Only a flagged connection of an AI tool outside a sandbox:
`netwatch.flagged` (category `netwatch`), with `tool_id`, `tool`, `program`, `pid`, `ip`, `port` and
`flag` (`metadata`, `link_local` or `own_port`). The same tool, program, address and port is
recorded at most once a day, and at most 20 records are written per hour; the rest are counted
(`GET /api/network/status`) and still shown on the page. Severity: medium for the metadata address
and AgentWarden's own port, low for link-local. The sentence always says that this was seen
afterwards and not stopped. A connection to a device on your home or company network is everyday
(routers, Docker, WSL): it gets a note on the page and no audit record. Questions asked before an
action are Guard mode's records, not this part's.

### Routes (read-only, behind the dashboard's sign-in)

`GET /api/network/agents`

```
{ "watching": true, "last_look": rfc3339, "why_not": null | "plain reason", "not_attributed": 12,
  "agents": [ { "kind": "sandbox" | "tool", "id": sandbox id | integration id, "name": "Claude",
      "level": "enforced" | "observed", "gone": false, "last": rfc3339, "dropped": 0,
      "totals": { "connections": 9, "refused": 1, "asked": 2, "flagged": 1 },
      "hosts": [ { "seen": "proxy" | "watched" | "announced", "host": "github.com" | null,
          "ip": "140.82.112.3" | null, "port": 443 | null, "program": "git.exe" | null,
          "count": 3, "refused": 0, "asked": 0, "flag": null | "metadata" | "link_local" |
          "local_device" | "own_port" | "odd_address", "reason": null | "why the proxy refused",
          "first": rfc3339, "last": rfc3339, "reported": null | rfc3339 } ] } ] }
```

Newest first. `asked` counts how often this check wanted a yes before the tool went ahead (whether
you were shown a question then, or had already said yes in that session, is Guard mode's part).

`GET /api/network/status`: whether the watcher runs, `mode` (`normal` or `low`), how long a look
takes, how many connections were attributed and not attributed, errors, how many audit records were
written and held back, and the size and limits of the list.

There is no route that changes anything, so there is nothing an AI tool, the hook program or the
security analyst could change here.

## What Windows shows an ordinary user

Checked against Microsoft's documentation on 2026-12-20, and proven by tests on this PC as an
ordinary user (medium integrity, not administrator):

| Fact | Documentation | Test |
|---|---|---|
| `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_ALL` returns every TCP connection with the process id that owns it, for IPv4 and IPv6. | Lists "TCP endpoints available to the application"; names no privilege. That another program's connections are included is not written there. | Proven: a helper process's connection appears with the helper's process id. |
| Ports are in network byte order; an IPv4 address is stored like `in_addr`. | Stated. | Proven: the port read back equals the port the test listened on. |
| The process list (Toolhelp) gives every program's file name and the process that created it. | Stated ("all processes in the system"). | Proven: the helper is listed under its file name with the test as its parent. |
| A parent's number is not cleared when the parent ends. | Not stated either way. | Handled: a step up needs the parent to be older than the child. |
| A program's start time needs `PROCESS_QUERY_LIMITED_INFORMATION`, which Windows grants or refuses by the program's own access list. | Stated. | Proven for programs of the same user. |

What an ordinary user **cannot** see, and so this page cannot show:

- **How much data was sent.** Per-connection counters must be switched on first, and Microsoft
  documents that as administrators only. The page shows no byte counts instead of a zero.
- **UDP, QUIC and DNS.** The UDP table has no remote address. Many sites use QUIC (UDP port 443).
- **Which site an address belongs to.** No DNS cache is read and no lookups are made.
- **Details of programs it may not open**: programs of other users, system services and elevated
  programs. Their connections and process numbers are in the table, but their start time is not
  readable, so a chain through such a program is not followed and the connection is "not attributed".
- **Anything inside an encrypted connection.**

## Honest limits

- Outside a sandbox nothing is filtered: no driver, no firewall rule, no administrator rights. By
  the time a connection is seen, data may already have left.
- Connections shorter than the gap between two looks (3 seconds, 15 in low mode) are missed.
- Attribution is by file name and process tree:
  - A tool that runs inside another program is not recognised: a script run by `node.exe` (Gemini
    CLI, npm installs of other tools), Copilot inside VS Code, any extension in an editor.
  - `claude.exe` is both Claude Code and the Claude desktop app; both appear as "Claude".
  - A program started through a service, a scheduled task, Docker, WSL, or an already running
    browser is not under the tool in the process tree.
  - A program whose starter has already ended cannot be traced back to the tool.
  - Any program named like a tool is listed as that tool. That only adds to the list.
- The check before an action reads text. A name that a DNS server answers with a private or
  metadata address passes the check; only the watcher can notice the connection afterwards, by its
  address. A URL that is computed or encoded inside a script is not seen (that is Guard mode's
  "disguised" category).
- Guard mode is cooperative: a program running as you can skip the hook. This check then never runs.
- Asking about private addresses depends on Guard mode's settings file (`<data>\guard.json`). If it
  cannot be read, the defaults apply: metadata and link-local addresses still ask, private ones
  do not.
- AgentWarden's own port is known from the ports the daemon itself listens on, a few seconds after
  it starts.
- Not built this round (cut by the brief): byte counts, site names from the DNS cache, analyzer
  rules for network behaviour, stopping a program from this page, a block list for Guard mode,
  trusted address ranges.

## For the integrator

- Guard core calls nothing here directly. The adviser is registered in `netwatch::start` under the
  name `netwatch`; its keys are `net:<address>`.
- The watcher needs no process id from the hook program. It attributes by program file name, so a
  process id claimed in a hook message is never trusted.
- Tests: `cargo test -p warden-core netwatch`, `cargo test -p warden-platform netstat`,
  `cargo test -p wardend netwatch`. The last one starts two hidden helper processes (copies of the
  test program named `claude.exe` and `aw-helper.exe` in the test's temporary folder), lets them
  connect to a listener on 127.0.0.1 and stops them through their own handles.
