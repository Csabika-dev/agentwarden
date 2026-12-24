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
| Is the list complete? | Nothing gets past the proxy. The list holds the newest 200 sites of each sandbox, from the time AgentWarden has been recording. | No. A connection that opens and closes between two looks is missed, and most quick requests are that short. An empty list does not mean nothing happened. |
| Site names | Known (the agent asks the proxy by name). | A connection is only an address and a port. On Windows the page adds the site this PC had looked up for the address, where AgentWarden can tell: a hint, because other sites can share it ([more](#which-site-an-address-belongs-to)). |

For an AI tool outside a sandbox, **the protection is the question before the action** (below). The
list of connections is a second look afterwards.

## How to use it

Open **Connections** in the sidebar.

- **A sandbox's card** lists each site with the number of connections AgentWarden carried, the
  number it refused, and under the site's name why it last refused.
- **An AI tool's card** has two lists:
  - *Connections seen*: the site where AgentWarden can tell it, then the address, the port and the
    program that connected (the tool itself or a program it started, such as `git.exe` or
    `curl.exe`), and how often. The first eight are shown, and always every address that stands out,
    with a note that says why; **Show all** lists the rest. When
    nothing had answered the connection request yet, it says "a try only" instead of calling it a
    connection.
  - *Sites it named before acting*: the sites the tool named in a web call or in a command. This is
    the only point where AgentWarden can step in for such a tool, and the list shows which sites
    it flagged before the tool acted, and how often (*Flagged before it acted*). That count is
    not how often you were asked: Guard mode's rules decide what happens next, and a pause,
    lockdown, the second opinion or an earlier yes can decide without a question.
- The first lines say whether AgentWarden is watching, how often it looks, when it last looked,
  and how many other open connections come from programs that are not under a known AI tool (those
  are counted, never listed). They turn into a warning and say why when something is wrong: part of
  the connection list could not be read, the watcher has not come back from a look, the list could
  not be saved, or Guard mode's settings could not be read.

There is nothing to switch on and nothing to configure. Nothing on this page stops a program; the
emergency stop is on the Protection page.

### Which site an address belongs to

`140.82.112.3:443` tells nobody anything, so a connection of an AI tool outside a sandbox starts with
the site where AgentWarden can tell it. The address and the program stand beside it.

| The row starts with | What it means |
|---|---|
| `github.com` | This PC had looked that name up and got this address for it. |
| `github.com` and 2 other names | Two of the other names AgentWarden asks about led to the same address. |
| Anthropic (Claude's own service) | The address is in a range Anthropic publishes as its own. Windows has no names for the connections Claude itself makes, so here the address says it. |
| `52.10.20.30:443` | AgentWarden does not know this address. That alone is no warning: it only means that none of the names it asks about led there. |

**The name is a hint, not proof.** Many sites share one address, and whoever runs a site's DNS server can
make its name lead anywhere. So a name changes nothing else: no question, no warning, no trust score, no
trusted site, and no activity record mentions it. A name on the rules' list of sites often used to pass
data to strangers (`pastebin.com` and the like) gets those words below it, again only to inform.

**AgentWarden never reads which sites you visited.** Windows remembers in one place what every program
looked up, the browser too. AgentWarden does not list it. It asks Windows about one name at a time, and
only about names it has a reason to know:

1. the sites this AI tool named before acting (its newest 40);
2. your trusted sites;
3. a short built-in list: the services of the AI tools it knows, GitHub, GitLab, Bitbucket, npm, PyPI,
   crates.io, Docker Hub, Hugging Face, a few model services, and the sites often used to pass data to
   strangers.

An answer counts only when it holds an address this AI tool just connected to. Whatever else it says is
dropped at once: it is not shown, saved, logged or counted. Nothing is looked up and nothing is sent.

When several names lead to an address, a site the tool named itself comes first, then your trusted
sites, then the order of the built-in list. **A name that was found stays**, also when Windows has
forgotten it or knows another one later: it was read moments after the connection was made, and a later
name is as likely to come from another program. Another name only raises the "other names". The one
exception is a site the tool names itself and that leads there.

### When AgentWarden asks you first

Before a protected AI tool (Guard mode) makes a web call, runs a command or calls a connected tool
(MCP), AgentWarden reads the addresses in it and asks when one of them is:

| Address | Example | Asks in |
|---|---|---|
| The cloud metadata address. It hands out the keys of a cloud account. | `169.254.169.254`, `metadata.google.internal` | every profile |
| A link-local address: it only exists on your own cable or Wi-Fi. | `169.254.7.7`, `fe80::1` | every profile |
| An address written so that programs read it differently, which is a common way to hide where a request goes. | `http://999.1.1.1/`, a host with a hidden `@` or `/`, a number with a curl range (`169.254.169.[250-255]`) | every profile |
| AgentWarden's dashboard on this computer. | `http://127.0.0.1:7878/api/...` | blocked in every profile |
| Another port that AgentWarden listens on. | the port of its proxy or its AI gateway | every profile |
| A device on your home or company network. | `192.168.1.1`, `10.0.0.5` | the **strict** profile only |

Private addresses do not ask in the casual and developer profiles: routers, company servers,
Docker and WSL would make AgentWarden nag all day. In strict, an address on your trusted sites list
does not ask either. Trusting never quiets a metadata or link-local address.

**The address is recognised in the spellings programs accept.** All of these are `169.254.169.254`,
and all of them ask:

- as one number or in other bases: `2852039166`, `0xA9FEA9FE`, `0251.0376.0251.0376`, `169.254.43518`;
- inside IPv6: `[::ffff:a9fe:a9fe]`, `::ffff:169.254.169.254`, also with a network card behind it
  (`fe80::1%11`);
- behind a user name or in a name that leads there: `github.com@169.254.169.254`,
  `169.254.169.254.nip.io`;
- with escapes, full-width characters or other dots, with or without `http://` in front:
  `%31%36%39.254.169.254`, `１６９.254.169.254`, `169。254。169。254`;
- as curl expands it: `{169.254.169.254}`;
- as a shell joins it before the program gets it: `169.254."169".254`, `169.254.169.2^54`.

The question shows the usual spelling next to the one that was used. The table test in
`crates/warden-core/src/netwatch.rs` holds more than 100 such spellings as web addresses and more
than 40 as they appear in a command, next to more than 60 ordinary addresses and dozens of
everyday commands that must stay quiet.

**What the question says.** For a web call: "This would contact the cloud metadata address
(169.254.169.254) …". For a command or a call to a connected tool: "This names …", because a
command can also just mention an address (`grep 169.254.169.254 docs/`, a commit message). It still
asks; it does not claim a contact that may not happen.

**What a yes covers.** It is one question per action: this check hands its reason to Guard mode,
which puts every reason into a single question. A yes covers **that address** for the rest of the
session, whatever the path or port. For a port of AgentWarden's, a yes covers **that one port**: the
question names the port, and another of them asks again. The dashboard's port is blocked, so no yes covers it.
**This check can only make an answer stricter.** The strongest thing it says is "ask". It never
allows something the fixed rules would ask about or block, and it never blocks by itself.

**What stays quiet.** Your own computer: `localhost:3000` and friends never ask. A port or host
held in a variable (`http://localhost:$PORT/`, `%PORT%`, `${HOST}`), git and database addresses
(`git+ssh://git@github.com:org/repo.git`), names of tests such as `db::add`, numbers in a name
(`build-10-2-3-4.ci.example.com` says nothing about where the name leads), and a number on its own
(`truncate -s 2852039166`), which is only read as an address when the command also runs a program
that connects (`curl`, `wget`, `ping`, `nc`, `ssh`, `Invoke-WebRequest` and the like).

## How it works

| Piece | File |
|---|---|
| Reading addresses, deciding, attributing a connection to a tool, the capped list, choosing a name (no I/O) | `crates/warden-core/src/netwatch.rs` |
| The names AgentWarden asks about, and the addresses Anthropic publishes | `crates/warden-core/src/known_sites.rs` |
| Windows' connection table and process list | `crates/warden-platform/src/netstat.rs` |
| Asking Windows whether it remembers a name | `crates/warden-platform/src/dnscache.rs` |
| The watcher, the adviser, the list on disk, the routes | `crates/wardend/src/netwatch.rs` |
| Sentences for the audit records | `crates/warden-core/src/hz_netwatch.rs` |
| The page | `crates/wardend/static/ui-netwatch.js` |

**Sandboxes.** The proxy already records the connections and refusals of a sandbox in the audit
log. A refused connection costs a program nothing, and neither does a name that leads nowhere, so it
can cause thousands in a second. The first
20 are recorded one by one. Those that follow become one record every ten seconds with their number
(`repeated`), and the list counts it as that many. If they went to different addresses, the record
names the last one (`other_addresses`), and the list counts the others without a name. Addresses that
stand out have records of their own, so a crowd of others cannot hide them. A background job (`follow::spawn`) hands the `network.connect`, `network.http` and
`network.blocked` records to the list. The list keeps the number of the newest record it holds, in
the same file. At start AgentWarden reads every newer record again from the audit log, so a crash or
a power cut between a record and the next save loses nothing and counts nothing twice. A site name
with unusual characters is counted without the name. Sandboxes of the security test lab are left
out.

**AI tools outside a sandbox.** Every 3 seconds the watcher takes one look: Windows' TCP table with
the owning process of each connection, and the list of running programs with the program that
started each. For every open connection to another computer it walks from the connecting program up
through the programs that started it. If one of them is a known AI tool, the connection is listed
under that tool. Otherwise it is "not attributed": counted, not listed. If a look takes longer than
250 ms three times in a row (a PC with thousands of connections, or a very busy one), the watcher
looks every 15 seconds instead, the page says so, and it goes back when looking is quick again.

- A tool is recognised by the file name of its program: `claude.exe`, `codex.exe`, `gemini.exe`,
  `antigravity.exe`, `cursor.exe`, `cursor-agent.exe`, `grok.exe`, `copilot.exe`. The list is built
  from the tools' documentation and usual install names; only `claude.exe` was checked on a real
  install.
- A step up the process tree is only taken when the parent provably started before the child.
  Windows keeps a parent's process number after that program has ended and may hand the number to a
  new, unrelated program; without this check that program would look like the parent.
- The table has a row for both ends of a connection and nothing in a row says who opened it. A row
  on a port that the same program listens on was opened by somebody else (a phone looking at a
  development server) and is not listed as a place the tool contacted.
- A connection request that nothing has answered yet (state "SYN sent") is listed and counted as a
  try, in the list, on the card and in the audit record. On a PC at home nothing answers at the
  metadata address. If a later look finds the same request answered, the entry stops saying "a try
  only" and a second audit record says "connected".
- AgentWarden's own programs talk to the daemon all the time and are not listed: `wardend.exe`,
  `warden-guard.exe`, `warden-bridge.exe`, `warden-mcp.exe`, `warden-analyzer.exe`,
  `warden-tray.exe`, and only when they run from the daemon's own folder. Any other program in that
  folder is watched like every other.

**Finding a name.** Only after a look in which an AI tool opened a connection to an address that has no
name yet; when nothing is new, nothing is asked. Each name on the list above is asked about once
(`DnsQuery_W`, the local cache only), on a thread of its own: a look never waits for it. One round runs at a
time, and it starts no new question after 3 seconds per tool. An address no name was found for is asked
about again when the tool connects there after a minute or more, or as soon as the tool has named a site.
This is built for Windows only. On Linux and macOS there are no names, but Anthropic's addresses are
recognised.

**Before an action.** The adviser (`crate::advise`) runs while the AI tool waits, so it uses memory
only: no disk, no network, no DNS lookup. It works on the text of the web address or command, reads
that text once however long it is, and judges the addresses without holding the watcher's lock.

**What is stored.** `<data>\netwatch\connections.json`, read with `follow::load` (a damaged file is
set aside and reported, never fatal) and written with `follow::save` at most every 30 seconds.

- At most 50 agents and 200 entries per agent (about 5 MB when every list is full, 9 MB at the very most).
- When an agent's list is full, the entry that matters least goes first: one without a warning
  before one with a warning, a lesser warning before a more serious one, a site a tool only named
  before a connection that was seen, and among equals the one not seen for longest. So nothing an
  agent names or opens can push a metadata connection off the list. The card says how many entries
  were dropped.
- When there are more than 50 agents, the sandbox not seen for longest goes first, before any AI
  tool's list. The page says how many lists were dropped.
- Only the known AI tools get a list. Anything else a hook message claims to be shares one list
  called "unknown".
- Nothing older than 30 days.
- Per entry: address or site name, port, program file name, the name found for the address and how many
  others there were, counts, first and last time, the flag.
  No command lines, no page contents, no data. Host names are kept only when they are plain host
  names. In a program's file name everything but letters, digits, dot, dash and underscore becomes an
  underscore, and it is cut at 60 characters, so a file name cannot carry a sentence into a record.
- Up to 30 seconds of new entries about AI tools outside a sandbox can be lost when the daemon
  stops. A sandbox's entries are read again from the audit log.

**What goes into the audit log.** Only a flagged connection of an AI tool outside a sandbox:
`netwatch.flagged` (category `netwatch`), with `tool_id`, `tool`, `program`, `pid`, `ip`, `port`,
`flag` (`metadata`, `link_local` or `own_port`) and `answered` (false for a try nothing had
answered). Severity: medium for the metadata address and AgentWarden's own port, low for
link-local. The sentence always says that this was seen afterwards and not stopped.

- The same tool, program, address and port is recorded at most once a day.
- At most 20 records **of each kind** are written per hour, so a flood of link-local connections
  cannot use up the room for a metadata one. When a kind reaches its limit, one `netwatch.limit`
  record says so. A connection that was held back is not marked as recorded: it stays on the page,
  the box at the top counts it, and it is written when there is room again and the connection is
  still open or is made again.
- A connection to a device on your home or company network is everyday (routers, Docker, WSL): it
  gets a note on the page and no audit record.
- Questions asked before an action are Guard mode's records, not this part's.

### Routes (read-only, behind the dashboard's sign-in)

`GET /api/network/agents`

```
{ "watching": true, "last_look": rfc3339, "why_not": null | "plain reason", "every_s": 3 | 15,
  "problems": ["plain sentence", ...], "not_attributed": 12, "dropped_agents": 0,
  "agents": [ { "kind": "sandbox" | "tool", "id": sandbox id | integration id, "name": "Claude",
      "level": "enforced" | "observed", "gone": false, "last": rfc3339, "dropped": 0,
      "totals": { "connections": 9, "refused": 1, "asked": 2, "flagged": 1 },
      "hosts": [ { "seen": "proxy" | "watched" | "announced", "host": "github.com" | null,
          "ip": "140.82.112.3" | null, "port": 443 | null, "program": "git.exe" | null,
          "looked_up": "github.com" | null, "other_names": 2, "service": null | "Anthropic (Claude's own service)",
          "suspicious": null | "pastebin.com",
          "count": 3, "unanswered": 0, "refused": 0, "asked": 0, "flag": null | "metadata" |
          "link_local" | "local_device" | "own_port" | "odd_address",
          "reason": null | "why the proxy refused", "first": rfc3339, "last": rfc3339,
          "reported": null | rfc3339 } ] } ] }
```

Newest first. `watching` is false when the last look failed or when the watcher is several looks
overdue. `host` is a name the agent gave itself; `looked_up` is the name found for `ip`, a hint.
`service` is said by the address alone. `suspicious` names the entry of the rules' list of sites often
used to pass data to strangers that `looked_up` belongs to. `asked` counts how often this check wanted a yes before the tool went ahead (whether you
were shown a question then, or had already said yes in that session, is Guard mode's part).
`reported` is when the entry's audit record was written; null on a flagged entry means it is still
waiting for room in the hourly limit.

`GET /api/network/status`: whether the watcher runs, `mode` (`normal` or `low`), `last_look_age_s`,
how long a look takes, how many connections were attributed, not attributed and AgentWarden's own,
errors, `guard_settings_error`, how often each reason for a question came up (`questions`, so a
noisy one shows), how many audit records were written and how many wait, and the size and limits of
the list with `save_error`. `names` says how finding names went, in numbers only: `available` (false on
Linux and macOS), `rounds`, `asked` (names in the last round), `last_ms`, `max_ms`, `cut_short` (rounds
whose time ran out), `waiting` (addresses for the next round), `running_s` and `entries` (rows with a name).

There is no route that changes anything, so there is nothing an AI tool, the hook program or the
alert watcher could change here.

### When something looks wrong

| You see | It means | What to do |
|---|---|---|
| "Not watching connections outside sandboxes right now" | The last look failed, or the watcher has not come back from one (the reason is given). Sandboxes are not affected. | `GET /api/network/status`: `last_error`, `last_look_age_s`. If it stays, restart AgentWarden. |
| "Part of this computer's list of connections could not be read" | One of the two tables (IPv4 or IPv6) failed. Connections of that kind are not seen. | Same route, `problems`. |
| "The protection settings could not be read" | Guard mode could not use `<data>\guard.json` when AgentWarden started, and there are no earlier settings to go on with. Until you save them again it is as careful as on the Strict level, also about devices in your own network. The page takes Guard mode's settings as Guard mode uses them, not from a second read of the file. | Open the Protection page and save the settings again. |
| "This list could not be saved" | Disk full, folder read-only, or another program holds the file. The page still works. | Free space; the next save clears the notice. |
| "… flagged connections are listed below but not yet in the activity record" | The hourly limit of that kind was reached. | Read the page; the records follow when there is room. |
| `questions.odd_address` grows quickly | A harmless way of writing an address is being read as a trick. | Report the command; meanwhile a yes covers that spelling for the session. |

## What Windows shows an ordinary user

Checked against Microsoft's documentation on 2026-12-20, and proven by tests on this PC as an
ordinary user (medium integrity, not administrator):

| Fact | Documentation | Test |
|---|---|---|
| `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_ALL` returns every TCP connection with the process id that owns it, for IPv4 and IPv6. | Lists "TCP endpoints available to the application"; names no privilege. That another program's connections are included is not written there. | Proven: a helper process's connection appears with the helper's process id. |
| Ports are in network byte order; an IPv4 address is stored like `in_addr`. | Stated. | Proven: the port read back equals the port the test listened on. |
| States: 2 is listening, 3 "SYN sent" (a request nothing has answered), 5 established, 11 "time wait" (closed). A row has no field for who opened the connection. | Stated (`MIB_TCPROW_OWNER_PID`). | A row on a program's own listening port is treated as opened by the other end. |
| The process list (Toolhelp) gives every program's file name and the process that created it. `Process32FirstW` returns FALSE when the list holds nothing. | Stated. | Proven: the helper is listed under its file name with the test as its parent. An empty list counts as "could not be read". |
| A parent's number is not cleared when the parent ends. | Not stated either way. | Handled: a step up needs the parent to be older than the child. |
| A program's start time needs `PROCESS_QUERY_LIMITED_INFORMATION`, which Windows grants or refuses by the program's own access list. | Stated. | Proven for programs of the same user. |
| `DnsQuery_W` with `DNS_QUERY_NO_WIRE_QUERY` asks the local cache only. (Checked on 2026-12-23, like the next row.) | Stated: "Directs DNS to perform a query on the local cache only." | Proven: made-up names give "record does not exist" (9701), not the answer of a server (9003). Tried once with 300 such names: this PC sent no UDP packet meanwhile. |
| The cache cannot be listed. `ipconfig /displaydns` says "The requested operation requires elevation." | Not looked for. | Seen on Windows 11 26H2. AgentWarden uses no way around it. |

What an ordinary user **cannot** see, and so this page cannot show:

- **How much data was sent.** Per-connection counters must be switched on first, and Microsoft
  documents that as administrators only. The page shows no byte counts instead of a zero.
- **UDP, QUIC and DNS.** The UDP table has no remote address. Many sites use QUIC (UDP port 443).
- **Which site was really meant.** The connection table has no names. What the page shows is the name
  Windows remembers for the address.
- **Details of programs it may not open**: programs of other users, system services and elevated
  programs. Their connections and process numbers are in the table, but their start time is not
  readable, so a chain through such a program is not followed and the connection is "not attributed".
- **Anything inside an encrypted connection.**

## Honest limits

- Outside a sandbox nothing is filtered: no driver, no firewall rule, no administrator rights. By
  the time a connection is seen, data may already have left.
- Connections shorter than the gap between two looks (3 seconds, 15 in low mode) are missed. A
  single quick request lasts a fraction of a second, so most of those are never seen. "No flagged
  connection" on this page or on the notice card does not mean there was none.
- The question before an action needs the daemon. While AgentWarden is stopped, crashed or being
  updated, the hook program decides alone by Guard mode's `when_off` setting, and this check does
  not run. It also does not run for a tool that ignores its hooks: Guard mode is cooperative.
- The check before an action reads text.
  - A name that a DNS server answers with a private, metadata or loopback address passes the check.
    Only the watcher can notice the connection afterwards, by its address.
  - The one-word names `metadata` and `instance-data` ask only behind `http://`. On their own they
    cannot be told from a folder called `metadata`.
  - A number on its own is read as an address only next to a program that connects, and never in the
    arguments of a connected tool (MCP).
  - With a port in a variable (`127.0.0.1:$PORT`) the port is not known, so the question about
    AgentWarden's own port cannot be asked.
  - A URL that is computed or encoded inside a script is not seen (that is Guard mode's "disguised"
    category).
  - A command that only mentions a flagged address still asks. The question then says "names", not
    "would contact".
- A yes is per address, not per path: after a yes to the metadata address, another path at that
  address does not ask again in that session.
- Attribution is by file name and process tree:
  - A tool that runs inside another program is not recognised: a script run by `node.exe` (Gemini
    CLI, npm installs of other tools), Copilot inside VS Code, any extension in an editor.
  - `claude.exe` is both Claude Code and the Claude desktop app; both appear as "Claude".
  - For an app such as Cursor or the Claude desktop app, everything the app and the programs started
    inside it do is listed under the tool, including commands you type in its terminal yourself.
  - A program started through a service, a scheduled task, Docker, WSL, or an already running
    browser is not under the tool in the process tree.
  - A program whose starter has already ended cannot be traced back to the tool.
  - Any program named like a tool is listed as that tool. That only adds to the list.
- On a cloud machine, tools such as `aws` or `az` use the metadata address as part of normal work.
  When a look catches that, it is flagged once a day per program, and there is no way yet to mark it
  as expected.
- A connection that is still open when AgentWarden restarts is counted once more.
- AgentWarden's own ports are known from the first look, a moment after the daemon starts.
- If the computer's clock was far off and is then corrected forwards by more than 30 days, the
  entries written with the wrong time are dropped as too old. A clock set back makes a flagged
  connection due for its record again, never silent.
- A look that hangs inside Windows cannot be interrupted. The page then says "not watching" with the
  age of the last look; AgentWarden has to be restarted.
- A site name on a connection is a hint: the connection can have gone to another site at the same address
  (see [above](#which-site-an-address-belongs-to)). And there is no name when:
  - the site is not on the list of names AgentWarden asks about;
  - the program looks its names up itself, past Windows, as Claude Code, the Claude app and GitHub's
    `gh` seem to do (`git` does not);
  - Windows has already forgotten the name: some sites let it be kept for seconds only, and the watcher
    looks every 3 seconds. For a connection that was open long before AgentWarden started it is usually
    too late as well;
  - the program reaches the network through a proxy: the address is then that of the proxy.
- Not built: byte counts, analyzer
  rules for network behaviour, stopping a program from this page, a block list for Guard mode,
  trusted address ranges.
- The Connections page was checked by a script in headless Edge (`tests/ui-pages-check.mjs`: script errors,
  overflow, wording), with addresses named in hook messages and a stored list with every kind of row.

## For the integrator

- Guard core asks the adviser through `crate::advise` before each action. It is registered in
  `netwatch::start` under the name `netwatch`; its keys are `net:<address>` and, for
  AgentWarden's own ports, `net:own:<port>`. An action that names several flagged addresses
  gets one key naming all of them, most serious first, joined with `+` (`net:a+net:b`), and
  its question says how many other addresses it names: a yes to it is not a yes to another
  action that names only one of them. A tool's web search arrives as a web action whose
  "address" is the question; words without a dot or colon, or with spaces, are not taken for
  a computer to contact.
- The list is also saved when AgentWarden stops cleanly (Ctrl+C), not only every few minutes.
- The strict profile and the trusted sites come from Guard core (`crate::guard::settings`).
- The watcher needs no process id from the hook program. It attributes by program file name, so a
  process id claimed in a hook message is never trusted.
- A new helper program that runs under an AI tool and talks to the daemon must be added to
  `OWN_PROGRAMS` in `crates/warden-core/src/netwatch.rs`, or its connections to the daemon are
  listed as "AgentWarden's own port" under that tool.
- Audit actions of this part: `netwatch.flagged` and `netwatch.limit`.
- When a tool begins to use another site (its makers publish what a firewall must let through), add the
  name to `KNOWN_SITES` in `crates/warden-core/src/known_sites.rs`. Being on that list allows and trusts
  nothing.
- Tests: `cargo test -p warden-core -- netwatch known_sites`, `cargo test -p warden-platform -- netstat dnscache`,
  `cargo test -p wardend netwatch`. The last one starts three hidden helper processes (copies of the
  test program named `claude.exe`, `aw-helper.exe` and `gemini.exe` in the test's temporary folder) and
  stops them through their own handles. Two connect to a listener on 127.0.0.1. The third tries a port of
  this PC's own network address where nothing listens; its name comes from Windows, and nothing leaves the PC.
