# Security reviews

AgentWarden was reviewed several times while it was built. **All reviewers were AI agents. No human security expert has reviewed
it.** The numbers below come from the commit messages of the time; the single findings were not published.

To report a problem yourself: [SECURITY.md](../SECURITY.md).

## Before the event: two reviews of the code that became tag `pre-event`

**The first review** had 9 independent reviewers (sandbox escape, proxy, gateway, web API, activity record, alerts, unsafe code,
built-in agent, dashboard). Three more agents tried to refute every finding. 53 findings were confirmed and fixed, and each
fix was checked by an agent that had not written it. The most important ones:

- A sandbox with the network exemption could call the dashboard's API and so control AgentWarden. The API now needs a token that is
  new for each run.
- With permission to change a folder, an agent could keep its own access after you took it back. Such permission no longer
  includes the right to change permissions, and taking it back repairs what the agent set on files it created.
- Pausing programs one by one left a gap in which an agent could start a new one. The whole sandbox now pauses in one step.
- The gateway passed on tools that run on the AI provider's side and could carry data out, and odd addresses. It refuses both now,
  and sets the money aside before a request goes out.
- The chain of the activity record was fragile. Its newest fingerprint is now also written to the Windows Event Log.

**The second review** covered the five parts added after that (Claude Code in a sandbox, connected tools, Undo, the test lab, easy
setup). 56 findings were confirmed. They were fixed in six groups, a separate reviewer checked each fix, and the reviewers' own
objections were fixed again. The most important ones:

- Tool servers (MCP) ran inside the agent's sandbox, so a hijacked agent could read their keys or start them without the check.
  Each server now has a sandbox of its own.
- An agent could plant a link in its workspace and get access to another folder. AgentWarden now never follows such links.
- A flood of junk files could push real files out of an Undo copy, and a deleted folder did not come back.
- The spending limit could be passed through fallback models and cache writes.
- The test lab could report "Protected" for a check that had failed, and the AI's permission proposal could go further than the fixed
  rules.

## During the event: every new part

Before a part was merged, agents that had not written it tried to break it, often three of them with different tasks. Examples of
what they found, all fixed:

- **Guard mode:** the same key file can be named in many ways, such as with a backslash, a pattern, `$HOME` or a trailing dot. (A
  variable that the same line sets was found only in the audit on December 23.) A command can also delete a folder that contains
  AgentWarden's own files.
- **Lockdown:** an agent that was just being started, and the tool servers of a paused agent, went on running.
- **Network view:** an address without `http://` was not recognised when it was written with percent signs, in full-width letters or
  as an IPv6 form of an IPv4 address.
- **Security memory:** an unusual session name could keep a dangerous site at "note" for ever.
- **Updates:** an update could start while a security test was running.

Most other parts had such reviews too; the Git history has the details
([event week](https://github.com/Csabika-dev/agentwarden/compare/pre-event...main)).

## December 23: an audit of the finished product

Nine reviewers with different tasks looked at the running program, not only at its code. What they found and what came of it
is in [HOW-IT-WAS-BUILT.md](HOW-IT-WAS-BUILT.md#the-audit-on-december-23).
