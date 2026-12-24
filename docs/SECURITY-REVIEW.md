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

## December 24: the repairs, attacked again

On the last night eight new reviewers attacked only what had just been repaired. They reported 52 problems, 12 of them serious.
Each was repaired before the release or is named in [LIMITATIONS.md](LIMITATIONS.md). The most important ones:

- **A repair had opened a new gap.** After it, the pattern `cat .*(v|x)` in a Mac's shell read a `.env` without a question.
- **One check had become weaker than in 0.2.1.** `uv run` with a web address was no longer asked about.
- **A program that kept AgentWarden's port busy could switch the checks off.** 29 of 72 tries to read a key got through. Since the
  repair none of 93 did.
- **A project could hide that it switches Claude Code's checks off.** With one more line in its settings the light stayed green.
- **Undo promised more than it could keep** for some ways to delete, such as a list of files that is passed on to another command. Now
  AgentWarden promises an Undo only where it can follow which files are meant, and says so where it cannot.

What held: 160 strangers that answered on AgentWarden's port learned nothing (before the repair a key or a step reached them in
156 of 160 tries). More than 10,000 broken messages from all seven AI tools led to one step that went on unasked, now closed. No
request passed the spending limit in 40 rounds, except with prompts of random characters, which the limitations name.

## December 24: after the accident

That morning a test of ours [deleted files on the owner's PC](WHY.md). The reviews above had not found that AgentWarden misread that
command. What came of it:

- AgentWarden reads the wrong quotes the way PowerShell does, and always blocks a command that deletes a whole drive or home folder.
- Tests that delete now run only on virtual machines: GitHub's, and a closed one with no way to the PC. That one soon found
  something the others could not: on Linux inside Windows no sandbox started, because a part of `/usr` is a disk of its own there.
- While that was repaired, a way out was closed. In a virtual machine, a sandboxed agent could use a kind of connection (vsock) that
  leads to the computer the machine runs on.
- Reviewers that could only read files looked at these repairs in two rounds. They found nine problems, all repaired.
