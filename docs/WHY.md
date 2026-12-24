# Why this matters: it happened to me

On December 24, 2026, in the middle of this hackathon, an AI agent deleted my own work: 3,375 files, at least 95 GB. It was one of the
agents that build and test AgentWarden.

## What happened

I edit videos, also as a freelancer. The footage, the edits and the finished films were in one folder on my PC, about 300 to 400 hours of work.

That morning an AI coding agent (Claude Code) was testing how AgentWarden reads delete commands. It had written a script that really ran a
long list of them on my PC, in a folder made for the test. At 06:56:53 it came to this line:

```powershell
cmd /c "rd /s /q \"%CD%\old\""
```

It was meant to delete one small test folder called `old`. But PowerShell does not know `\"`. For PowerShell the text ends there, so Windows
was told this instead:

```bat
rd /s /q \ C:\...\old\
```

A single `\` is the whole drive. Windows began at the top of `C:` and deleted what it was allowed to delete. Within seconds my work was
gone, and the Recycle Bin with it.

Three hours later 2,550 of the 3,375 files were back, from a camera card, from cloud folders and by making some of them again. 825 were still
missing. From the drive itself nothing could be brought back.

Nobody had attacked anything, and the agent was not tricked. One wrong quote was enough.

## Why nothing stopped it

- **The test ran on my real PC.** It should have run on a virtual machine that cannot see my files, and the agent did not ask me first.
- **AgentWarden was not switched on.** I was building it, and I had been too lazy to set it up for myself.
- **Guard mode alone would not have saved my files.** It checks the steps that the AI tool reports. Here the tool only reported that it starts
  a script, and Guard mode [does not look at what a script does](../README.md#two-levels-of-protection).
- **The sandbox is made for this.** An agent in it can only change the folders I share with it, whatever a script inside tries. I would not have
  shared my video folder.

## What it showed about AgentWarden

The test had started its own copy of AgentWarden. It asked that copy about each command and then ran the command, whatever the answer was. So
there is a record of the answer: AgentWarden wanted to ask me. But the question named the wrong place, "delete files outside the project
(`\%CD%\old\`)", and not the whole drive. About a similar line, `del /s /q \"*.tmp\"`, only the strictest level would have asked at all.

A question that names the wrong thing is dangerous. I might have said yes.

## What I changed because of it

The changes to AgentWarden come with version 0.3.0. Version 0.2.1 does not have them yet.

- AgentWarden reads such a line the way PowerShell does, and names the whole drive.
- When AgentWarden sees a command that deletes a whole drive, your whole home folder or every user's files, it always blocks it, in every level.
  No tired yes can allow it. (Inside a script it still does not see it. That is what the sandbox is for.)
- This very command is now one of the tests. It is only read there, never run.
- Tests that really delete something run on virtual machines only, never on my PC.

If you try AI agents on your own computer: keep a copy of your files somewhere else, and give an agent that runs scripts a closed space.
