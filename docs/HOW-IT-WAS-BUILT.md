# How AgentWarden was built

One student, many AI agents. I decided what to build, what matters and when it ships, and said so in plain words. AI coding agents (Claude
Code) wrote the code, the tests and most of the texts. Other AI agents tried to break what the first ones had written.

This page says how that went, also where it went wrong. What was built on which day is in [SUBMISSION.md](SUBMISSION.md).

## The way of working

1. **An idea becomes a design.** For the harder parts, an agent first wrote a design without touching the code. Three others read it: one
   looked for security holes, one checked it against the real code, one asked how it can fail.
2. **A shared base.** Before several agents started, one commit fixed what the parts have in common: the types, the data they exchange,
   and which files belong to whom.
3. **Builders work at the same time.** Each part had an agent of its own, in its own copy of the repository (a git worktree), with its own
   test port and folders. At the end the branches were merged one by one.
4. **Reviewers who did not write it.** Most parts were then attacked by other agents, often by three with different tasks. What they
   found was fixed before the merge or right after it.
5. **Tests on three systems.** GitHub Actions runs them for each change. The scripts with the real Claude Code run on my Windows PC and on
   GitHub's Windows 11, Ubuntu and macOS machines.

Before the event (December 11 to 13) it was simpler: a base and a review of it, then five parts at the same time and a review of those. In
Git that is 41 commits before the event, and about 280 more until the morning of December 23.

## The rules for every builder

- An extra check may only make an answer stricter. Nothing that is learned, or said by a model, may turn a "no" into a "yes".
- One action causes one question, with all the reasons in it.
- Never write that Guard mode "cannot be bypassed". Every feature page lists what the feature does not do.
- No made-up events in the product.
- Never touch the real settings of the AI tools on the PC. The build itself is done with Claude Code, which reads them.
- A bug that is fixed gets a test.

## Three problems the reviewers found

- **A test that was more dangerous than useful.** One design wanted to test Guard mode by letting the real Claude Code run trap commands
  outside a sandbox. If Guard mode had failed, which is what the test was for, the traps would have run on the real PC. The check now sends
  only messages about such actions, and nothing is carried out.
- **Uninstalling failed every time.** An agent used the Windows download the way a judge would. Removing it from the Start menu stopped
  with an error, because PowerShell read `$DataDir?` as one name. The test of the download now also uninstalls it.
- **A security test that switched off security.** After about 14 runs of the attack lab, AgentWarden had forgotten the real session of the
  AI tool. A push to a new address was then no longer asked about. Now test sessions cannot push out real ones.

## The worst mistake

On December 24 a test really ran delete commands on my PC, and one of them deleted 95 GB of my own files. The danger of such a test had been
written down days before (the first of the three problems above), and it was built all the same. [What happened, and what changed](WHY.md).

## The audit on December 23

<!-- POLISH-ROUND: check against what was really merged; add how many of the 101 findings were fixed -->
When version 0.2.1 was out, nine AI reviewers with different jobs looked at the finished program while it ran. Two judged the design, one the
words, one the use by keyboard and screen reader. One attacked it, one broke things on purpose, one counted right and wrong questions, one
played a newcomer and one a hackathon judge. They wrote down 101 findings; some were found by more than one. A few hurt:

- The attacker found that `K=~/.ssh/id_rsa; cat $K` could read a private key, even at the strictest level. The plain form was blocked.
- The newcomer found that AgentWarden does not start again after a restart of the PC, and that nothing says so.
- The one who counted sent 340 ordinary actions: 87 caused a question. Of 199 risky ones, 62 passed without a word. (The list has grown
  since then: 370 ordinary ones, and 230 that the documents promise to notice.)
- The one who broke things found that with a very large activity record, an open dashboard held up the checks so long that actions went
  through unchecked.
- The judge found that the project text described the work from before the event first, and that the README had about 5,800 words.

These findings became the list for [the last round](SUBMISSION.md#built-during-the-event-december-20-to-27). They also show the limit of this
way of working: the parts had been reviewed one by one, but the whole had hardly been used. The nine were AI agents too. They do not
replace real users or a human security expert.

**What became of them.** A checker that had written none of the repairs tried every finding again on the new version. What it still found
open was repaired after that. {{AUDIT_FIXED}} of the 101 are fixed. One is fixed in part: this project has no licence yet.

Then {{REVIEWERS}} new reviewers attacked the repaired version, each one part of it: the rules, the service, the record, the pages, the
spending limit, Linux and macOS, the way a newcomer goes, and these texts. Sceptics tried to prove their findings wrong. What was left was
repaired before the release. Three examples:

- A protected folder that is a link was open to the AI tool's own file reader. The same file in a command was asked about, so the setting
  looked as if it worked.
- Undo could write through a folder that had become a link in the meantime, for example into the folder with the SSH keys.
- While AgentWarden was off, another user of the same computer could answer in its name. Now it has to prove who it is before the hook
  program tells it anything.

**Then the repairs themselves.** On the last night eight more reviewers attacked only what had just been repaired. The proof of who
answers held: 160 strangers on AgentWarden's port learned nothing. But one repair had opened a new gap (after it, `cat .*(v|x)` in a
Mac's shell read a `.env` without a question), and another had made one thing worse than in 0.2.1 (`uv run` with a web address was no
longer asked about). Both are closed, each with a test. [More about that night](SECURITY-REVIEW.md#december-24-the-repairs-attacked-again).
<!-- /POLISH-ROUND -->

## The working notes

The agents wrote about 120,000 words of notes: build orders, designs, lists of open ends. They describe plans, and parts of them were built
differently or not at all. That is why they are no longer in the current files. Git keeps them:
[docs/dev at commit fe868a7](https://github.com/Csabika-dev/agentwarden/tree/fe868a7/docs/dev).

One part is still useful: what the documentation of the AI tools said about their hooks on December 20, 2026, with sources
([tool-facts](tool-facts/)).
