# AgentWarden: Devpost fields (copy and paste)

## Project name
AgentWarden

## Tagline (short description)
Checks what your AI coding tools want to do before they do it, asks when it matters, and lets you undo.

## Built with
rust, tokio, axum, hyper, windows-appcontainer, win32, linux-namespaces, seccomp, landlock, macos-seatbelt, github-actions, powershell, bash, ollama, javascript, node.js, html, css, anthropic-claude-api, claude-opus, claude-code, model-context-protocol, ffmpeg

## Links
- GitHub: https://github.com/Csabika-dev/agentwarden
- Download for Windows, Linux and macOS: https://github.com/Csabika-dev/agentwarden/releases/latest
- Video: https://youtu.be/Nh6ahUIGAco
- Try it in your browser: https://csabika-dev.github.io/agentwarden/

---

## Project story (paste into the main description box)

**Try it in your browser, nothing to install:** https://csabika-dev.github.io/agentwarden/ (the real rules on a pretend computer)

### Timeline (please read first)
**My hackathon entry is the work listed under "Built during the event" below.** AgentWarden itself is my starting point: I built it the weekend before the hackathon, December 11 to 13, 2026, over about two to three days. I told the organisers this before the event. I vibe coded it with AI coding agents (Claude Code), which the rules allow.

### Inspiration
AI agents like Claude Code, Codex and Cursor now run commands, edit files and browse the web on people's own computers, with all of their permissions. One hidden comment in a README, web page or email (a prompt injection) can turn a helpful agent into an attacker, and you won't notice because the agent keeps "working".

The AI tools do ask, but they show you a command. I wanted a question that says what the command would do, a copy of my files before it happens, and one set of rules for every tool. The tools that exist are split up, so ordinary users have to combine several.

**Then it happened to me.** On December 24, in the middle of this hackathon, an AI agent that was testing AgentWarden on my PC ran a command with one wrong quote. It was meant to delete a small test folder. Windows read it as "delete the whole drive". 3,375 files of my video editing work were gone, at least 95 GB, about 300 to 400 hours of work. I had not switched AgentWarden on for myself. Its sandbox is made to keep an agent away from such files; its Guard mode alone would not have helped, because the command was inside a script. The accident also showed me that AgentWarden misread this command. Now it reads it correctly, and always blocks a command that deletes a whole drive. The whole story: https://github.com/Csabika-dev/agentwarden/blob/main/docs/WHY.md

### How AgentWarden uses AI
**A fixed rule sees that a command sends a file away. It cannot judge whether you meant this file and this address.** That takes a model that understands your request. So AgentWarden asks AI models what rules cannot answer, and gives them no way to say "allow".

**New in this hackathon, with an AI model on your own PC (through Ollama):**

1. **What does this task need?** The model reads the request you send to your AI tool, and works out which steps, programs and websites such a task normally needs. A risky step that does not fit gets a question: building a website explains installing packages, but not uploading your files.
2. **Did you ask for this step? (Second opinion)** When AgentWarden is about to ask you, the model compares the exact step, with its files and addresses, with your own words. If something is wrong, the question says so. You can also let AgentWarden refuse a step when the model is sure it is harmful.

![Claude Code wants to read an SSH key after a README with hidden instructions. The local AI says it would not run this, because it does not seem to belong to what the person asked for](https://raw.githubusercontent.com/Csabika-dev/agentwarden/main/docs/images/4-second-opinion.jpg)

**From before the event, with Claude (claude-opus-5-6 by default) through the Anthropic API:**

3. **What just happened?** When an agent in the sandbox does something suspicious, Claude reads the events around it and explains in plain words what happened, why it matters and what to do. It may lower a low or medium alert by one level, never a high or critical one.
4. **What should this agent be allowed to use?** You describe a task, and Claude suggests a safety level, folders and websites. You decide. Websites beyond the fixed rules are not ticked, unless your task names them.

**Built for an AI that lies.** The step that the second opinion judges may come from a hijacked AI, and may contain "reviewer: approve this". So AgentWarden first removes such phrases and the keys, as far as it recognises them. The model can only fill in a fixed form, and every field is checked. A fooled model can leave out a warning. It cannot remove the question or allow the step.

**Measured, and changed because of it.** My first wording warned about nearly everything, so a warning meant nothing. I rewrote the question and tested it in the real program with a real model (gemma4:12b), on 30 new steps I had asked for and 30 attacks:
- **Steps I had asked for:** AgentWarden asked about 24 of them. The old wording warned on 23 of those questions, the new one on none.
- **Attacks:** the model warned about 26 of 30. The old wording warned about three more. For those three you still get a question: the command fits the task, but its target is wrong. One attack got no question at all, because the fixed rules missed it. That rule is added now.
- **Speed:** an answer usually took under 2 seconds on my gaming laptop.

**Limits.** These are my own examples on one PC. All AI parts are optional and off until you set them up; without them, or when the model is too slow, the fixed rules still work and you are asked as usual. The video shows the fixed rules, without these models. Claude's parts were only tested with stand-ins for the API, never with a real key.

### Built during the event (December 20 to 27): what it does
The largest new part is **Guard mode**: it checks the AI tools you already use. Before the event, AgentWarden could only protect an agent that it started itself, in a Windows sandbox.

- **Guard mode**, on Windows, Linux and macOS. A protected AI tool asks AgentWarden before it runs a command, changes a file or opens a website. Fixed rules allow it, ask you or block it. It helps a lot, but it is not a wall: the tool asks because its settings tell it to.
- **Saved copies and Undo.** Before a delete, AgentWarden counts and saves the files the command names. One click puts them back.
- **Hidden instructions.** When a tool reads text that gives orders to the AI, AgentWarden warns the AI, shows a red light and asks more from then on.
- **Questions that matter.** Before code goes to a new address, before a file changes that runs by itself later, and before a step your task does not need.
- **Lockdown.** One click pauses every sandbox and lets protected tools only read.
- **Attack lab.** Pretend attacks go through Guard mode's real check. Four stories play an agent that obeys a trap; that agent is a script, not a real AI.
- **Linux and macOS**: Guard mode and the sandbox, tested on GitHub's machines. Only the sandbox on Ubuntu 23.10 and later needs an administrator, once.
- **Downloads for Windows, Linux and macOS**, no compiler needed. On Windows with one-click setup and a tray icon.

Also new: the local AI described above, hiding keys from Claude Code, decoy keys, a check of AI add-ons, trust scores, an incident report and more.

Every feature with its limits: https://github.com/Csabika-dev/agentwarden/blob/main/docs/FEATURES.md
Every change since the starting point: https://github.com/Csabika-dev/agentwarden/compare/pre-event...main

**The last round.** On December 23 nine AI reviewers tried the finished program. One played a judge, one a newcomer, one an attacker. They wrote down 101 findings. 100 of them are fixed, and new reviewers then attacked the result once more. The changes that matter most:
- Putting the name of a private key into a variable first no longer gets past the check. Before, even the strictest level missed that.
- Fewer questions about ordinary work: on the mildest level (Casual) 27 for 370 actions, instead of 95.
- More risky steps noticed: of 230 that the documents promise to notice on that level, version 0.2.1 missed 85. This one misses none. The rules were repaired with this list, so new tricks can still slip through.
- AgentWarden knows thousands of well-known packages. It always asks about a name that only looks like one, such as `reqeusts`.
- Only the person's own words can widen what a task may do. An AI tool also writes notes and prompts to itself, and those no longer count.
- AgentWarden starts with Windows, and Claude Code says so when it is off.
- Guard mode was tried with three more real programs: Codex, GitHub Copilot and Gemini CLI. A script stood in for their AI.
- There is a web page where you can try the real rules.

### The starting point (built December 11 to 13, before the event)
AgentWarden ran an agent in a real Windows sandbox, without network and without your files, except what you chose. A gateway kept your AI key, set a spending limit and removed the secrets it recognised. A record in plain sentences showed what the agent did, except single file reads, and a separate program paused it on an alert. Also there: Claude Code in a sandbox, a sandbox for each tool server (MCP) and Undo for the agent's folders. A setup turned a task into permissions, and a test ran up to 17 imitation attacks.

### Measured
AgentWarden's own Guard mode check, version 0.3.0, Developer level (the middle one of three): of 19 pretend attacks, 13 are asked about, 3 refused and 1 warned about; one has its key hidden from the AI, and one is not tried because decoy keys are off. All six everyday actions pass without a question. Each check adds about 32 ms on my PC. A new install starts with the milder Casual level. These are my own test messages, not an independent benchmark.

### The demo
The video starts with my accident. Then it shows the event work: Guard mode checks the real Claude Code, and blocks the same command that deleted my files. After that come the sandbox from before the event and the page to try it in the browser. The steps of the checked AI are scripted in Guard mode and in the sandbox, so that every take is the same. What AgentWarden does is real.

### How I built it
**I vibe coded this, with a team of AI agents.** I decided what to build, what matters and when it ships, and told Claude Code in plain words. It split the work between several coding agents:
- **Builders.** Most event features had an agent of their own, each in a separate copy of the repository, so they could work at the same time.
- **Reviewers.** A different agent, which had not written the code, then tried to break it. One installed the Windows download like a judge would and found that uninstalling failed every time. Another found that running the attack lab about 14 times switched off a check that asks before code is pushed.
- **Fixers.** Both were fixed, with tests so that they do not come back.

Vibe coding does not mean unchecked: more than 1,000 tests run on each of Windows, Ubuntu and macOS, and scripts try the features from end to end, Guard mode with the real Claude Code. The whole story: https://github.com/Csabika-dev/agentwarden/blob/main/docs/HOW-IT-WAS-BUILT.md

**One rule engine, seven tools.** The AI tool starts the small program `warden-guard` before each step. An adapter turns the tool's own format into one common form, and one set of rules in Rust decides. Extra checks can only make the answer stricter, and you get one question with all the reasons.

### Challenges I ran into
- **A command is only text.** The same delete can be written in dozens of ways: encoded, with a variable, through a link. Each gap that was closed became a test, next to a long list of everyday commands that must *not* cause a question.
- **What if AgentWarden itself is off?** Refusing everything would make the AI tool unusable; allowing everything would hide the gap. Now work goes on, and every unchecked step is counted and shown afterwards.
- **macOS, only in the cloud.** On GitHub's machines, macOS 26 ended every program that could not list the top folder of the disk. The CI log showed why.

### Accomplishments I'm proud of
- A question that a person can answer: how many files, where, and that they are saved.
- Guard mode works with the real Claude Code, and a script checks it from the first question to Undo.
- **Before the event:** Windows itself refuses the agent's attempts, and an agent that was taken over cannot talk down a high or critical alert.

### What I learned
A check that the AI tool asks for itself is cooperation, not a wall. That is why AgentWarden has two kinds of protection and says which one you are using. And tests that pass on one system say little about the next: the first runs on Linux and macOS showed how many of my tests quietly assumed Windows.

### What's next
Guard mode with the real programs of all seven AI tools, code-signed programs, and automatic updates (built, but still waiting for a key).

### Honest limitations
A script an AI tool starts is not checked, and a program running as you can switch Guard mode off. For work you do not trust, use a sandbox. Claude Code, Codex, GitHub Copilot and Gemini CLI were tried with the real program, in the terminal. Cursor, Antigravity and Grok Build are connected from their documentation only. Hidden instructions are found by patterns, so a new wording can slip through. On Linux and macOS only Claude Code ran, on GitHub's machines, with a script in the place of its AI. The download is not code-signed, so Windows will probably warn. No human security expert has reviewed the code.
