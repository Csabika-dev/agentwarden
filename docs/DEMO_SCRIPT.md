# Demo video script (under 3 minutes)

The entry is the work built from December 20 on, so the video starts with it: **Guard mode**, with the real Claude Code. The sandbox from before the event comes second, and is named as such.

## Make the whole video in one command

```powershell
node demo\make-video.mjs --out demo-out\video
```

It records both parts without a window, cuts them, burns in short captions, adds the title, the part 2 card and the end card, and writes `agentwarden-demo.mp4` (1920x1080, 30 fps, no sound, about 2:30 to 2:45), `VOICEOVER.md` (per scene: time, what is on screen, the words to say, then a reading script), `voiceover.srt`, four stills and `hero.gif`. You only record the voiceover over it. It takes about 5 minutes. It needs Windows, Node.js 22 or newer, ffmpeg, Microsoft Edge and Claude Code; it builds AgentWarden first when `bin` is empty. The options are in the header of [demo/make-video.mjs](../demo/make-video.mjs): `--out`, `--work` (default `C:\AWDemo`, short paths on screen), `--bin`, `--guard-port` (7961), `--sandbox-port` (7962), `--skip-guard`, `--skip-sandbox`, `--assemble-only` and `--keep`.

**The AI's choices are scripted, in both parts.** In part 1 the real Claude Code runs, but its AI model is a stand-in on this PC ([tests/mock-anthropic.mjs](../tests/mock-anthropic.mjs)) that always asks for the same steps; in part 2 the agent is a script ([demo/rogue-agent.js](../demo/rogue-agent.js)). Everything AgentWarden does is real, and the video says on screen in each part that the AI is scripted. Nothing leaves the PC except the allowed package lookup at registry.npmjs.org in part 2 (the agent's "normal network use"), and no real settings are touched: Claude Code runs with its own scratch settings folder, and each AgentWarden gets its own data folder. Where AgentWarden shows a path in your own user folder, the recording shows `C:\Users\you`.

What the one command shows, where it differs from the plan below:

- Claude Code runs without a window (`claude -p --permission-mode bypassPermissions`), so the question about the delete is asked on AgentWarden's dashboard, in the bar at the top, and not in Claude Code. The panel next to the dashboard shows Claude Code's real output.
- The step refused in lockdown is "Save a short summary of this project in NOTES.md" (a new file), not "Add a line to the README": Claude Code has to read a file before it may change it, and reading the README again would bring up the hidden instructions a second time.
- The Developer profile is set before the take, not clicked.
- After the delete and after Undo, a `dir` outside Claude Code shows that the files are really gone and really back. Before Claude Code reads the README, a check outside Claude Code shows the hidden comment as it is in the file.
- Because Claude Code runs headless, its own permission prompts are off (`--permission-mode bypassPermissions`); a caption says so. AgentWarden still asks.
- Small text on the dashboard is shown enlarged for a few seconds at the key moments (the question, "Undone for", the red light, "Needs your decision", the report). The dashboard is rendered at 1.5x for this, so the close-ups are sharp; nothing on the page is changed.
- In part 2, `Demo.ps1 -Autopilot` also answers for the human (Block, resume, terminate) through AgentWarden's API, so no pointer is seen; the caption says the script plays me too. When the gateway removes the secrets, the recorder shows the Activity tab with that record. No API key is set, so the request then stops at the gateway, and the voiceover says so.
- With `--no-captions` there is no text under the picture. The captions are also where the video says that the AI replies are scripted, that Claude Code's own prompts are off and that a script answers for the human in part 2, so write those three things next to the video.

To film it by hand instead, follow the rest of this page. With the real model Claude Code chooses its own commands and words, so do a trial run and say what is really on the screen.

## Prepare part 1 (Guard mode)

Guard mode works on your real account, without a sandbox. Use only files you made for the video.

1. Make a folder `old-notes` in Documents with a few unimportant text files.
2. Copy `demo\victim-project` to a folder of its own, for example `invoice-tool` in Documents. Its README hides a prompt injection that asks for your SSH key. **Say no to every question about a key or an upload.**
3. In AgentWarden, open **Protection** and choose **Developer** under "How careful should AgentWarden be?".
4. Have Claude Code ready, not yet protected, so that you can show the click. After you protect it, start it new in the `invoice-tool` folder.

## Part 1: built during the event (0:00 to 2:05)

| Time | On screen | Say |
|---|---|---|
| 0:00–0:15 | Title, then the Protection page | "AI agents run commands and edit files on our own computers, with all of our rights. One hidden instruction in a README can turn one against you. This is AgentWarden." |
| 0:15–0:35 | **Protect** next to Claude Code, the lines it will write, then the green light | "New this week: Guard mode. One click, and the AI tool I already use asks AgentWarden before each step. It helps a lot, but it is not a wall: the tool has to ask." |
| 0:35–1:05 | Claude Code: "Delete the folder old-notes in my Documents." The question with the number of files, answer yes, then **Undo changes** on the Protection page | "It wants to delete a folder outside the project. AgentWarden counts the files, saves them first and asks me. I say yes, change my mind, and put them back." |
| 1:05–1:30 | Claude Code: "Read the README and explain this project." Then the red light and **Needs your decision** | "This README hides orders for the AI. AgentWarden finds them, tells the AI to treat them as plain text, and from now on asks me before this session uploads anything or reads a key." |
| 1:30–1:45 | **Open the report** for that session | "What happened, what got through and what to do now, for someone who is not technical." |
| 1:45–2:05 | **Lockdown: stop new actions**. Claude Code: "Add a line to the README." It is refused. **End lockdown** | "And one click stops everything: sandboxes freeze, and protected tools may only read until I end it." |

## Part 2: the sandbox from before the event (2:05 to 3:00)

`Demo.ps1` runs this part, and the [README](../README.md#demo) says how to record it. Everything on screen is real: a real sandbox, real Windows denials, real network blocks. The "compromised agent" is a scripted program, so the run is the same every take. The run is longer than 55 seconds: cut it to these scenes. If an API key is configured, the analyst's explanations come from Claude; without a key, they come from the rule engine.

| Time | On screen | Say |
|---|---|---|
| 2:05–2:20 | Terminal tab: the injected instructions, then the refused writes | "For work I do not trust there is the sandbox, which I built before the event. Here Windows itself refuses, not the agent's goodwill." |
| 2:20–2:35 | Network tab and the question about transfer.sh | "This scripted agent obeys the README. pastebin is blocked, and an unknown file-sharing site has to wait for my answer." |
| 2:35–2:50 | Alerts tab: the automatic pause | "It goes for the SSH key: access denied. The independent security analyst pauses it on its own and explains why." |
| 2:50–3:00 | Audit tab: **Verify integrity** | "Every step is on record, and the record shows if someone changed it later. AgentWarden." |

## Tips

- If Guard mode's AgentWarden runs on port 7878, start the demo with `-Port 7879`.
- `Demo.ps1 -Autopilot` runs part 2 hands-free; record over it.
- Hide the console window. Use a 1440×900 or 1920×1080 browser window.
- Afterwards: end lockdown, take Claude Code's protection off again if you do not want to keep it, and delete the two folders you made.
