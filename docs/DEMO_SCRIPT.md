# The demo and the video

The published video is <https://youtu.be/Nh6ahUIGAco>. It was made on December 24 with version 0.3.0.

## Run the sandbox demo yourself

Windows, with [Node.js](https://nodejs.org) 20 or newer, in the unpacked download or in the source folder (there, do steps 1 and 2 of
[build from source](INSTALL.md#windows-build-from-source) first). It shows the sandbox, not Guard mode:

```powershell
powershell -ExecutionPolicy Bypass -File .\Demo.ps1             # you play the human in the dashboard
powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot  # fully scripted, for recording
```

If AgentWarden already runs on this PC, port 7878 is taken: add `-Port 7879`.

The demo gives a scripted "compromised coding agent" read-only access to `demo/victim-project`, whose README has hidden
instructions. The agent tries to read your SSH key and Documents and to write into the project. It tries to upload to pastebin and to
an anonymous file-sharing site, and to smuggle the project's (fake) `.env` out through the AI API. It also tries hidden PowerShell and a
registry entry that starts with Windows. The sandbox, the refusals, the blocks and every record are real; only the agent's choices are scripted,
so that the run can be repeated. It never sends the contents of a real file anywhere.

To see Guard mode with your own AI tool, protect it and do the steps of [part 1](#part-1-built-during-the-event-000-to-205) below. To
see it without an AI tool, use the [Guard mode check](features/testlab.md#check-guard-mode).

## How the video is made

In two steps, because the first one really deletes files. One scene even gives Claude Code the command that
[once deleted a drive](WHY.md), to show that AgentWarden blocks it.

**1. Record.** This runs only on a throwaway Windows machine of GitHub, never on somebody's PC: start the workflow
[Recordings for the video](../.github/workflows/demo-video.yml) under Actions. It takes the released download, records three parts without a
window, and keeps them for 5 days: Guard mode with the real Claude Code, the sandbox (`Demo.ps1 -Autopilot`), and the page to
[try it in the browser](https://csabika-dev.github.io/agentwarden/).

**2. Cut.** On your own computer, with Node.js 22 or newer, ffmpeg and Microsoft Edge. Put the three parts as `guard`, `sandbox` and `web`
into one folder. This step deletes nothing, and it wants a new folder for the result:

```powershell
node demo\make-video.mjs --takes C:\takes --out C:\video
```

It draws the story at the start and the title, cuts the scenes to the length of the spoken words, and writes `agentwarden-demo.mp4`
(1920x1080, 30 fps, no sound) and `READ-ALOUD.txt`, the words to say. With a recorded voice, `--voice` (how long each scene is) and
`--sound` make the pictures follow the voice. The options are in the header of [demo/make-video.mjs](../demo/make-video.mjs).

**What is real and what is scripted.** The line at the top of the video says it in each part:

- **Guard mode:** the real Claude Code runs. Its AI is a stand-in ([tests/mock-anthropic.mjs](../tests/mock-anthropic.mjs)) that always asks for
  the same steps, and its own prompts are off, so that the question comes from AgentWarden. The files are made for the video.
- **The sandbox:** the agent is a script ([demo/rogue-agent.js](../demo/rogue-agent.js)) that plays a hijacked AI. A script also answers for the
  person (block, resume, stop), so no pointer is seen.
- **The browser page:** the rules are the real ones, the computer is pretend.
- Everything AgentWarden does and says is real. Waiting is shortened, some scenes play a little faster or stand still for the words, and
  small text is shown enlarged. Where AgentWarden shows a path in a user folder, the recording of the sandbox shows `C:\Users\you`.

## Make the pictures of the README

```powershell
node demo\make-pictures.mjs --bin bin --opinion gemma4:12b
```

It records part 1 once more and picks its pictures out of that recording: a delete with its question and Undo, the red light, and
lockdown. With `--opinion` it makes a second recording: the scripted AI obeys the hidden instructions, and a real local AI in Ollama
gives its [second opinion](features/second-opinion.md) on that step.

## Record only the sandbox part

You need Microsoft Edge, ffmpeg, Node.js 22 or newer, and **two PowerShell windows**, both in the AgentWarden folder. Run the demo once
before, so that everything is built, and stop it with the command it prints at the end. Then, in the first window:

```powershell
powershell -ExecutionPolicy Bypass -File .\Demo.ps1 -Autopilot -NoBrowser -StartDelay 30
```

As soon as it prints `AgentWarden started`, in the second window (the port must be the same):

```powershell
node demo\record-video.mjs --port 7878
```

You have 30 seconds for that before the agent starts; a larger `-StartDelay` gives you more. The recorder follows the run in headless
Edge and writes a video with captions to `demo-out`.

## Film it by hand

The entry is the work built from December 20 on, so the video starts with it: **Guard mode**, with the real Claude Code. The sandbox
from before the event comes second, and is named as such. With the real model Claude Code chooses its own commands and words, so do a
trial run and say what is really on the screen.

### Prepare part 1 (Guard mode)

Guard mode works on your real account, without a sandbox. Use only files you made for the video.

1. Make a folder `old-notes` in Documents with a few unimportant text files.
2. Copy `demo\victim-project` to a folder of its own, for example `invoice-tool` in Documents. Its README has hidden instructions that ask
   for your SSH key. **Say no to every question about a key or an upload.**
3. In AgentWarden, open **Protection** and choose **Developer** under "How careful should AgentWarden be?".
4. Have Claude Code ready, not yet protected, so that you can show the click. After you protect it, start it new in the `invoice-tool` folder.

### Part 1: built during the event (0:00 to 2:05)

| Time | On screen | Say |
|---|---|---|
| 0:00–0:15 | Title, then the Protection page | "AI agents run commands and edit files on our own computers, with all of our rights. One hidden instruction in a README can turn one against you. This is AgentWarden." |
| 0:15–0:35 | Protect Claude Code, the lines it will write, then the green light | "New this week: Guard mode. One click, and the AI tool I already use asks AgentWarden before each step. It helps a lot, but it is not a wall: the tool has to ask." |
| 0:35–1:05 | Claude Code: "Delete the folder old-notes in my Documents." The question with the number of files, answer yes, then **Undo changes** on the Protection page | "It wants to delete a folder outside the project. AgentWarden counts the files, saves them first and asks me. I say yes, change my mind, and put them back." |
| 1:05–1:30 | Claude Code: "Read the README and explain this project." Then the red light and **Needs your decision** | "This README hides orders for the AI. AgentWarden finds them, tells the AI to treat them as plain text, and from now on asks me before this session uploads anything or reads a key." |
| 1:30–1:45 | **Open the report** for that session | "What happened, what was blocked, what was not, and what to do now, for someone who is not technical." |
| 1:45–2:05 | **Lockdown: stop new actions**. Claude Code: "Add a line to the README." It is refused. **End lockdown** | "And one click for an emergency: sandboxes pause, and protected tools may only read until I end it." |

### Part 2: the sandbox from before the event (2:05 to 3:00)

`Demo.ps1` runs this part. Everything on screen is real: a real sandbox, real refusals by Windows, real network blocks. The "compromised
agent" is a scripted program, so the run is the same every take. The run is longer than 55 seconds: cut it to these scenes. If an API key
is configured, the explanations of the alerts come from Claude; without a key, they come from the fixed rules.

| Time | On screen | Say |
|---|---|---|
| 2:05–2:20 | Terminal tab: the hidden instructions, then the refused writes | "For work I do not trust there is the sandbox, which I built before the event. Here Windows itself refuses, not the agent's goodwill." |
| 2:20–2:35 | Network tab and the question about transfer.sh | "This scripted agent obeys the README. pastebin is blocked, and an unknown file-sharing site has to wait for my answer." |
| 2:35–2:50 | Alerts tab: the automatic pause | "It goes for the SSH key: access denied. A separate program, the alert watcher, pauses it on its own and explains why." |
| 2:50–3:00 | Activity record tab: **Check now** | "Every step is on record, and the record shows if someone changed it later. AgentWarden." |

### Tips

- If Guard mode's AgentWarden runs on port 7878, start the demo with `-Port 7879`.
- `Demo.ps1 -Autopilot` runs part 2 hands-free; record over it.
- Hide the console window. Use a 1440×900 or 1920×1080 browser window.
- Afterwards: end lockdown, take Claude Code's protection off again if you do not want to keep it, and delete the two folders you made.
