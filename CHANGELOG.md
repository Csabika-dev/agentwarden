# Changes

What is new in each version, in plain words. The full list of commits is on
[GitHub](https://github.com/Csabika-dev/agentwarden/commits/main).

## After 0.3.0

- **AgentWarden has a licence:** the [GNU General Public License, version 3](LICENSE). It also covers the 0.3.0 downloads.
  The next downloads have its text inside.

## 0.3.0 (December 24, 2026)

### Security fixes: please update

- **A delete with wrong quotes was asked about, but with the wrong folder in the question.** PowerShell ends a text at `\"`.
  So `cmd /c "rd /s /q \"%CD%\old\""`, which was meant to delete one folder, deletes the whole drive. AgentWarden asked, but
  named the folder, and about a similar line (`del /s /q \"*.tmp\"`) only Strict asked. Now it reads such a line as PowerShell does.
- **Deleting a whole drive, your whole home folder or every user's files is now always blocked** when AgentWarden sees such a
  command, in every level, under Custom and during a pause. Before, that was so only where AgentWarden's own files were in it: for `rm -rf /` or `rd /s /q \` one yes
  was enough. If you really want it, do it yourself.
- **`Start-Process` with a list hid what it starts.** Of `Start-Process cmd -ArgumentList '/c','rd /s /q C:\'` AgentWarden read only the
  first word of the list, so nobody was asked. Now it reads all of them.
- **A "No" to a push was saved like a "Yes".** When you refused a push to a new address, AgentWarden still remembered
  the address, so the next push there went through without a question. Now a "No" remembers nothing. On the first start,
  0.3.0 forgets the addresses that an older version saved, and says so under Settings, because it cannot tell which of
  them you really allowed.
- **Half an emoji in a message switched the check off.** A program that cuts a text in the middle of an emoji leaves half
  of one. AgentWarden could not read such a message, and the step went ahead unchecked, in every AI tool. Now the message
  is mended and checked like any other. One that still cannot be read is asked about or refused, never let through.
- **Another program on AgentWarden's port could answer your AI tools in its name.** Once AgentWarden had ended, any program
  on the computer could listen there, read what your AI tool was doing and say that every step is fine. Now AgentWarden has
  to prove who it is before the helper program tells it anything.
- **Any program could switch the checks off by keeping AgentWarden's port busy.** With a few hundred connections at once,
  your AI tool was not let in, took AgentWarden for closed and went ahead without a question, for example with reading an
  SSH key. Now it tries again, and a risky step that gets no answer is asked about or refused.
- **Settings that could not be read turned into the standard ones without a word**, for example a file that a backup
  program held open or that was saved in another format. Strict and your protected folders were gone, and the light stayed
  green. Now the last readable settings stay in use, the light is yellow, and your file is never written over. The light
  also tells when your "not trusted" marks, the security memory or the choice for Second opinion could not be read.
- **When a project switched the checks off, the light stayed green.** Claude Code runs no checks in a project whose own
  settings say `"disableAllHooks": true`, and it ignores your whole settings file when there is a mistake in it.
  AgentWarden cannot prevent that. But now the light turns yellow and names the project, the file and the line, or says
  why it cannot be sure. If you want it that way, one click says so.
- **The activity record could be taken away while AgentWarden was running,** and every later entry was lost with it. On
  Windows its files can no longer be deleted, moved or replaced then. On Linux and macOS, AgentWarden writes the record
  again with every entry and turns the light red.
- **A changed record could still be called "unchanged"** by an export or an incident report while the light was red, or
  the other way round. Now they all say the same, and what was found stays until you say that you know about it. If
  entries were changed in more than one place, that is said too.
- **A folder two steps up counted as "next to the project" on the Casual level.** When your request was about deleting,
  `rm -rf ../../Documents` went ahead without a question. Now it is asked about.
- **Ways to read a key without a question**, for example with a variable (`K=~/.ssh/id_rsa; cat $K`), in a loop over the
  folder, with a comma where the Windows command prompt takes one for a blank (`type,.env`), or by asking the program that
  keeps the login (`gh auth token`). There were also ways to send a file away and to start a downloaded program. Our test
  holds 230 risky actions that today's documents promise to notice: 0.2.1 missed 85 of them, this version misses none.
- **A file that one command downloaded could be run by the next without a question.** AgentWarden saw nothing wrong with
  `curl -o setup.sh https://...`, nor with `bash setup.sh`. Now it remembers which files a session downloaded, and asks
  before one of them is started. Strict blocks it.
- **What stood behind a command inside a command was not read.** In `cat $(echo) ~/.ssh/id_rsa` nobody noticed the key.
  Now such a line is read to its end. So are commands inside a longer text (`<<EOF`), behind a comment, or written with
  the curly quotes and long dashes of a web page.
- **Deleting or sending in a roundabout way went unnoticed:** a packing program that removes the files it packed, a
  command that `git` is told to run for you, or a command that hands your computer to somebody else. Now each is asked
  about like the plain command.
- **Words of the AI could count as your request.** Claude Code passes on two more things the way it passes on what you
  type: its note that a background command has finished, with a name the AI chose, and prompts the AI scheduled for
  itself. Both could widen what a task was allowed to do. Now only your own words can.
- **A file you made yourself could be taken for the AI's.** You refuse a new file, then make one of that name yourself: a
  later delete of it was not asked about, and it was not saved first. Now it is.
- **The spending limit of a sandbox could be passed.** Text that called itself an image was hardly counted. In a test with
  a limit of $1, 20 such requests went through that would have cost $73. Now none does: only real pictures count as pictures.
  Many PDFs at once, small files with many pages, were counted far too low as well: with a limit of $5, requests for $101
  went through. Now a PDF that nobody could measure counts as the longest one the model can read, and the same test ends
  at $1.81. Prompts made of random characters can still go over a limit, by at most about what was left
  ([why](docs/features/gateway.md#limits-honest)).
- **A protected folder that is a link was open to a tool's own Read, Write and searches**, for example a folder you moved
  to a second disk. Now it is protected under both names.
- **Undo could write through a link.** When a program had put a link where a folder was, Undo wrote the file to the place
  the link leads to. Now it refuses and says why.
- **A folder that AgentWarden may not look into counted as empty.** A delete of it went ahead as "everything is saved".
  Now you are asked, and the question says that it cannot be undone.
- **AgentWarden could be ended by a few unusual commands**, for example with `.Kill()` on its process. Now every way we
  know is blocked, for the programs, the service and the entry that starts it.
- **A key inside an address could end up in a question and in the record**, for example in
  `git push https://<key>@github.com/me/x`. Now everything in front of the `@` is hidden.
- **A very long command was checked only up to a certain point,** and one nested very deeply could end the program that
  answers. Now AgentWarden asks about a command that it cannot check to the end, and Strict refuses it.
- **A yes to a command with many steps also counted for another one** that began with the same six steps, and a yes to a
  very long address for every other that began like it. Now it counts for that command, or that address, only.
- **A risky step could pass when AgentWarden was too slow to answer** in Codex, Copilot, Gemini CLI and other tools. Now
  it is refused. And a "no" that AgentWarden's helper program gives by itself, for example during a lockdown while
  AgentWarden is closed, now has the form that each tool understands: Antigravity, Cursor and Grok could go on after it.
- **A file could be named so that its name read like a sentence of AgentWarden's,** such as "AgentWarden checked this
  file". Now a name that an AI tool chose stands in quotation marks, and nothing in it can end them.
- **On Linux, the link that signs in to the dashboard could end up in the system's log**, where administrators of the
  computer can read it. This happened only with "start when I log in". Now the link is shown only in a terminal.
- **On Linux in a virtual machine, a sandboxed agent could talk to the computer the machine runs on,** over a kind of
  connection made for that (vsock), which the closed network does not hold back. Now it only gets the kinds it needs.
- **Undo was promised for files that were not saved.** Where a delete got its files from a list or a pattern that each
  shell reads in its own way (`ls sub | xargs rm`, `[!a-z]*` in PowerShell), AgentWarden could save the wrong files and still
  say that Undo brings them back. Now it promises Undo only where it is sure, and says so where it is not.

### New

- **Guard mode on Linux and macOS.** The same checks, questions, saved copies and Undo as on Windows. Tried on GitHub's
  machines with the real Claude Code and a stand-in for its AI: Ubuntu, a Mac with an Intel chip and one with an Apple chip.
- **Downloads for Linux and macOS**, for Intel, AMD, ARM and Apple chips. You need no Rust and no compiler:
  [how to install](docs/INSTALL.md#linux-and-macos).
- **Fake package names.** AgentWarden knows thousands of well-known packages from npm, PyPI and crates.io. Installing one
  is quiet on the Casual and Developer levels. A name that only looks like one (`reqeusts`) is always asked about, and the
  question says what it looks like. So is a package from another place than the registry, such as somebody's GitHub page.
- **Site names on the Connections page:** on Windows a connection shows its site first (`github.com`), with the address
  and the program beside it. AgentWarden asks Windows only about sites it already knows and never reads which ones you
  visited.
- **The local AI's second opinion asks whether you wanted this.** Before, it warned about nearly everything. Now a step
  you asked for gets no warning ([measured](docs/features/second-opinion.md#measured)).
- **Codex, GitHub Copilot CLI and Gemini CLI were tried with the real programs** (with a stand-in for their AI). Most of
  what did not work was fixed; the rest is [listed](docs/features/integrations.md#limits-honest). Each tool now has a list
  of what is left to do after "Protect".
- **[Try it in your browser](https://csabika-dev.github.io/agentwarden/):** the real rules on a pretend computer. Type
  what an AI tool might do and see the answer. Nothing is sent anywhere.
- **The newest Claude models in sandboxes:** Claude Opus 5.6 is the new default. A model that is newer than AgentWarden
  works too, and is counted at the highest known price until you update.
- **AgentWarden starts with Windows** after the first install. You can turn that off in the menu of its icon.

### Better

- **The Protection page** says one thing at a time: a light, what waits for you, and your sessions with Undo. The
  dashboard always opens there, not on a sandbox, and a page that you load again stays where it was.
- **Questions** say who wants to do what, why it is asked, and what cannot be undone. They show the whole command. A
  double click or a held Enter key can no longer answer a question you have not read.
- **Codex and Gemini CLI, too, tell you when a session starts that AgentWarden is off.** Before, only Claude Code did.
- **One warning is one row.** When several sessions work in a folder where hidden instructions were found before, one
  click clears the warning in all of them. A second button says that it was a false alarm, and names the files that this
  covers. When a session reads one of them again, you hear nothing of it until something in it changes. The AI is still
  told not to follow what it says.
- **"Without installing anything"** in your request is taken at its word: AgentWarden then asks about packages it would let
  pass otherwise. The same goes for "don't delete anything".
- **Fewer questions about ordinary work:** of 370 ordinary actions in our test, the Casual level asks about 27.
  Version 0.2.1 asked about 95 of the same ones. On Casual and Developer, one yes to a project's `.env` file counts for the
  session.
- **The Casual level asks before a delete outside the project,** and before one whose files it cannot save first. Taking
  back your changes to single files with `git restore` needs no question: they are saved, and Undo brings them back.
- **A tool that your project already has** is no longer called an install on Casual and Developer when an AI tool runs it
  with `npx`. If there is a question, it says what the tool does, or that AgentWarden does not know.
- **The start is fast** with a long record: 0.4 seconds instead of 17 with 600,000 entries. It also needs less than half the memory.
- **The spending limit counts better:** text that Claude reads from its cache is counted at each model's real price (it
  was up to four times too high), and a PDF as the provider counts it. Eight questions about a 500 kB PDF now fit into $2;
  before, it was one. A conversation that uses Claude's fallback models or its own summaries gets much further too.
- **More kinds of keys stay out of what a sandbox sends to its AI,** and so do passwords in addresses. Code that only
  handles a password, such as `connect(user, password=creds.password)`, is no longer cut up on the way.
- **The activity record and the API usage page count everything the AI read.** An entry could say "It read 4 tokens" when
  it was 30,004, because text from the AI's cache was left out. When an answer broke off, or when the spending limit allows
  only a shorter one, the entry says so.
- **One key is one line in the record.** An AI program sends its whole conversation again with every request; a removed
  key was recorded each time and lowered the sandbox's trust score each time.
- **A program cannot flood the record** with refused connections and requests: after the first 20, one entry every ten
  seconds says how many there were.
- **Sandbox pages:** what is going on comes first; eight tabs instead of fourteen; alerts say what happened, why it matters
  and what is left to do.
- **Phones, zoom, keyboard and screen readers:** every page was checked at 390 pixels, in light and dark. In half a window
  the top bar no longer cuts off the notice about a waiting question.

### Fixed

- `yarn` on its own, `npm clean-install`, `go run …@latest`, and installs through `corepack` or `deno add` now count
  as installs. Before, they went ahead without a question, on the Strict level too.
- The incident report no longer lists a stopped theft under "What got through". It counts a step you refused in the AI
  tool's own window as refused (it said "allowed"), a step you allowed once instead of twice, and the files that a command
  deleted (it said "No files were changed"). A file is one file, whether a tool writes its path with `\` or with `/`.
- On Linux, a program that failed in a sandbox could be recorded as if it had worked. A program that a shell starts in its
  own place (`exec`) was missing from the record, and nobody looked at its command.
- On Linux inside Windows (WSL), and wherever a part of `/usr` is a disk of its own, no sandbox started. Now it does.
- On a Mac with the whole Xcode, `cc` and `make` work in a sandbox. Before, they asked you to agree to Xcode's licence, even
  when you had.
- Claude Code in a sandbox on Windows is no longer paused at its first command as if it ran a hidden script. The script is
  Claude Code's own: it reads each command before it runs. The alert watcher now reads the whole script and knows it. Any
  other hidden script still pauses the agent.
- Claude Code works in a sandbox without a project folder, too. Before, on Windows, it could not write a file, and its
  commands ended with "Access is denied".
- An ordinary build, or a few quick commands, no longer pauses the agent. The alert for many new programs comes from 100
  within 10 seconds (before: 20), once in a run and without a pause, and what Claude Code starts by itself does not count.
  "Many files deleted" leaves out the sandbox's own temporary files and folders that a command makes again, such as
  `node_modules` and `target`.
- Files that come with a package are no longer reported as your secrets, for example `credentials.js` in `node_modules` or
  `cacert.pem` in a virtual environment. Your own files with such names still are.
- **PowerShell in a sandbox** finds its own commands on computers with many extra modules too. There, every command of
  Claude Code took up to 42 seconds and then failed.
- Everyday work with many files no longer looks like ransomware or a mass deletion to the alert watcher: `git add`,
  `checkout`, `stash`, `pull` and `gc`, `git clone` on Windows, `pip install` in a virtual environment that is not called
  `venv` or `.venv`, and `make` on a Mac. Before, they paused the agent.
- On Linux and macOS, a suspicious command of Claude Code in a sandbox could be over before the alert watcher saw it. Now
  its commands are checked before they run.
- With another address for the AI (`WARDEN_UPSTREAM`) the alert watcher uses it as well. Before, it asked the usual one.
- An agent that you stop, or that ends, takes its open questions with it. Before, they stayed on the page, and a late
  "Always allow" still put the site on its list.
- An agent that cannot start says why in plain words ("Windows did not find the program ..."), on its page and in the
  activity record, and what you can do. Before, it was a system error, and the record had nothing about it.
- An agent whose program ended with an error is no longer reported as "Nothing worrying was recorded", and one that ended
  by itself is no longer called "Stopped" after a restart of AgentWarden.
- When steps of Claude Code in a sandbox did not work, its page says how many. If none worked, there is no green tick.
- Cutting an agent's network yourself no longer raises the alert "Repeated blocked network attempts" about it.
- "STOP ALL AGENTS" in a tab that is no longer signed in says so and names another way. Before, nothing happened.
- Lockdown says what to do with a question that is already open in an AI tool: answer it there with "No". AgentWarden
  cannot close it. If you say yes, the record now says so.
- When eight questions of a session are open, the next step is refused, and now you read why. Before, it said that you had
  not answered in time.
- After a change to Strict or back, a tool that AgentWarden was still checking counted as unprotected, also for "STOP ALL
  AGENTS". Now it counts as what it is, and one button writes its check again for the new level.
- The demo leaves the AI tools you use alone and says so. Before, it could make them ask the demo instead of the
  AgentWarden you have installed.
- A tool whose check starts another copy of AgentWarden says so, and whether that copy is running.
- The line about what a task may do, and the description of the Strict level, promised questions that did not come. They
  now say "bigger deletes" and "unknown packages" where small deletes and well-known packages go ahead.
- A path to a program that does not exist is said when you make the sandbox, not when you start the agent.
- AI add-ons no longer lists AgentWarden's own safety skill as something to look at.
- Rules that you changed and did not save are kept while the page is open, also when a website is allowed meanwhile, and
  "Save changes" stays in view.
- After an AI tool has read hidden instructions, every question in that session says so first. Before, the question right
  after them did not mention it. In Claude Code, one line names the place where they were.
- While AgentWarden is closed, Cursor gets a clear "go on". Before, it got an empty answer, which by Cursor's
  documentation stops a step.
- The incident report can be read in a narrow window.
- When you sign out of Windows or shut it down, AgentWarden writes its last entry first. Before, the record ended in the
  middle, as if something had stopped it.
- When the activity record cannot be opened, for example because another program is using it, AgentWarden names the file
  and says what to do. Before, it was "Access is denied" and nothing else.
- The record no longer says "You" for what the security test did with its own sandbox.
- A Claude Code that is too old for the checks says so in its row before you click "Protect", not after.
- In Claude Code, the line about what a task may do now says that it comes from AgentWarden. During a pause or a
  lockdown it says that first: until then, nothing in it is asked, or allowed.
- A question that you did not see in time says so in the AI tool's window ("You were asked on the AgentWarden page and did
  not answer in time"). Before, it read as if you had said no.
- "Allow once" means once. Before, that yes also let later steps of the same kind go ahead in the same task. A question says
  "for the rest of this task" only where the yes counts that long.
- A full disk no longer leaves empty files behind in AgentWarden's folder. Old ones are removed at the next start.
- Taking a key out of a conversation no longer changes Claude's own sealed notes. The newest models refuse to go on when
  a note was changed.
- Long decimal numbers reach a sandbox's AI exactly as they were written. Before, about one in nine numbers with 16 or 17
  digits arrived with another last digit, and the newest Claude models could then refuse to go on with that conversation.
- A newer Claude Code that sends feature names AgentWarden does not know keeps working in a sandbox; before, every request
  was refused.
- A damaged sandbox keeps its place in the menu and says what is wrong, instead of disappearing.
- Copies for Undo are never thrown away while the session that made them is still running.
- Undo brings back files with a `$` in their name (`routes/$id.tsx`), and all those that `find ... | xargs -I{} rm {}`
  deletes. Before, no copy was made of the first, nor of the second in deeper folders.
- In a sandbox, harmless names such as `mcp__task-manager__create_task_with_a_long_name` are no longer taken for a key and
  cut out.
- On Linux and macOS, setup no longer takes another program on AgentWarden's port for AgentWarden, and sends it nothing.
- `wardend` refuses an option it does not know. Before, it ignored a mistyped `--port` and started on the usual port.

## 0.2.1 (December 23, 2026)

- **Undo changes** did not always appear on the Protection page after you allowed a delete. The copies were always made;
  only the button was missing.

## 0.2.0 (December 22, 2026)

The first download for Windows: Guard mode, the Protection page, lockdown, the attack lab, sandboxes on three systems, and
the setup with a tray icon.
