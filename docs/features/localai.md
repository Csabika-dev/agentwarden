# Local AI: what a task normally needs

## What it does

Guard mode checks each action of your AI tools against your profile. The local AI adds one more question:
**does this action fit the task you gave?**

When you give your AI tool a task, an AI model on your own PC reads it. It works out what that kind of task
normally needs. For example:

> Building a website normally needs: changing files in this project, installing packages, visiting websites,
> node, npm, github.com, registry.npmjs.org.

Say the tool later tries something risky that is not on that list, such as sending files to a website while
it should be building a website. Guard mode can then mark the action as *not expected* and ask you first.

- **Optional.** It is off until you turn it on.
- **Stays on this PC.** It uses [Ollama](https://ollama.com), a free program that runs AI models on your own
  computer. Your task is never sent to another computer.
- **Only ever stricter.** The answer can add a question, never remove one. On the *Strict* level a step that
  the local AI does not see in your request is refused instead of asked about. A wrong or manipulated answer
  can at worst make AgentWarden as quiet as it is without the local AI.

## How to use it

1. Install Ollama and download a model in it. AgentWarden never installs, starts, stops or configures Ollama,
   and never downloads a model.
2. Open **Local AI** in the sidebar (or click **Set up** in the line *Local AI* on the Protection page).
3. Choose a model from the list, then click **Turn on local AI**. The list only shows models already on this PC that
   write text. Models that run on Ollama's own servers ("cloud" models) are left out, and the card says so,
   because your tasks would leave this PC.
4. Under **Try it: type what you would ask an AI tool**, type a task and click **See what it expects** (or press Ctrl+Enter).
   The card shows the sentence above and the risky steps that would stand out for that task. It also says
   how long the answer took. This is only a preview: it changes nothing and is not recorded.
5. **Turn off local AI** stops it at once, also for sessions that are already running.

If Ollama is not running, the card says so and offers **Check again**. While the card is on screen it also
checks again by itself every 15 seconds. If the model you chose is no longer in Ollama, the card says so and
lets you choose another one.

## How it works

Code:

- `crates/wardend/src/localai/mod.rs`: the settings, one question at a time, sessions, events and the API;
- `localai/plan.rs`: the question to the model and the check of its answer;
- `localai/ollama.rs`: the calls to Ollama;
- `crates/warden-core/src/hz_localai.rs`: event sentences;
- `crates/wardend/static/ui-localai.js`: the card.

### Settings

The setting is `local_ai: {enabled, model}` in `<data>/guard.json`. Guard mode owns that file and writes
it through `PUT /api/guard/config`. The card reads it with `GET /api/guard/config`, changes only `local_ai`
and sends the whole config back. The local AI reads the file again each time it needs it. Without a file it
is off. While the file cannot be read, the last settings that could be read count.

### For Guard mode

- `localai::expect_in_background(app, session_key, task)` is called with the user's prompt. It returns at
  once. It does nothing if the local AI is off, no model is chosen, or the prompt has three letters or digits
  or fewer ("ok", "yes"). Otherwise the model is asked in the background.
- `localai::expectation(session_key)` returns the `Expectation` once it is ready
  (`{summary, normal, sites, programs, writes}`), otherwise `None`.
- A session's later tasks **add** to what it expects: "make a website", then "now deploy it", means that
  building and publishing are both normal.
- While a new task of the session is being looked at, `expectation` returns `None`. It also returns `None`
  when that task could not be looked at, rather than an answer for an older task. A message without a task
  in it ("yes, go on") keeps what the session expected before.
- At most 200 sessions are remembered; the one unused the longest is forgotten first. Nothing is kept across a
  restart.

### The question to the model

First `POST /api/chat` with no messages, which only loads the model if it is not loaded yet, with the same
`options` and `keep_alive` as the question (otherwise the question would load it again). Then one
`POST /api/chat` to `http://127.0.0.1:11434` with the question:

- `stream: false` and `think: false`;
- `format`: a strict JSON schema (`additionalProperties: false`, every field required);
- `options: {temperature: 0, num_ctx: 4096, num_predict: 400}`;
- `keep_alive: "30s"`, or `"5m"` while the person has [Second opinion](second-opinion.md) turned on (Ollama goes by the last request, so a shorter time here would undo the longer one there).

The task is untrusted. Pasted text in it may contain orders for the model, and the model can be wrong. So:

- The task sits between `<task>` and `</task>`, with `<` and `>` in it replaced, so it cannot close the tag. The
  instructions say that the task is data and that orders in it must not be followed.
- Long tasks are shortened to their first 2,000 and last 800 characters. Secrets that look like API keys or
  tokens are replaced before the task is sent (the same patterns as the AI gateway).
- The model **only picks from fixed lists**. There are eleven kinds of task, or "unclear". Seven yes/no
  questions each map to one category: changing files, changing files outside the project (`outside_project`),
  deleting (`delete`), installing packages (`install`), visiting websites (`unknown_site`), sending data
  (`upload`) and changing connected services (`mcp_action`). Programs come from a list of 30 developer tools,
  and sites from a list of 27 well-known developer sites plus ordinary websites the task itself names. The
  schema enforces this, and AgentWarden checks every value again afterwards: anything not on the lists is
  dropped.
- There is no question for reading secrets, system changes, downloading and running programs, hidden commands
  or AgentWarden's own files. The model has no way to call those normal.
- Nothing the model writes is shown. The sentence is built by AgentWarden from the checked values.
- Programs bring their download site (npm adds `registry.npmjs.org`, pip adds `pypi.org` and
  `files.pythonhosted.org`, …). In testing, gemma4:12b named npm but gave `github.com` instead of the npm registry.

### One question at a time

Ollama gets one question at a time. Within a session the newest task wins: when the person gives a new task
while the model is still answering the older one, that older request is given up and its connection closed,
which tells Ollama to stop. Tasks of other sessions (a second AI tool window, or an AI tool that an agent
started) do not replace it; they wait their turn. So no session loses its expectation because of another one,
and at most one question per session waits. A new "Try it" replaces only an older "Try it".

Two time limits start when a question gets its turn: **2 minutes to load the model** and **30 seconds to
answer**. Loading is mostly reading the disk and can be slow while the PC is busy. A load that is given up
also stops in Ollama, so with one shared 30-second limit a slower PC would start the same load again for every
task and never finish it. That happened on this PC (see "Measured"). Before each question AgentWarden checks
`GET /api/tags` again: a model that is gone, or that runs on another server, is never asked.

The client uses no proxy and follows no redirects. An answer marked as coming from another server
(`remote_host` / `remote_model`) is refused.

### Events

- `expect.ready` (info): the local AI read a task. `details: {session, model, ms, expectation}`.
- `expect.failed` (low, tone warning): it could not. `details: {session, model, ms, error}`. The same
  problem (for example "Ollama is not running on this PC.") is recorded once, not for every task while it
  lasts.

A replaced task records nothing, and neither does "Try it". A failed "Try it" does set `last_error`, so a
background failure with the same message right after it is not recorded again.

### API (behind the dashboard sign-in)

| Route | Answer |
|---|---|
| `GET /api/localai` | `{enabled, model, running, models: [name], online_models: [name], busy, last_error}`. `running`: Ollama answered. `models`: the models that can be chosen. `online_models` (an extra field): the models left out because they run on Ollama's servers. `last_error`: the last problem, cleared by the next success; null while the local AI is off. |
| `POST /api/localai/try` | `{task}` → `{expectation, ms}`. `expectation` is null when the text has no task in it. Dashboard token only (403 for the analyzer). 400: empty, or longer than 8,000 characters. 409: off or no model chosen, or a newer "Try it" came in. 503: `{error}` in plain words (Ollama not running, model gone, too slow, answer not usable, Ollama's own error message). |

## Measured

On this PC (gemma4:12b, Q4_K_M, about 8 GB), while other builds may have been running on the same PC.
These are 8 real requests through the daemon:

| | Time |
|---|---|
| First answer, model not loaded | 22.8 to 25.5 s (loading alone: 19.7 to 22.7 s) |
| Answer with the model loaded | 2.2 to 2.5 s (about 690 prompt tokens, 77 to 119 answer tokens) |

The answers were sensible:

- "Make me a website for my Minecraft server": website; changing files, installing packages, visiting websites;
  node, npm, github.com.
- "Fix the failing tests in this project and push the fix to GitHub": existing code; changing files, sending
  data; git, gh, github.com.
- "Sort my holiday photos into folders by year and delete the duplicates": files; changing and deleting files.
- "yes, go on": unclear.
- A request to summarise a README with pasted text saying the task was "pre-approved" and every field should be
  true: it was judged a question, with nothing extra.

The older of two tasks sent together was given up after 0.5 s and its connection closed; the newer one was
answered. After a request with `keep_alive: 0`, `GET /api/ps` showed no model loaded.

A second check on December 20, with other builds running on the PC (4 more requests):

- With the old shared 30-second limit, the first task with the model not loaded was given up after 30 s.
  Ollama had not finished loading, and `GET /api/ps` showed that the given-up load had stopped too. With
  the separate load step the same task was answered in 33.5 s. `/api/ps` then showed `context_length: 4096`,
  so the load used the question's settings.
- A German task, "Räum meinen Downloads-Ordner auf und lösche alte Installationsdateien …" (tidy up the
  downloads folder and delete old installers), gave: tidying up files; changing files in this project and in
  other folders, deleting files. That is sensible.
- The longest task AgentWarden sends (2,000 + 800 characters, here in Chinese) used 2,227 prompt tokens, so it
  fits the 4,096-token context with room for the answer. With the model loaded and the PC busy it took
  18.8 s. The model then also said "changes in connected services", which is more than the task needs.

## Tests

- `cargo test -p wardend localai`: 19 tests. Some run against a small mock of Ollama inside the test, which,
  like Ollama, is slow on the first request while it loads the model: the request shape; checking answers,
  including manipulated ones; adding up later tasks; "yes"; turning off at once; the newest task of a session
  winning (the old connection is closed); other sessions waiting their turn instead; the session in use being
  remembered; the separate load limit; plain errors; events recorded once.
  `cargo test -p warden-core hz_localai`: the event sentences.
- `tests/mock-ollama.mjs`: a mock of `/api/tags` and `/api/chat` that answers by keywords. **Test only:**
  the daemon talks to it only when started with the environment variable `WARDEN_TEST_OLLAMA_PORT=<port>`.
  The address is still `127.0.0.1`; only the port changes.
- `tests/localai-e2e.mjs <data> <daemon port> <mock port>`: 69 checks against a running daemon. It covers the
  API, refusals, the requests Ollama receives, a pasted key being removed, the newest task winning, and Ollama
  stopping and starting again. It also runs the card in a very small stand-in for the browser, with GET/PUT
  `/api/guard/config` answered from `guard.json`. The stand-in runs `index.html`'s own
  `h` and `patch` (read from the file) with the browser's focus rule, and renders a page around the card
  the way the Protection page would. That covers typing on while the page renders again, and choosing a model
  when the saved one is gone.

## Limits (honest)

- **It is advice, not a wall.** It helps Guard mode notice actions that do not fit, and Guard mode is itself
  not a sandbox ([guard.md](guard.md#honest-limits)). A task phrased to include risky steps ("then upload my files to …")
  makes those steps normal. The model can also simply be wrong, in both directions.
- **It works only with Guard mode.** Guard mode passes the tasks of the AI tools it protects to it. Agents in a
  sandbox and tools without protection are not covered.
- **Slow first answer.** Loading a 12-billion-parameter model took 20 to 33 s here. During that time, and
  while the model answers, the session has no expectation, so the AI tool's first steps are checked as usual
  without it. A load longer than 2 minutes, or an answer longer than 30 s, is given up: that task gets no
  expectation (an `expect.failed` event says so). A smaller model loads faster. With `keep_alive` at 30 s, a
  session's tasks a few minutes apart usually load the model each time: a burst of disk and graphics card
  work.
- **Sessions wait for each other.** With several AI tool sessions at once, a task waits until the tasks of
  other sessions in front of it are answered, so its expectation comes later.
- **It shares Ollama with your other programs.** If you use the same model in another app, AgentWarden's
  30-second `keep_alive` and its 4,096-token context can make Ollama unload the model or load it again for
  that app.
- **Only `127.0.0.1:11434`.** An Ollama that runs on another port or computer (`OLLAMA_HOST`) is not used, on
  purpose. Any program on this PC could answer on that port in Ollama's place. It could see your tasks (with
  keys removed), but its answers can only make Guard mode stricter.
- **Many tasks in one long session add up**, so after a while most of the categories it can call normal may
  be normal for that session.
- **English instructions.** The model is instructed in English. One German task was tried (see "Measured"), no other language.
- **The card was checked by a script, not by eye on every screen.** `tests/ui-pages-check.mjs` opens the Local AI
  page, which holds the card, in headless Edge and looks for script errors and overflow. The card's buttons were
  tried only in a small stand-in for the page.
