# AI gateway: budget and limits, and the sandbox's line to AgentWarden

This page covers two parts of AgentWarden that a sandbox talks to:

- the **AI gateway**, which forwards the agent's AI requests to Anthropic with your key and keeps
  each sandbox within its dollar budget and token limits, and
- the **`/warden/*` channel**, which the code inside a sandbox (Claude Code's hooks, the MCP
  guard) uses to ask AgentWarden "may I?".

Other parts of the gateway (the key vault, the model list, beta features and server tools, which
secrets are removed) are described in [agents.md](agents.md) and [SANDBOX.md](../SANDBOX.md).

## What it does

- **The budget is checked before a request is sent, not afterwards.** Before a request is forwarded,
  the gateway works out the most it could cost and sets that amount aside ("reserves" it). If the
  reserve does not fit in what is left of the budget, the request is refused with a "spending
  budget would be exceeded by this request" error. If it would fit as soon as other requests are
  finished, the error says so and tells the program to try again. Otherwise it advises a higher
  budget, or a new, shorter conversation. When the answer arrives, the real cost is booked and the
  rest of the reserve is released. This way many requests at once cannot pass the budget together.

  One part of this is an estimate: how many tokens a text has. It is generous for ordinary text, but
  text made of random characters can have up to twice as many. A program that uses this can spend
  more than the budget, but at most about twice what was left of it. This and the smaller exceptions
  are explained under [Limits](#limits-honest).
- **If only part of the request fits**, the gateway lowers `max_tokens` (and each fallback's own
  `max_tokens`) so that the most it could cost fits, as long as at least 1,024 output tokens fit.
  Below that it refuses.
- **Requests the gateway cannot put a price limit on are refused** with a plain 400 answer:
  - a Messages request without `max_tokens`,
  - `max_tokens` or `thinking.budget_tokens` (top level or in a fallback entry) that is not a whole
    number, for example `1e9`, `-1` or `"4096"` (`null` in a fallback entry is the same as leaving
    `max_tokens` out: the one of the request counts),
  - an `inference_geo` value other than `"global"` or `"us"` (or `null`, the same as leaving it out),
  - a `thread` (a conversation that the provider keeps): the request then carries only the new
    messages, and the gateway cannot see how long the rest is.
- **New Claude models work before AgentWarden knows their price.** The model you chose for the
  sandbox is allowed even if it is missing in the price table. It is then counted at the highest
  price in the table ($10 per million tokens in, $50 out), more than today's Opus and Sonnet
  models cost. Any other model without a known price is refused, unless you add it to the
  sandbox's allowed models.
- **Removing secrets does not break a conversation.** Newer Claude models seal their own notes
  ("thinking") and refuse a conversation in which a note, or something that stands before it, was
  changed. So the gateway
  - sends sealed notes and signed summaries back exactly as the provider wrote them,
  - changes the same text in the same way in every request, and
  - leaves out the notes that follow a removed secret within the same answer, because the provider
    would refuse them (`thinking_left_out` in `api.request` says how many).
- **These secrets are taken out** and replaced by a mark such as `[REDACTED:github_token]`, unless you
  switch that off for the sandbox:
  - keys in a format that one service uses: Anthropic, OpenAI and others that begin with `sk-`, AWS
    (key id, and the secret key behind its name), GitHub, GitLab, Slack (tokens and webhook
    addresses), Google (API keys and client secrets), Stripe (live keys), npm, PyPI, Hugging Face,
    SendGrid, DigitalOcean, Azure storage (`AccountKey=`),
  - signed sign-in tokens (JWT),
  - private keys (PEM, OpenSSH, PGP, age), also when the end of the file is missing,
  - the password in an address (`postgres://shop:...@db.example.com/shop`), unless it is one from a
    manual (`password`, `postgres`) or has a `$` or a bracket in it, as a variable has,
  - what stands after `password=` or `pwd=`, up to the next space or semicolon (four characters or
    more).

  Everything else is sent as it is: for example `password: ...` in a YAML or JSON file, the end of a
  password with a space in it, a key in a format that is not on this list, or a secret that is encoded.
- **Only what looks like a secret is changed, and never a name.**
  - Secrets are looked for in the texts of the conversation, of the system prompt and of the tools,
    not in the settings of a request (for example `metadata` or `stop_sequences`) and not in the
    names of fields. Your AI key is taken out wherever it stands.
  - A key that starts with `sk-` counts only where a word begins, so `task-` with a long number
    behind it stays.
  - After `password=` or `pwd=`, a value stays that is written like code or like a placeholder:
    `None`, `****`, `$DB_PASSWORD`, `os.environ[...]`, `request.form['password']`, `get_password()`, a
    name such as `db_password` or `newPassword`, and a folder after `PWD=`. So the AI can read and
    change login code.
  - This has a price. Two words in small letters with an underscore between them (`kims_dog`) are
    also how programs write a name. Without quotes, and with a bracket or a comma behind it, such a
    password stays. The same goes for a longer name with `pass`, `password`, `pwd`, `secret`, `token`
    or `key` in it (`kims_secret_dog`, `blueSecret`). And of passwords made of random letters, digits
    and signs of every kind, 1 to 2 in 1,000 look like code by chance.
  - In the other direction, a password from an example is taken for a real one
    (`POSTGRES_PASSWORD=postgres`).
  - The names of tools and the ids of calls are never changed, because the same name stands in
    other places too. If a real key stands in such a place, the request is refused with a 400
    answer that says so, and nothing is sent.
- **A removed secret is recorded once per conversation.** An AI program sends the whole conversation
  again with every request, and once more when the provider was busy. The record gets one line when
  a secret is taken out for the first time, and one for every other secret that comes later. What
  was taken out of each request is in its `api.request` entry (`redacted`). To tell one secret from
  another, the gateway keeps a hash of each in memory, made with a random key that is new with every
  start. Neither the secret nor the hash is written to disk.
- **A program cannot fill the record with requests that cost nothing.** Refused requests, wrong
  tokens, secrets that were taken out, errors of the provider and questions about the size of a
  prompt cost a sandbox nothing, so a program can cause thousands of them in a second.
  - Of each kind the first 20 are recorded one by one (of wrong tokens and of questions about the
    size only the first). While more of the kind follow, there is one entry every ten seconds: the
    last of them, with the number it stands for ("37 times within 10 seconds"). If AgentWarden is
    ended within these seconds, that entry is missing. The number of blocked requests in the
    sandbox's tab **API usage** counts each one.
  - The provider gets at most 600 questions a minute from one sandbox about the size of a prompt or
    the list of models. (Claude Code sends about 24 for one `/context` command.) After 600 requests
    within a minute that the provider answered with an error, the next ones are refused too. The
    answer then says to try again in a minute.
- **The sandbox's line to AgentWarden follows the sandbox's state.** When a sandbox is stopped,
  has exited, has not been started, was cut off from the network, or has AI access turned off:
  - every tool check from Claude Code's hook and every MCP tool check is answered "no", with the
    reason, and recorded;
  - the sandbox cannot put a new question in front of you, and an answer you give to an older
    question is not applied (it is recorded as "not applied").
  Log-only messages (for example "this tool finished") are still recorded.
- **Questions do not pile up.** If the program inside the sandbox stops waiting for your answer
  (it was killed, or it disconnected), its question disappears from the dashboard and is recorded
  as withdrawn.

## How it works

### What one request can cost

`request_cost` in `crates/wardend/src/gateway.rs` adds up, for one `/v1/messages` request:

- **Every model it may run on.** The requested model and each entry of an explicit `fallbacks` list
  (each with its own `max_tokens`, which may be higher than the top-level one). A refusal part-way
  through an answer is billed, and then the next model runs, so the gateway counts **all** of them,
  not just the dearest. Each later model is also counted as reading the earlier models' output.
- **The provider's own fallbacks** (`fallbacks: "default"`). The provider goes on with one model,
  chosen by the kind of refusal, and asks no second one. So the gateway counts the requested model
  and the dearest of those the provider may choose. A model for which there are none counts alone,
  and if the gateway does not know them, it counts one at the highest rate in its price table.
- **The prompt at the highest rate it may be billed at.** If the request contains any
  `cache_control`, the prompt is counted as a cache write (1.25x for the 5-minute cache, 2x if
  `ttl: "1h"` appears). What the provider then really reads from its cache is booked at the
  model's own lower rate: between 0.025x and 0.1x of the input price.
- **The size of the prompt.** One token for two bytes of the request as it is written, plus 1,000.
  - A picture counts as 6,000 tokens, however large its file is (the provider scales it down to
    4,784 at most). Its data is left out of the length only where the provider sees a picture: in
    an `image` block of a message, of a tool's result or of a document, as JPEG, PNG, GIF or WebP.
    The same data anywhere else, for example in what a tool was called with, is text to the
    provider and counts by its length as well.
  - A PDF: its length says little, because the AI gets the text and a picture of every page. The same
    goes for a document with citations, where the provider numbers every sentence, and for a file of
    a type that AgentWarden does not know. If the sandbox has a budget, the gateway asks the provider
    first how many tokens the prompt has. That is free. The provider gets the same prompt that it
    would get next, with the secrets already taken out, but also when the request then does not fit
    in the budget. The answer plus 5% plus 1,000 takes the place of the estimate.
  - If there is no answer within 10 seconds (longer for a large file), such a prompt counts as long as
    the model can read: 1 million tokens, or 200,000 for Claude Opus 4.5 and Haiku 4.5. With Claude
    Opus 5.6 that is $4. If it does not fit in what is left of the budget, the request is refused. The
    error says that AgentWarden could not find out what the PDF would cost, and advises to try again
    in a minute.
  - Claude Haiku 5.5 costs more per token when the prompt has more than 100,000 tokens. The higher
    price counts from half of that on, because some text has twice as many tokens as estimated.
  - A request that names one of the provider's own tools for the sandbox (`bash_*`,
    `text_editor_*`, `computer_*`, `memory_*`) counts 6,000 tokens more: the AI reads a
    description of the tool that is not in the request.
- **US-only inference.** `inference_geo: "us"` bills every token at 1.1x. The gateway also applies
  1.1x when the answer reports `usage.inference_geo: "us"`.
- **Compaction.** A request can ask the provider to summarize a long conversation before it answers
  (`context_management.edits` with a `compact_20260112` edit). The provider does so only when the
  prompt has as many tokens as the edit names, or 150,000 if it names none. From that size on the
  gateway counts each model twice: once for the summary, which reads the whole prompt and is at most
  as long as `max_tokens`, and once for the answer, which may read the summary as well. An edit of
  another `compact_*` kind always counts like that.
- **Fast mode** (`speed: "fast"`) at 2x, for each model on its own: an entry of `fallbacks` can
  have its own speed, and a model without fast mode answers at its normal price.

The real cost is booked from the provider's `usage` (per attempt, from `usage.iterations` when
present). Where the answer leaves something open, the dearer reading is booked:

- It names one speed only: that of the model that opened the stream, or, not streamed, of the one
  that answered. Every other model counts as fast if the request asked for it and the model has a
  fast mode.
- A summary of the conversation (compaction) that names no model is booked at the price of the
  requested model, which writes it.
- What was written to the cache without saying for how long is booked at the lifetime the request
  asked for.

If the answer does not say in the end what was used, the gateway books the most the request could
have cost, so it can never cost the budget less than it really cost. That is the case when

- the agent disconnected in the middle of the answer, or you pressed Esc in Claude Code,
- the connection to the provider broke after it got the request, or it answered that its time was up
  (504, 524 or `timeout_error`),
- the numbers in `usage` are missing or are no numbers.

What it books then:

- If the request runs as **one pass** (no fallbacks, no compaction) and the start of the answer
  already reported the prompt's real size, it books that reported prompt at its reported rates
  (cache reads, cache writes, plain input) plus the **full** `max_tokens` of output. One pass
  cannot cost more than that.
- Otherwise (the prompt's size was never reported, or a fallback model or a compaction pass may
  also have run and been billed) it books the **full reserved amount**.

### The `/warden/*` channel

`crates/wardend/src/sbcall.rs` checks, before routing, whether the call is a decision (a Claude
Code `PreToolUse` hook or an MCP `check`). For those, `asks::closed_reason` looks at the sandbox:
missing, not running or paused, network disconnected (revoked) or AI access off. If one of those is
true the answer is "no" with that reason, and a `tool.request` or `mcp.call` event is recorded with
`decided_by` / `by` = `sandbox_closed`. Test-lab copies are exempt: the lab controls them itself.

`asks::ask` refuses to create a question for a closed sandbox. `asks::decide` re-checks when you
answer: if the sandbox closed in the meantime, the answer is recorded with `user_allowed` but not
applied, and "always" is not saved. A drop guard removes a waiting question when its request is
dropped, and records `approval.decided` with "the request was withdrawn".

### Events

- `api.request` gains `fallback_max_tokens_budget_clamped` (true when a fallback's own
  `max_tokens` was lowered to fit the budget).
- `api.response` / settlement details gain `us_only`.
- `api.request` also has `beta_left_out` (names of beta features that were not sent on, see
  [agents.md](agents.md)), `redacted`, `thinking_left_out` and `prompt_tokens_counted` (what the
  provider answered when it was asked for the size of a prompt with a PDF).
- `api.blocked` with severity medium for the 400 refusals above.
- An entry that stands for several has their number in `repeated`. How much was sent (`bytes`) and
  which secrets were taken out (`redacted`) is added up in it.
- `api.response` has `error` when the provider sent an error or the connection broke, and a `note`
  when the most the request could have cost was booked.
- Long texts from a request are cut before they are recorded (for example a tool's name after 128
  characters, and the list of tools after 200), so that one entry stays small.
- The gateway looks for AgentWarden's planted fake keys in the request as it was sent and in what it
  says, so writing one with JSON escapes (`\u0041`) does not hide it.

## Limits (honest)

- **The prompt size is an estimate.** The gateway counts one token per two bytes of the request,
  plus 1,000. The provider's average is about 2.5 characters per token, so this is generous for
  normal text, but it is not a proven upper bound. Text made of random characters can have up to
  twice as many tokens. The real cost is always booked afterwards. Spending can then go above the
  budget by the difference, for each request that is on its way at that moment; the next one is
  refused. Because the reserves of all requests on their way fit in the budget together, they can
  cost at most about twice what was left of it: with $2 left, up to $4.
- **A PDF needs the provider's answer about its size, or a large budget.** If the provider never
  gives one, for example because the upload takes too long, a PDF is refused as soon as less is left
  than the longest prompt would cost ($4 with Claude Opus 5.6).
- **Very long decimal numbers can arrive with other last digits.** This happens to about one in nine
  numbers with 16 or 17 digits, such as `95.81463252028499`. If the AI wrote such a number into a tool
  call and a sealed note follows in the same answer, the provider refuses to go on with that
  conversation. A new one works.
- **The price table is part of AgentWarden.** It was last compared with the provider's list on
  December 23, 2026. If a price changes later, or a new model costs more than every model in the
  table, the counted cost is off until you update. The same goes for the list of models that
  `fallbacks: "default"` can lead to: the provider can change it at any time.
- **Do not switch the removal of secrets on or off in the middle of a conversation.** If there was a
  secret in it, the text that was sent before changes, and newer Claude models then refuse to go
  on with that conversation. A new one works.
- **An update can change what is taken out.** If AgentWarden recognises secrets in another way after
  an update, the same can happen to a conversation that was started before it.
- **Sealed notes are not searched for secrets.** The AI wrote them after the secrets were taken out
  of its prompt, but if you switch the removal on later, older notes can still mention one.
  AgentWarden does not check the seal itself: a program that makes one up can send a key to the AI
  provider that way. The provider refuses such a request.
- **The last part of a budget is hard to use in a long conversation.** Every request sends the whole
  conversation again, and the gateway has to count it at the price of writing it to the provider's
  cache, although it is usually read from there for much less. A long conversation can therefore be
  refused while about a third of the budget is left, or up to half of it with the one-hour cache. A
  new, short conversation can use the rest.
- **Every model on a list of fallbacks is budgeted.** This is the true worst case, but it means a
  request with such a list reserves several times what it will usually cost, and a small budget may
  refuse it or lower its `max_tokens` earlier than you expect.
- **Near the end of the budget a summary can become shorter.** The provider limits a summary by
  `max_tokens` too, so it is shorter when the gateway had to lower that.
- **Every refusal by a model is booked in full.** The provider does not bill some kinds of refusals
  that come before any output, but it says that these kinds can change.
- **A request that the provider answers with an error is booked at $0**, unless its time was up. In
  one case the provider may bill something for it all the same, and AgentWarden does not see that:
  when a fallback model ends in an error after another model refused.
- **A broken connection is booked in full.** If the provider got the request and its answer never
  arrived, AgentWarden cannot know whether it was billed. So it books the most it could have cost.
- **What is on its way when AgentWarden is ended by force is not booked**, and neither when the
  computer loses power.
- **A workspace with US-only inference as its default** costs 1.1x, and the gateway learns that only
  from the answer. If the request does not say so itself, spending can go above the budget by up to
  a tenth of each request that is on its way.
- **Claude Opus 5.6 needs the provider's normal data retention of 30 days.** With an agreement on
  zero data retention that does not include this model, every request to it is answered with an
  error (400). Choose Claude Opus 5.5 for the sandbox then.
- **Unknown `inference_geo` values are refused** rather than guessed. A new value from the
  provider will be refused until AgentWarden knows its price.
- **A cut-off answer is charged its full output allowance.** The provider does not say how much
  output it billed before the cut, so the gateway books all of `max_tokens`. A request with
  fallbacks or compaction that is cut off is charged the full reserve, which can be several times
  its real cost.
- **A request without `max_tokens` is refused.** The Messages API requires it anyway, so a working
  client always sends it.
- **The sandbox-state check is about AgentWarden's answers, not about stopping the agent.**
  Revoking a sandbox turns off its network and AI access and makes every new tool and MCP check
  answer "no", but the agent's process keeps running until you stop it. Anything it does that
  does not ask AgentWarden (and is allowed by the sandbox's folder grants) still happens.
- **A paused sandbox can still ask.** Pausing freezes the agent; a question that was already on
  its way may still arrive and wait for you.

## Tests

- Unit tests:
  - `cargo test -p wardend gateway::` covers the reservation (the size of the prompt, fallbacks
    with their own `max_tokens` and speed, cache writes, `inference_geo`, compaction), the 400
    refusals, lowering `max_tokens` to fit, and what is booked: each model at its own speed,
    summaries, cache writes without a lifetime, and answers without a final usage (reported prompt
    plus full output for one pass; the full reserve otherwise). It also covers sealed notes in a
    conversation that contained a secret, which keys are taken out, what is a password and what only
    looks like one, and models without a price. The formats of the keys have their own tests
    (`cargo test -p warden-core secretscan`).
  - Its part `whole_way` sends requests through the real gateway to a pretend provider: the
    provider's own fallbacks, a summary below and above its size, the count for a PDF (also when
    there is no answer, or AI access ends meanwhile), 30 PDFs at once that nobody counts, answers that
    break off or have no readable numbers, when waiting is advised, `null`, names and ids, one line
    per removed secret, a planted key written with escapes, floods of requests that cost nothing, and
    the size of the record.
  - `cargo test -p wardend asks::` covers withdrawn questions and closed sandboxes.
  - `cargo test -p wardend sbcall::` covers the "no" answers for closed sandboxes and normal
    routing for open ones.
  - `cargo test -p warden-core pricing` covers each model's price, also for reading from the cache,
    and the 1.1x US-only multiplier.
- `node tests/gateway-e2e.mjs` (part `gateway` of `tests/all.mjs`) runs the built service with real
  sandboxes and a pretend provider. Among other things, a budget of $1 lets none of 20 requests
  through that arrive at the same time, each with 2.3 million characters that call themselves a
  picture. A PDF counts with the size that the provider names, and of 20 small PDFs that come at the
  same time, and that the provider does not count, a budget of $5 lets one through.
- End to end (against a test daemon on its own port, with `tests/mock-anthropic.mjs` as the
  provider): `node tests/e2e-agents.mjs claude ...` runs real Claude Code through the gateway, and
  `node tests/mcp-e2e.mjs ...` checks, among other things, that MCP calls carrying a sandbox's
  token are refused once that sandbox's agent has exited.
