# AI gateway: budget and limits, and the sandbox's line to AgentWarden

This page covers two parts of AgentWarden that a sandbox talks to:

- the **AI gateway**, which forwards the agent's AI requests to Anthropic with your key and keeps
  each sandbox within its dollar budget and token limits, and
- the **`/warden/*` channel**, which the code inside a sandbox (Claude Code's hooks, the MCP
  guard) uses to ask AgentWarden "may I?".

Other parts of the gateway (the key vault, the model list, beta features and server tools, which
secrets are removed) are described in [agents.md](agents.md) and [SANDBOX.md](../SANDBOX.md).

## What it does

- **A budget is a hard limit, not an estimate after the fact.** Before a request is forwarded,
  the gateway works out the most it could cost and sets that amount aside ("reserves" it). If the
  reserve does not fit in what is left of the budget, the request is refused with a "spending
  budget would be exceeded by this request" error until other requests finish or you raise the
  budget. When the answer arrives, the real cost is booked and the rest of the reserve
  is released.
- **If only part of the request fits**, the gateway lowers `max_tokens` (and each fallback's own
  `max_tokens`) so that the most it could cost fits, as long as at least 1,024 output tokens fit.
  Below that it refuses.
- **Requests the gateway cannot put a price limit on are refused** with a plain 400 answer:
  - a Messages request without `max_tokens`,
  - `max_tokens` or `thinking.budget_tokens` (top level or in a fallback entry) that is not a whole
    number, for example `1e9`, `-1` or `"4096"`,
  - an `inference_geo` value other than `"global"` or `"us"`,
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
- **A removed secret is recorded once per conversation.** An AI program sends the whole conversation
  again with every request. The record gets one line when a secret is taken out for the first time
  and another one when more come in; what was taken out of each request is in its `api.request`
  entry (`redacted`).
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

- **Every model it may run on.** The requested model, each entry of an explicit `fallbacks` list
  (each with its own `max_tokens`, which may be higher than the top-level one), or the models of the
  provider's `fallbacks: "default"` chain. A refusal part-way through an answer is billed, and then
  the next model runs, so the gateway counts **all** of them, not just the dearest. Each later
  model is also counted as reading the earlier models' output. A fallback model the gateway cannot
  name is priced at the highest rate in its price table.
- **The prompt at the highest rate it may be billed at.** If the request contains any
  `cache_control`, the prompt is counted as a cache write (1.25x for the 5-minute cache, 2x if
  `ttl: "1h"` appears). What the provider then really reads from its cache is booked at the
  model's own lower rate: between 0.025x and 0.1x of the input price.
- **The size of the prompt.** One token for two bytes of the request as it is written, plus 1,000.
  - A picture counts as 6,000 tokens, however large its file is (the provider scales it down to
    4,784 at most). Its data is left out of the length only where the provider sees a picture: in
    an `image` block of a message or of a tool's result, as JPEG, PNG, GIF or WebP. The same data
    anywhere else, for example in what a tool was called with, is text to the provider and counts
    by its length as well.
  - A request that names one of the provider's own tools for the sandbox (`bash_*`,
    `text_editor_*`, `computer_*`, `memory_*`) counts 6,000 tokens more: the AI reads a
    description of the tool that is not in the request.
- **US-only inference.** `inference_geo: "us"` bills every token at 1.1x. The gateway also applies
  1.1x when the answer reports `usage.inference_geo: "us"`.
- **Compaction.** If the request asks for server-side compaction (`context_management.edits` with a
  `compact_*` edit), the gateway adds one extra pass at the dearest model: the whole prompt plus a
  summary of up to 128,000 tokens, and that summary is then counted as part of the prompt of the
  answer.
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

If the answer ends without a final `usage` (for example the agent disconnected
mid-answer, or you pressed Esc in Claude Code), the gateway books the most the request could have
cost, so a cut-off answer can never cost the budget less than it really cost:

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
  [agents.md](agents.md)), `redacted` and `thinking_left_out`.
- `api.blocked` with severity medium for the 400 refusals above.

## Limits (honest)

- **The prompt size is an estimate.** The gateway counts one token per two bytes of the request,
  plus 1,000. The provider's average is about 2.5 characters per token, so this is generous for
  normal text, but it is not a proven upper bound. Text made of random characters can have up to
  twice as many tokens, and a PDF with many pages in a small file even more than that. The real
  cost is always booked afterwards. Spending can then go above the budget by the difference, for
  the requests that are on their way at that moment; the next one is refused.
- **The price table is part of AgentWarden.** It was last compared with the provider's list on
  December 23, 2026. If a price changes later, or a new model costs more than every model in the
  table, the counted cost is off until you update.
- **Do not switch the removal of secrets on or off in the middle of a conversation.** If there was a
  secret in it, the text that was sent before changes, and newer Claude models then refuse to go
  on with that conversation. A new one works.
- **Sealed notes are not searched for secrets.** The AI wrote them after the secrets were taken out
  of its prompt, but if you switch the removal on later, older notes can still mention one.
- **Fallback chains are budgeted as if every model runs.** This is the true worst case, but it
  means a request with fallbacks reserves several times what it will usually cost, and a small
  budget may refuse it or lower its `max_tokens` earlier than you expect.
- **Compaction is budgeted as one pass with a summary of up to 128,000 tokens.** The size of the
  summary is not documented by the provider. If a request ever compacts more than once, or a
  future model writes a longer summary, the reserve would be too small for that request.
- **US-only inference is billed at 1.1x by AgentWarden's own price table.**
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
    conversation that contained a secret, one line per removed secret, and models without a price.
  - `cargo test -p wardend asks::` covers withdrawn questions and closed sandboxes.
  - `cargo test -p wardend sbcall::` covers the "no" answers for closed sandboxes and normal
    routing for open ones.
  - `cargo test -p warden-core pricing` covers each model's price, also for reading from the cache,
    and the 1.1x US-only multiplier.
- End to end (against a test daemon on its own port, with `tests/mock-anthropic.mjs` as the
  provider): `node tests/e2e-agents.mjs claude ...` runs real Claude Code through the gateway, and
  `node tests/mcp-e2e.mjs ...` checks, among other things, that MCP calls carrying a sandbox's
  token are refused once that sandbox's agent has exited.
