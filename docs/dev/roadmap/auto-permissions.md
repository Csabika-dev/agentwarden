# Automatic permissions: the task decides what the agent may do

Requested on Dec 20, 2026: "local AI that thinks about what permission it's gonna need, and
enforces it, so you don't need to set it up manually."

## What exists (part L, merged)

`crates/wardend/src/localai/plan.rs` turns a task into a fixed, structured answer: one kind of
work (`website`, `fix`, `publish`, ...) and yes/no needs (`changes_files_elsewhere`,
`deletes_files`, `installs_packages`, `visits_websites`, `sends_data`,
`uses_connected_services`, ...), each mapped to a Guard `Category`. The model only picks from
these lists. It cannot say that reading secrets or changing the system is normal. Today the
answer is advisory: a risky action that does not fit gets the extra finding `Unexpected`.

## What to build

1. **A permission plan per task.** When a session's task arrives, the plan is the set of
   categories the task needs. It is shown once, in one line, in the tool's own UI where the hook
   allows it and on the Protection page: "For this task: edit files in this project, install
   packages, no deleting, no uploading".
2. **Enforced, stricter only.** Any action whose category is outside the plan is not allowed
   silently. It is asked about (Casual and Developer) or refused (Strict), even where the
   profile would normally allow it quietly. Anything the profile already asks about or refuses
   stays that way. The plan can never allow what the profile does not. Fixed rules always win:
   secrets, system changes, hidden commands and injection taint are never part of any plan.
3. **No setup.**
   - With no local AI, a fixed planner reads the task with the same lists (keywords per kind and
     need, in English first). It errs toward a smaller plan, so it can only make things stricter.
   - With Ollama present, easy setup offers the model already installed (detected read-only,
     never downloaded, started or configured) and it takes one click to use it.
   - The model's answer replaces the fixed planner's only by narrowing it further, or by adding
     needs the person then confirms with one question.
   - The plan is never tied to one model. The order is: fixed planner (always, instant, private),
     then local AI if present, then, only if the person opts in, a small cloud model through
     their own AI key. The cloud model receives only the prompt text, after secrets are
     redacted, and it can only narrow the plan or propose needs, like the local AI.
   - The plan is built only from the person's own prompt (the tool's prompt-submit hook), never
     from the agent's replies, tool output, files or web pages. Text injected into those can
     therefore never change what the task is allowed to do.
4. **Widening is the person's.** "Allow for this task" on a question adds that category to
   this task's plan only. A new task starts a new plan. Nothing learned ever widens a plan.
5. **Sandbox mode.** The plan picks the grants: a question or research task gets the project
   read-only, and a task that changes files gets it read-write. Grants never go beyond the
   folder the person chose.
6. **Records.** `guard.plan {session, source: fixed|local_ai, categories, kind}`; each
   out-of-plan action records `outside_plan: <category>` in `guard.check`, and the incident
   report lists them.

## Proof needed

Real Claude Code behind the hook (the guard e2e setup): a "fix the failing test" task, then an
`rm -rf` of a folder and an `npm publish`. Both are stopped as outside the plan, even on the
Casual profile, while edits and test runs pass silently. Hook time stays near the measured
8.5 ms median, because the plan is computed once per task, not per action.
