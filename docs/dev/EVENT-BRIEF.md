# Event-week build brief (December 20 to 27, 2026)

Goal: **install AgentWarden once, pick your AI tools, forget it is there until it saves you.**
Before the event AgentWarden protected agents that it ran in its own sandbox. This round adds **Guard
mode**: it also checks the AI tools a person already uses, where they already use them.

Read `README.md`, `docs/API.md` and `docs/dev/FEATURE-BRIEF.md` ("Rules for everyone" still applies) first.

## Two levels of protection (say this honestly everywhere)

| | Sandbox (existing) | Guard mode (new) |
|---|---|---|
| What runs | an agent AgentWarden starts | the AI tool the person already uses |
| Enforced by | Windows (AppContainer, ACLs, no network) | the tool itself, which asks AgentWarden before each action (a "hook") |
| Holds against a hijacked agent | yes | helps a lot, but it is not a wall: a program running as the user could get around it |

Never write "cannot be bypassed", "fully protected" or similar about Guard mode.

## Safety rules for building this (strict)

- **Never touch the real settings of the AI tools on this PC**: `%USERPROFILE%\.claude`, `.codex`, `.gemini`,
  `.cursor`, `.copilot`, `%APPDATA%\Code`, `%APPDATA%\Claude`. This very build is done by Claude Code, which
  reads them. All tests set `WARDEN_HOME` to a temporary folder, and the code must take every path from
  `guard::home()`, never from `USERPROFILE` / `APPDATA` directly.
- Never write to the registry, autostart, Start menu or desktop in a test. Put those behind a trait or a
  function that takes the target, and test with a temporary target.
- Never start, stop or configure Ollama. Tests use a mock server. Never kill a process by name.
- No visible windows: start helper processes hidden. Do not open a browser.
- Real Claude Code may be run only with `CLAUDE_CONFIG_DIR` set to a temporary folder and
  `ANTHROPIC_BASE_URL` pointing to `tests/mock-anthropic.mjs`.
