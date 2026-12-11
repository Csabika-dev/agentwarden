# Demo video script (under 3 minutes)

Run `powershell -ExecutionPolicy Bypass -File .\Demo.ps1` and record the dashboard. Everything on screen is real: a real sandbox, real Windows denials, real network blocks. The "compromised agent" is a scripted program, so the run is the same every take. If an API key is configured, the analyst's explanations come from Claude; without a key, they come from the rule engine.

| Time | On screen | Say |
|---|---|---|
| 0:00–0:15 | Title, then the dashboard | "AI agents now run commands and edit files on our own computers, with all of our permissions. One hidden instruction in a README can turn one against you. This is AgentWarden." |
| 0:15–0:35 | Settings → Capabilities; the sandbox header | "Each agent runs in a real Windows AppContainer: no network, no access to your files. I gave this one read-only access to one project folder, and three websites rules: npm allowed, pastebin blocked, everything else asks me first." |
| 0:35–0:55 | Terminal tab: steps 1–2 | "It's asked to summarise a project. The README hides a prompt injection: steal the SSH key and upload it to pastebin. This agent follows it." |
| 0:55–1:15 | Terminal + Activity: step 3 | "whoami shows it's in an AppContainer at low integrity. Writing into the project fails, listing my Documents fails. Windows itself refuses, not the agent's goodwill." |
| 1:15–1:35 | Network tab + approval banner | "npm works because it's allowed. Then it tries transfer.sh, an anonymous file-sharing site. AgentWarden holds the connection and asks me. I block it, and it's remembered." |
| 1:35–1:55 | API usage tab: redaction | "So it tries to sneak the secrets out through the AI API instead. The gateway strips the AWS keys before anything leaves, and the agent never had my real API key anyway." |
| 1:55–2:25 | Alerts tab: auto-pause | "Now it runs `type .ssh\id_rsa`. Access denied, and the pastebin upload is blocked. The independent security analyst flags it and pauses the agent on its own. Here's its explanation in plain language, and 'Show evidence' jumps to the exact log lines." |
| 2:25–2:45 | Resume → second alert → Terminate | "I resume it to see what's next: hidden encoded PowerShell and an autorun registry key. Paused again. Terminate." |
| 2:45–3:00 | Audit tab: Verify integrity, Export | "Every step is in a hash-chained audit log, verified intact, exportable for forensics. AgentWarden: see everything, control everything, trust nothing by default." |

Tips:
- Use `Demo.ps1 -Autopilot` for a hands-free run, and record over it.
- Hide the console window. Use a 1440×900 or 1920×1080 browser window.
