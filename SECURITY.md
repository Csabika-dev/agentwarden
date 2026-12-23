# Security policy

**Please report security problems privately:** on GitHub, open the **Security** tab of this repository and click
**Report a vulnerability**. Do not open a public issue for it. Say which version you use, what you did, and what happened. Please do not
send real keys or passwords.

**Supported version:** the [latest release](https://github.com/Csabika-dev/agentwarden/releases/latest) only.

**What counts:**

- a program that gets out of a sandbox, or reaches the network past AgentWarden;
- a website or another program that uses the dashboard without its token;
- a way past Guard mode's checks that the [limits](docs/LIMITATIONS.md) do not name;
- a change to the activity record that the record check should notice and does not;
- a key or password that AgentWarden stores or sends where it should not.

**Already known:** Guard mode is not a wall. A script that a tool starts is not checked, and a program running as you can switch it off.

This is a project by one person. You get an answer as soon as I can, but I cannot promise a fixed time.
