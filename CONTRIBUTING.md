# Contributing

Bug reports and ideas are welcome as [issues](https://github.com/Csabika-dev/agentwarden/issues). For a security problem, use
[SECURITY.md](SECURITY.md) instead.

**Build:** [docs/INSTALL.md](docs/INSTALL.md) has the steps for each system.

**Test:** `cargo test --workspace` runs the unit tests, `node tests/all.mjs <folder with wardend>` the end-to-end tests
([docs/TESTING.md](docs/TESTING.md)). A bug fix needs a test that fails without the fix. If you change a document, run
`node tests/docs-check.mjs`.

**Never test on your real settings.** `tests/all.mjs` gives every test its own folders and ports. If you start a service by hand, do
the same: its own `--data` folder and port, and `WARDEN_HOME` and `CLAUDE_CONFIG_DIR` set to temporary folders. Otherwise a test can
change the settings of the AI tools you use. Test keys must be made up.

**Style:**

- An extra check may only make an answer stricter, never looser.
- Say what a feature does not cover, on its page in [docs/features](docs/features/).
- Plain words, short sentences, no new dependencies without a good reason.

**Licence:** AgentWarden is under the [GNU General Public License, version 3](LICENSE). What you contribute comes under the same
licence. A new library must fit with it.
