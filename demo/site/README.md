# Try AgentWarden in your browser

**Real:** the dashboard (copied from `crates/wardend/static` when the site is built), and the rules with the sentences they write (`crates/warden-try`: `warden-core` compiled to WebAssembly).
**Pretend:** the computer (`computer.js`), the AI and what it does (`stories.js`), and the service behind the dashboard (`pretend.js`). Nothing leaves the browser.
**Simplified:** security memory, unusual behaviour, network connections, keys, decoys and the local AI are always empty. Sandboxes, attack tests, updates and other AI tools need the real program and say so.
AgentWarden asks here in its dashboard, as it does when Claude Code runs with "bypass permissions". Otherwise Claude Code itself shows the question in its terminal.
`card.jpg` is a picture of this page. Chats and social networks show it next to a link to the page; the page itself never loads it.

Build (needs Rust, Node 22 and once `rustup target add wasm32-wasip1`): `node demo/build-site.mjs <out folder>`
Look at it: any web server on that folder, for example `npx serve <out folder>`. A double click on index.html is not enough.
Test in headless Edge: `node tests/site-check.mjs <out folder>`
Compare with the real program too: `node tests/site-check.mjs <out folder> <folder with wardend.exe>`
When the program's first answers change: `node tests/site-shape.mjs --record <folder with wardend.exe>` writes `recorded.json` again.
