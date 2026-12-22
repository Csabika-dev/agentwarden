// Looks at the Protection page in headless Microsoft Edge against tests/ui-mock.mjs: every
// state at 1280, 900 and 390 pixels, light and dark, plus clicks and keyboard-only use.
// Writes screenshots to <out> and prints PASS / FAIL lines. No window is shown.
//
//   node tests/ui-mock.mjs 7895            (in another terminal)
//   node tests/ui-guard-check.mjs --port 7895 --out <folder> [--shots 0] [--quick]
//   (--quick skips the 60 loads of every state at every width)
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const PORT = Number(arg('port', 7895)), DEBUG = Number(arg('debug-port', 9395));
const OUT = path.resolve(arg('out', 'ui-guard-check'));
const SHOTS = arg('shots', '1') !== '0';
const QUICK = process.argv.includes('--quick');
const EDGE = ['C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe'].find(p => fs.existsSync(p));
const BASE = `http://127.0.0.1:${PORT}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
fs.mkdirSync(OUT, { recursive: true });

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'PASS' : 'FAIL'} ${what}`); if (!ok) failures++; };

// --- headless Edge over the DevTools protocol (as demo/record-video.mjs) ---------------
const edge = spawn(EDGE, ['--headless=new', `--remote-debugging-port=${DEBUG}`, `--user-data-dir=${path.join(OUT, 'edge-profile')}`, '--no-first-run', '--mute-audio', '--disable-extensions', 'about:blank'], { stdio: 'ignore', windowsHide: true });
let wsUrl;
for (let i = 0; i < 60 && !wsUrl; i++) {
  await sleep(300);
  try { wsUrl = (await (await fetch(`http://127.0.0.1:${DEBUG}/json/list`)).json()).find(t => t.type === 'page')?.webSocketDebuggerUrl; } catch { /* not up yet */ }
}
if (!wsUrl) throw new Error('Edge did not start');
const ws = new WebSocket(wsUrl);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
let nextId = 1;
const pending = new Map(), errors = [];
ws.onmessage = m => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg.result || msg.error); pending.delete(msg.id); return; }
  if (msg.method === 'Runtime.exceptionThrown') errors.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
  if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') errors.push(msg.params.args.map(a => a.value ?? a.description).join(' '));
};
const send = (method, params = {}) => new Promise(r => { const id = nextId++; pending.set(id, r); ws.send(JSON.stringify({ id, method, params })); });
const js = async expr => { const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }); if (r?.exceptionDetails) { check(false, `script error: ${r.exceptionDetails.exception?.description || expr}`); return undefined; } return r?.result?.value; }; // carry on, so Edge is always closed
const until = async (expr, what, ms = 5000) => { for (let t = 0; t < ms; t += 100) { if (await js(expr)) return true; await sleep(100); } check(false, `waited for ${what}`); return false; };
const text = () => js('document.querySelector("#content").innerText');
// Focuses before clicking, as a real click does, so that focus can be put back afterwards.
const click = label => js(`(() => { const el = [...document.querySelectorAll('button, label, summary')].find(e => e.offsetParent && e.textContent.trim().startsWith(${JSON.stringify(label)})); if (el) { el.focus(); el.click(); } return !!el; })()`);
const key = async (k, mods = 0) => {
  const code = { Tab: 9, Enter: 13, Escape: 27, ' ': 32, ArrowDown: 40, ArrowRight: 39 }[k];
  for (const type of ['keyDown', 'keyUp']) await send('Input.dispatchKeyEvent', { type, key: k, code: k === ' ' ? 'Space' : k, windowsVirtualKeyCode: code, modifiers: mods, text: type === 'keyDown' && (k === 'Enter' || k === ' ') ? (k === 'Enter' ? '\r' : ' ') : undefined });
  await sleep(60);
};
const focused = () => js('(() => { const a = document.activeElement; if (!a) return ""; const l = a.tagName === "INPUT" && a.closest("label"); return (a.getAttribute("aria-label") || (l && l.textContent) || a.textContent || a.value || a.tagName).trim().slice(0, 60); })()');
const tabTo = async (label, max = 80) => { for (let i = 0; i < max; i++) { await key('Tab'); if ((await focused()).startsWith(label)) return true; } check(false, `reach "${label}" with Tab`); return false; };

await send('Page.enable'); await send('Runtime.enable');
async function open(scenario, { width = 1280, dark = false, query = '', hash = '' } = {}) {
  await fetch(`${BASE}/mock/use?s=${scenario}${query}`);
  await send('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: width < 600 });
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }] });
  await send('Page.navigate', { url: 'about:blank' });
  await sleep(100);
  await send('Page.navigate', { url: `${BASE}/${hash}` });
  await until('document.readyState === "complete" && !!document.querySelector("#content .gd, #content .card")', `${scenario} to load`);
  await sleep(700);
}
async function shot(name) {
  if (!SHOTS) return;
  // The dashboard scrolls inside <main> on wide screens: make the view tall enough to see it all.
  const hgt = await js('Math.max(900, document.querySelector("#scroll").scrollHeight + 56 + (document.querySelector("#approvals").offsetHeight || 0), document.documentElement.scrollHeight)');
  const w = await js('innerWidth');
  await send('Emulation.setDeviceMetricsOverride', { width: w, height: Math.min(hgt, 7000), deviceScaleFactor: 1, mobile: w < 600 });
  await sleep(250);
  const r = await send('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(OUT, name + '.png'), Buffer.from(r.data, 'base64'));
  await send('Emulation.setDeviceMetricsOverride', { width: w, height: 900, deviceScaleFactor: 1, mobile: w < 600 });
}
const noOverflow = async what => check(await js('document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll(".gd *")].every(e => e.getBoundingClientRect().right <= innerWidth + 1 || e.closest(".table-wrap, pre, .gd-versions, [hidden]"))'), `${what}: nothing wider than the screen`);

// --- --token: the real service (wardend) instead of the mock ------------------------------
const TOKEN = arg('token', '');
if (TOKEN) {
  await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url: `${BASE}/auth?t=${TOKEN}#protection` });
  await until('!!document.querySelector("#content .gd")', 'the Protection page of the real service');
  await sleep(1500);
  check(await js('location.hash') === '' && await js('AW.S.view') === 'protection', 'the sign-in link with #protection opens the Protection page');
  const t = await text();
  check(!errors.length, `real service: no script errors ${errors.join(' | ')}`);
  console.log('--- page text ---\n' + t + '\n---');
  await shot('real-1280-light');
  await send('Browser.close');
  setTimeout(() => process.exit(failures ? 1 : 0), 500);
  await sleep(10000);
}

// --- every state, every width, light and dark --------------------------------------------
const EXPECT = {
  first: 'Nothing is protected yet', fine: 'Protection is on', decision: 'Something is waiting for you', blocked: 'Something needs a look',
  injection: 'may have read hidden instructions', paused: 'Protection is paused until', many: 'Show all 10 sessions', long: 'Something is waiting for you',
  errors: 'The protection status could not be loaded', bare: 'Not available yet',
};
for (const [sc, want] of Object.entries(QUICK ? {} : EXPECT)) {
  for (const width of [1280, 900, 390]) for (const dark of [false, true]) {
    errors.length = 0;
    await open(sc, { width, dark });
    const t = await text();
    if (!dark) check(t.includes(want), `${sc} at ${width}: shows "${want}"`);
    if (!dark) await noOverflow(`${sc} at ${width}`);
    check(!errors.length, `${sc} at ${width}${dark ? ' dark' : ''}: no script errors ${errors.join(' | ')}`);
    await shot(`${sc}-${width}-${dark ? 'dark' : 'light'}`);
  }
}

// --- start page --------------------------------------------------------------------------
await open('fine', { query: '&sandboxes=1' });
check(await js('AW.S.view') === 'sandbox', 'with a sandbox the dashboard starts on the sandbox');
await open('fine', { query: '&sandboxes=1', hash: '#protection' });
check(await js('AW.S.view') === 'protection' && await js('location.hash') === '', 'the link …#protection opens the Protection page');
await open('fine');
check(await js('AW.S.view') === 'protection', 'without sandboxes the dashboard starts on Protection');
check((await js('document.querySelector("#navMain").innerText')).includes('Protection') && !(await js('document.querySelector("#navViews").innerText')).includes('Protection'), 'Protection is in the sidebar, above the sandboxes');

// --- the parts of other engineers, as stand-ins ---------------------------------------------
await open('blocked', { query: '&parts=1' });
let t = await text();
check(t.includes('[stand-in for part I]') && t.includes('[stand-in for part L]') && t.includes('Open the report'), 'tools, local AI and report button appear when the parts exist');
await sleep(4500);
check((await text()).split('[stand-in for part L]').length === 2, 'a card that keeps itself up to date is shown once after polls');
await click('Open the report');
check((await js('document.querySelector("#toasts").innerText')).includes('guard b1o2c3k4ed'), 'the report button opens the report of that session');
await shot('parts-1280-light');

// --- actions -------------------------------------------------------------------------------
await open('blocked');
await click('Mark as seen');
await until('document.querySelector("#content").innerText.includes("Protection is on")', 'the light to turn green after "Mark as seen"');
await click('Pause');
await until('document.querySelector("#dlg").open', 'the pause dialog');
check((await js('document.querySelector("#dlg").innerText')).includes('15 minutes'), 'the pause dialog offers 15 minutes');
await shot('pause-dialog-1280-light');
await js('document.querySelector("#dlg input[value=\'60\']").click()');
check((await js('document.querySelector("#dlg button[type=submit]").textContent')).startsWith('Pause until'), 'the button names the end time');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('document.querySelector("#content").innerText.includes("Protection is paused until")', 'paused');
check((await text()).includes('minutes left'), 'the time left is shown');
await click('Turn protection back on');
await until('document.querySelector("#content").innerText.includes("Protection is on")', 'protection to be on again');

await open('injection');
await click('It is harmless');
await until('document.querySelector("#dlg").open', 'the trust dialog');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('!document.querySelector("#content").innerText.includes("may have read hidden instructions")', 'the warning to go away');

// One session with many changes: details, undo one, skipped files, undo all.
await open('many');
await click('Undo changes (154)');
await until('document.querySelector("#content").innerText.includes("Files it changed")', 'the session page');
t = await text();
check(t.includes('Show all 84 files') && t.includes('Cannot be undone') && t.includes('Undone') && t.indexOf('.env') < t.indexOf('pkg-'), 'many changes: grouped by file, newest first, limited, with states');
check(await js('document.activeElement && document.activeElement.id') === 'gd-files', 'Undo changes jumps to the changed files');
await click('Show its 2 changes');
check((await text()).includes('Changed at'), 'the changes of one file can be shown');
await shot('session-many-1280-light');
await click('Show all 84 files');
check((await text()).includes('pkg-07'), 'all files can be shown');
await js('document.querySelector("[aria-label^=\'Put back\'][aria-label*=\'pkg-07\']").click()');
await until('document.querySelector("#dlg").open', 'the confirm dialog');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('document.querySelector("#content").innerText.includes("left as it is")', 'the skipped file to be explained');
check((await text()).includes('You changed this file yourself'), 'the reason is shown');
await click('Undo these too');
await until('document.querySelector("#dlg").open', 'the force dialog');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('!document.querySelector("#content").innerText.includes("left as it is")', 'the forced undo');
await click('What mattered');
check((await text()).includes('install a package globally'), 'what mattered shows why');
await click('Undo everything');
await until('document.querySelector("#dlg").open', 'the undo-all dialog');
check((await js('document.querySelector("#dlg").innerText')).includes('bring back 12 deleted files'), 'undo everything says what it will do');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('document.querySelector("#toasts").innerText.includes("Undone for")', 'undo everything');
check(!/change/.test(await js('document.querySelector("#toasts").innerText')), 'undo everything counts files in its toast, as the question did');
await click('Back to Protection');
await until('document.querySelector("#content").innerText.includes("Recent sessions")', 'the overview');
check((await focused()).startsWith('Undo changes'), 'Back puts the focus where it was');

await open('long', { width: 390 });
await click('Show details');
await until('document.querySelector("#content").innerText.includes("Files it changed")', 'the long session');
await noOverflow('long session at 390');
check((await text()).includes('\ufffd'), 'characters that reverse text are made visible');
await shot('session-long-390-light');
await open('long', { width: 390, dark: true });
await click('Show details');
await until('document.querySelector("#content").innerText.includes("Files it changed")', 'the long session (dark)');
await shot('session-long-390-dark');

// Profiles and own rules.
await open('fine');
await click('Careful');
await until('document.querySelector("#toasts").innerText.includes("Saved: Careful")', 'the profile to be saved');
check((await (await fetch(`${BASE}/api/guard/config`)).json()).config.profile === 'strict', 'the chosen profile is stored');
await js('document.querySelector("details.adv summary").click()');
await js('document.querySelector(".gd-rule input[value=\'ask\']").click()');
check((await text()).includes('Saving switches from “Careful” to your own rules'), 'changing a rule says that it switches to own rules');
await js('const i = document.querySelector("#gd-sites"); i.value = "*.example"; i.nextElementSibling.click()');
check((await text()).includes("doesn't look like a domain") || (await text()).includes('*.example'), 'a site is checked when added');
await click('Save changes');
check(await js('document.activeElement.id === "gd-sites" && !document.querySelector("#toasts").innerText.includes("saved")'), 'Save stops at a site that is not valid instead of dropping it');
await js('(() => { const i = document.querySelector("#gd-sites"); i.value = ""; i.dispatchEvent(new Event("input", { bubbles: true })); })()');
await shot('rules-1280-light');
await click('Save changes');
await until('document.querySelector("#toasts").innerText.includes("Your rules are saved")', 'own rules to be saved');
const cfg = (await (await fetch(`${BASE}/api/guard/config`)).json()).config;
check(cfg.profile === 'custom' && cfg.custom.secrets === 'ask' && cfg.local_ai, 'own rules are stored and nothing else is lost');
check((await text()).includes('My own rules'), 'own rules show as a fourth card');

// --- keyboard only ------------------------------------------------------------------------
await open('decision');
await js('document.activeElement.blur(); document.body.focus()');
check(await tabTo('Allow once'), 'keyboard: the waiting question can be reached');
await tabTo('Answer the question');
await key('Enter');
check((await focused()).startsWith('Allow once'), 'keyboard: "Answer the question" leads to the question');
await key('Enter');
await until('!document.querySelector("#approvals").innerText.includes("transfer.example")', 'the answer to be sent');
check(await tabTo('Pause'), 'keyboard: Pause can be reached');
await key('Enter');
await until('document.querySelector("#dlg").open', 'the dialog by keyboard');
await key('Escape');
check(!(await js('document.querySelector("#dlg").open')) && (await focused()).startsWith('Pause'), 'keyboard: Escape closes the dialog and the focus goes back');
check(await tabTo('Show details'), 'keyboard: a session can be opened');
await key('Enter');
await until('document.activeElement && document.activeElement.id === "gd-h"', 'the focus on the session heading');
await shot('keyboard-session-1280-light');
await key('Tab', 8); // Shift+Tab: the back button is just before the heading
check((await focused()).startsWith('Back to Protection'), 'keyboard: the back button is right before the heading');
await key('Enter');
await until('document.querySelector("#content").innerText.includes("Recent sessions")', 'back by keyboard');
check(await tabTo('Relaxed'), 'keyboard: the profile cards can be reached');
await key('ArrowRight');
await until('document.querySelector("#toasts").innerText.includes("Saved: Developer")', 'arrow keys to choose a profile');
await shot('keyboard-focus-1280-light');

// --- problems found in review ----------------------------------------------------------
// A command shown for a decision must not be reordered by text-direction characters.
await open('decision');
check(await js('(() => { const t = document.querySelector("#approvals pre").textContent; return !/[\\u202a-\\u202e\\u2066-\\u2069]/.test(t) && t.includes("\\ufffd"); })()'), 'a question shows text-direction characters as \ufffd');

// A file that was put back and then changed again can be put back again.
await open('blocked');
await click('Undo changes (');
await until('document.querySelector("#content").innerText.includes("Files it changed")', 'the blocked session');
check(await js('!!document.querySelector("[aria-label^=\'Put back\'][aria-label$=\'ci.yml\']")'), 'a file changed again after Undo offers Put back, not "Undone"');
// A restore that fails half way: the list shows what really happened, and nothing claims otherwise.
await js('document.querySelector("[aria-label^=\'Put back\'][aria-label$=\'fail-midway.md\']").click()');
await until('document.querySelector("#dlg").open', 'the confirm dialog');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('document.querySelector("#toasts").innerText.includes("Couldn")', 'the error');
check(!(await js('document.querySelector("#toasts").innerText')).includes('Nothing was changed'), 'a failed undo does not claim that nothing was changed');
await until('!document.querySelector("[aria-label$=\'fail-midway.md\']")', 'the list to show the file as undone after the failure');
await shot('review-undo-again-1280-light');

// A session opened from another page (before the list of sessions was loaded) is named.
await open('fine', { query: '&sandboxes=1' });
await js('AW.guard.openSession("k3m9x2p0qa")');
await until('document.querySelector("#content").innerText.includes("Files it changed")', 'the session from another page');
check((await js('document.querySelector("#gd-h").textContent')).startsWith('Claude Code in webshop'), 'a session opened from another page has its name as heading');

// "Go to your AI tools" moves the focus there, also to the plain list without buttons.
await open('injection');
await click('Go to your AI tools');
check(await js('!!document.activeElement.closest("[data-slot=gd-tools]")'), '"Go to your AI tools" moves the focus to the tools');
// "See what it read" leads to what it read, not to a long list of files.
await click('See what it read');
await until('document.activeElement && document.activeElement.id === "gd-acts"', 'the focus on "What it did"');
await shot('review-what-it-read-1280-light');

// A site typed but not added with "Add" is not lost on Save.
await open('fine');
await js('document.querySelector("details.adv summary").click()');
await js('(() => { const i = document.querySelector("#gd-sites"); i.value = "docs.example.org"; i.dispatchEvent(new Event("input", { bubbles: true })); })()');
await click('Save changes');
await until('document.querySelector("#toasts").innerText.includes("Your rules are saved")', 'the rules to be saved');
check((await (await fetch(`${BASE}/api/guard/config`)).json()).config.trusted_sites.includes('docs.example.org'), 'a typed site is saved with Save changes');

// A list that cannot be loaded says so instead of disappearing.
await open('errors');
// The text belongs to the AI tools part (ui-integrations.js), or to the page's own stand-in without it.
check(/AI tools could not be loaded/.test(await text()), 'an error loading the AI tools is shown');

// A pause of one tool says which tool.
await open('fine');
await fetch(`${BASE}/api/guard/pause`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ minutes: 15, tool: 'claude-code' }) });
await until('document.querySelector("#content").innerText.includes("Protection for Claude Code is paused until")', 'the headline to name the paused tool', 8000);

// A refused update is news on Protection for a week; after that it is only in Settings.
await open('fine', { query: '&update=1' });
await until('document.querySelector("#content").innerText.includes("An update was refused")', 'a refusal of yesterday on Protection', 8000);
await open('fine', { query: '&update=30' });
await js('document.querySelector("#navSystem").click()');
await until('document.querySelector("#content").innerText.includes("An update was refused")', 'the old refusal in Settings', 8000);
await js('document.querySelector("[data-fkey=page-protection]").click()');
await until('document.querySelector("#content").innerText.includes("Protection is on")', 'Protection with an old refusal');
check(!(await text()).includes('An update was refused'), 'a refusal of a month ago is not on Protection');

// The undo button comes by itself after a delete. Both used to leave it out until something else happened.
const undoOffered = n => `document.querySelector("#content").innerText.includes("Undo changes (${n})")`;
// 1. The answer and the delete come as events within the same 2 seconds, and the state has nothing new.
await open('fine');
await fetch(`${BASE}/mock/changed?n=71`);
await js('AW.hooks.events.forEach(f => { f({ category: "approval", action: "approval.decided" }); f({ category: "guard", action: "guard.check" }); })');
await until(undoOffered(71), 'the undo button after an answer and a delete in the same 2 seconds', 9000);
// 2. The command ends long after its last event: only the state says that files changed.
await open('fine');
await fetch(`${BASE}/mock/changed?n=72&noted=1`);
await until(undoOffered(72), 'the undo button after a command that took long', 9000);

console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
await send('Browser.close');
ws.close();
setTimeout(() => { try { edge.kill(); } catch { /* already gone */ } process.exit(failures ? 1 : 0); }, 500);
