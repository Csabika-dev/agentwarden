// Looks at the Protection page in headless Microsoft Edge (Chrome on Linux and macOS) against
// tests/ui-mock.mjs: every state at 1280, 900 and 390 pixels, light and dark, plus clicks and
// keyboard-only use.
// Writes screenshots to <out> and prints PASS / FAIL lines. No window is shown.
//
//   node tests/ui-guard-check.mjs --port 7895 --out <folder> [--shots 0] [--quick]
//   (--quick skips the loads of every state at every width; the mock is started here when
//   nothing answers on that port; Edge listens 1500 ports higher, or on --debug-port)
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { EDGE, NO_BROWSER, NO_KEYCHAIN, maskScript, leakProbe } from '../demo/cdp.mjs';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const PORT = Number(arg('port', 7895)), DEBUG = Number(arg('debug-port', PORT + 1500));
const OUT = path.resolve(arg('out', 'ui-guard-check'));
const SHOTS = arg('shots', '1') !== '0';
const QUICK = process.argv.includes('--quick');
if (!EDGE) { console.error(NO_BROWSER); process.exit(2); }
const BASE = `http://127.0.0.1:${PORT}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
fs.mkdirSync(OUT, { recursive: true });

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'PASS' : 'FAIL'} ${what}`); if (!ok) failures++; };

// What this script starts ends with it, also when it stops at an error.
const started = [];
process.on('exit', () => started.forEach(p => { try { p.kill(); } catch { /* already gone */ } }));
const run = (...a) => { const p = spawn(...a); started.push(p); return p; };
const answers = () => fetch(`${BASE}/`).then(() => true, () => false);
if (!(await answers())) {
  run(process.execPath, [path.join(import.meta.dirname, 'ui-mock.mjs'), String(PORT)], { stdio: 'ignore', windowsHide: true });
  for (let i = 0; i < 50 && !(await answers()); i++) await sleep(100);
}

// --- headless Edge over the DevTools protocol (as demo/record-video.mjs) ---------------
// Two runs that steer the same browser would both report faults that are none.
if (await fetch(`http://127.0.0.1:${DEBUG}/json/version`).then(() => true, () => false)) {
  console.error(`another browser is already on debug port ${DEBUG}: wait for that run, or give a different --port`);
  process.exit(2);
}
const edge = run(EDGE, ['--headless=new', `--remote-debugging-port=${DEBUG}`, `--user-data-dir=${path.join(OUT, 'edge-profile')}`, '--no-first-run', '--mute-audio', '--disable-extensions', ...NO_KEYCHAIN, 'about:blank'], { stdio: 'ignore', windowsHide: true });
let wsUrl;
for (let i = 0; i < 60 && !wsUrl; i++) {
  await sleep(300);
  try { wsUrl = (await (await fetch(`http://127.0.0.1:${DEBUG}/json/list`, { signal: AbortSignal.timeout(2000) })).json()).find(t => t.type === 'page')?.webSocketDebuggerUrl; } catch { /* not up yet */ }
}
if (!wsUrl) throw new Error('the browser did not start');
const ws = new WebSocket(wsUrl);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
// Edge starts itself a second time, so it does not end with the process started here: it is told to.
process.on('uncaughtException', e => { console.log(`FAIL the check stopped: ${e.stack}`); ws.send(JSON.stringify({ id: 0, method: 'Browser.close' })); setTimeout(() => process.exit(1), 500); });
let nextId = 1;
const pending = new Map(), errors = [];
const asked = new Set(); // what the page asked the service and has no answer to yet
ws.onmessage = m => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg.result || msg.error); pending.delete(msg.id); return; }
  if (msg.method === 'Runtime.exceptionThrown') errors.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
  if (msg.method === 'Network.requestWillBeSent' && msg.params.type === 'Fetch') asked.add(msg.params.requestId);
  if (msg.method === 'Network.loadingFinished' || msg.method === 'Network.loadingFailed') asked.delete(msg.params.requestId);
  if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') errors.push(msg.params.args.map(a => a.value ?? a.description).join(' '));
};
const send = (method, params = {}) => new Promise(r => { const id = nextId++; pending.set(id, r); ws.send(JSON.stringify({ id, method, params })); });
const js = async expr => { const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }); if (r?.exceptionDetails) { check(false, `script error: ${r.exceptionDetails.exception?.description || expr}`); return undefined; } return r?.result?.value; }; // carry on, so Edge is always closed
const until = async (expr, what, ms = 5000) => { for (let t = 0; t < ms; t += 100) { if (await js(expr)) return true; await sleep(100); } check(false, `waited for ${what}`); return false; };
const text = () => js('document.querySelector("#content").innerText');
// Focuses before clicking, as a real click does, so that focus can be put back afterwards. Waits for
// the button: on a slow computer the page has it later than the moment `open` gives it, and a click
// that hits nothing would only show up as other failures further down.
const click = async label => {
  for (let i = 0; i < 80; i++) {
    if (await js(`(() => { const el = [...document.querySelectorAll('button, label, summary')].find(e => e.offsetParent && e.textContent.trim().startsWith(${JSON.stringify(label)})); if (el) { el.focus(); el.click(); } return !!el; })()`)) return true;
    await sleep(100);
  }
  return check(false, `there is "${label}" to click`);
};
const key = async (k, mods = 0) => {
  const code = { Tab: 9, Enter: 13, Escape: 27, ' ': 32, ArrowDown: 40, ArrowRight: 39 }[k];
  for (const type of ['keyDown', 'keyUp']) await send('Input.dispatchKeyEvent', { type, key: k, code: k === ' ' ? 'Space' : k, windowsVirtualKeyCode: code, modifiers: mods, text: type === 'keyDown' && (k === 'Enter' || k === ' ') ? (k === 'Enter' ? '\r' : ' ') : undefined });
  await sleep(60);
};
const focused = () => js('(() => { const a = document.activeElement; if (!a) return ""; const l = a.tagName === "INPUT" && a.closest("label"); return (a.getAttribute("aria-label") || (l && l.textContent) || a.textContent || a.value || a.tagName).trim().slice(0, 60); })()');
const tabTo = async (label, max = 80) => { for (let i = 0; i < max; i++) { await key('Tab'); if ((await focused()).startsWith(label)) return true; } check(false, `reach "${label}" with Tab`); return false; };

await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
async function open(scenario, { width = 1280, dark = false, query = '', hash = '' } = {}) {
  await js('try { sessionStorage.clear(); } catch { /* no page yet */ }'); // where the page before was, is no matter for this one
  await fetch(`${BASE}/mock/use?s=${scenario}${query}`);
  await send('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: width < 600 });
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }] });
  await send('Page.navigate', { url: 'about:blank' });
  await sleep(100);
  asked.clear(); // the page before is gone, and what it still waited for with it
  await send('Page.navigate', { url: `${BASE}/${hash}` });
  await until('document.readyState === "complete" && !!document.querySelector("#content .gd, #content .card")', `${scenario} to load`, 20000); // on a busy computer
  // Until the page is at rest: every answer is in, and its words have stayed the same for 0.7 seconds.
  // A slow computer needs longer for that, and many checks below look only once.
  for (let i = 0, same = 0, last = null; i < 80 && same < 7; i++) {
    const now = String(await text()).replace(/\d+/g, '#'); // a countdown is no news
    same = !asked.size && now === last ? same + 1 : 0;
    last = now;
    await sleep(100);
  }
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
// The page uses the system's own letters. Those of a Linux without a desktop are about a tenth wider
// than Windows' ones, so the room and the length that are measured below are a little different there.
const WIDER = process.platform === 'win32' ? 1 : 1.08;
// Buttons never leave the text next to them a narrow column, and those of the AI tools stand in one line
// (on a phone below what is said about the tool), however long a name is.
const neat = async what => check(await js(`(() => {
  const box = e => e.getBoundingClientRect(), seen = s => [...document.querySelectorAll(s)].filter(e => e.offsetParent), list = seen('.awi-list')[0], phone = innerWidth < 600;
  return seen('.gd-top > [role=status], .gd-rows > li > div:first-child, .gd-note > p').every(e => box(e).width >= ${250 / WIDER})
    && seen('.awi-head').every(r => { const t = box(r.querySelector('.awi-title')), b = box(r.querySelector('.row')); return phone ? b.top >= t.bottom && b.left - box(list).left < 2 : b.top < t.bottom && box(list).right - b.right < 2; });
})()`), `${what}: text has room beside its buttons, and the buttons stand in line`);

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
  await Promise.race([send('Browser.close'), sleep(3000)]); // it may be gone before it answers
  setTimeout(() => process.exit(failures ? 1 : 0), 500);
  await sleep(10000);
}

// --- every state, every width, light and dark --------------------------------------------
const EXPECT = {
  first: 'Nothing is protected yet', none: 'it can try harmless pretend attacks on itself', 'other-system': 'AI tools cannot be protected on this system', fine: 'Protection is on', linux: 'Protection is on', macos: 'Protection is on', quiet: 'Copies for Undo use', decision: 'Something is waiting for you',
  questions: 'They are at the top of this page.', blocked: 'Something needs a look', stopped: 'was stopped: it wanted to', injection: 'may have read hidden instructions', unanswered: 'A question was not answered in time', memory: 'is in a folder where hidden instructions were found before',
  missed: '2 actions of Claude Code were not checked', gap: 'Protection is not complete', no_start: 'cannot start AgentWarden\'s helper program', copies: 'Some changes cannot be undone', record: 'The activity record is not complete', put_back: 'Some actions may not have been checked', 'project-off': 'Not checked everywhere', 'projects-off': 'and 5 other projects', 'tool-off': 'An AI tool is not checked', paused: 'Protection is paused until', many: 'Show all 10 sessions', long: 'was stopped: it wanted to run a command',
  trouble: 'Needs your decision', lockdown: 'Lockdown is on since', errors: 'The protection status could not be loaded', bare: 'Not available yet',
};
for (const [sc, want] of Object.entries(QUICK ? {} : EXPECT)) {
  for (const width of [1280, 900, 390]) for (const dark of [false, true]) {
    errors.length = 0;
    await open(sc, { width, dark });
    // Waited for: a slow computer needs longer than the moment that `open` gives the page.
    let shows = false;
    for (let i = 0; i < 80 && !(shows = (await text()).includes(want)); i++) await sleep(100);
    if (!dark) check(shows, `${sc} at ${width}: shows "${want}"`);
    if (!dark) { await noOverflow(`${sc} at ${width}`); await neat(`${sc} at ${width}`); }
    check(!errors.length, `${sc} at ${width}${dark ? ' dark' : ''}: no script errors ${errors.join(' | ')}`);
    await shot(`${sc}-${width}-${dark ? 'dark' : 'light'}`);
  }
}

// --- start page --------------------------------------------------------------------------
await open('fine', { query: '&sandboxes=1' });
check(await js('AW.S.view') === 'protection', 'the dashboard starts on Protection, also with a sandbox');
await open('fine', { query: '&sandboxes=1', hash: '#protection' });
check(await js('AW.S.view') === 'protection' && await js('location.hash') === '', 'the link …#protection opens the Protection page');
await open('fine');
check(await js('AW.S.view') === 'protection', 'without sandboxes the dashboard starts on Protection');
// A page that is loaded again stays where it was: at a sandbox's tab, at another page, but not at a sandbox that is gone.
const reload = async query => { await fetch(`${BASE}/mock/use?s=fine${query}`); await send('Page.reload'); await sleep(200); await until('window.AW && AW.S.sbLoaded && AW.VIEWS.record && document.readyState === "complete"', 'the page to load again'); };
await open('fine', { query: '&sandboxes=1' });
await js('AW.selectSandbox(AW.S.sandboxes[0].id); AW.goTab("network")');
await reload('&sandboxes=1');
check(await js('AW.S.view === "sandbox" && AW.S.tab === "network" && AW.selected().id === AW.S.sandboxes[0].id'), 'loaded again, a sandbox shows the same tab');
await reload('');
check(await js('AW.S.view') === 'protection', 'loaded again without that sandbox, the dashboard is on Protection');
await js('AW.goPage("record")');
await reload('');
check(await js('AW.S.view') === 'record', 'loaded again, another page stays');
check((await js('document.querySelector("#navMain").innerText')).includes('Protection') && !(await js('document.querySelector("#navViews").innerText')).includes('Protection'), 'Protection is in the sidebar, above the sandboxes');

// --- the parts of other engineers, as stand-ins ---------------------------------------------
await open('blocked', { query: '&parts=1' });
let t = await text();
check(t.includes('[stand-in for part I]') && t.includes('Open the report'), 'tools and report button appear when the parts exist');
await sleep(4500);
check((await text()).split('[stand-in for part I]').length === 2, 'a card that keeps itself up to date is shown once after polls');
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
await click('Clear the warning');
await until('document.querySelector("#dlg").open', 'the trust dialog');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('!document.querySelector("#content").innerText.includes("may have read hidden instructions")', 'the warning to go away');

// One session with many changes: details, undo one, skipped files, undo all.
await open('many');
await click('Undo changes (152)'); // 154 changes, two of them undone already
await until('document.querySelector("#content").innerText.includes("Files it changed")', 'the session page');
t = await text();
check(t.includes('Show all 84 files') && t.includes('Cannot be undone') && t.includes('Undone') && t.indexOf('.env') < t.indexOf('pkg-'), 'many changes: grouped by file, newest first, limited, with states');
check(await js('document.activeElement && document.activeElement.id') === 'gd-files', 'Undo changes jumps to the changed files');
await click('Show its 2 changes');
check(/Changed (at|on) /.test(await text()), 'the changes of one file can be shown'); // "on" for a time of yesterday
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
await click('Strict');
await until('document.querySelector("#toasts").innerText.includes("Saved: Strict")', 'the profile to be saved');
check((await (await fetch(`${BASE}/api/guard/config`)).json()).config.profile === 'strict', 'the chosen profile is stored');
await click('Adjust the rules');
await js('document.querySelector(".gd-rule input[value=\'block\']").click()'); // Strict asks before keys are read
check((await text()).includes('Saving switches from “Strict” to your own rules'), 'changing a rule says that it switches to own rules');
await js('const i = document.querySelector("#gd-sites"); i.value = "*.example"; i.nextElementSibling.click()');
check((await text()).includes("doesn't look like a domain") || (await text()).includes('*.example'), 'a site is checked when added');
await click('Save changes');
check(await js('document.activeElement.id === "gd-sites" && !document.querySelector("#toasts").innerText.includes("saved")'), 'Save stops at a site that is not valid instead of dropping it');
await js('(() => { const i = document.querySelector("#gd-sites"); i.value = ""; i.dispatchEvent(new Event("input", { bubbles: true })); })()');
await shot('rules-1280-light');
await click('Save changes');
await until('document.querySelector("#toasts").innerText.includes("Your rules are saved")', 'own rules to be saved');
const cfg = (await (await fetch(`${BASE}/api/guard/config`)).json()).config;
check(cfg.profile === 'custom' && cfg.custom.secrets === 'block' && cfg.local_ai, 'own rules are stored and nothing else is lost');
check((await text()).includes('My own rules'), 'own rules show as a fourth choice');
// What could not be saved is not shown as chosen.
await open('fine', { query: '&nosave=1' });
await click('Strict');
await until('document.querySelector("#toasts").innerText.includes("Couldn")', 'the error of a choice that could not be saved');
check(await js('document.querySelector("input[name=gd-profile]:checked").value') === 'developer' || await js('document.querySelector("input[name=gd-profile]:checked").value') === (await (await fetch(`${BASE}/api/guard/config`)).json()).config.profile, 'after a failed save the stored choice is marked again');

// --- keyboard only ------------------------------------------------------------------------
await open('decision');
await js('document.activeElement.blur(); document.body.focus()');
check(await tabTo('1 question for you'), 'keyboard: the button at the top that leads to the waiting question can be reached');
await key('Enter');
// To the question, never to its "Allow once": a second Enter must not answer it.
check(await js('document.activeElement.matches("#approvals [data-aid]")'), 'keyboard: "1 question for you" leads to the question, not to a button');
await key('Enter');
check(await js('document.querySelector("#approvals").innerText.includes("transfer.example")'), 'keyboard: a second Enter does not answer the question');
await tabTo('Allow once');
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
check(await tabTo('Casual'), 'keyboard: the choice of a level can be reached');
await key('ArrowRight');
await until('document.querySelector("#toasts").innerText.includes("Saved: Developer")', 'arrow keys to choose a profile');
await shot('keyboard-focus-1280-light');

// --- problems found in review ----------------------------------------------------------
// A command shown for a decision must not be reordered by text-direction characters.
for (const query of ['', '&late=guard.js']) {
  await open('decision', { query });
  check(await js('(() => { const t = document.querySelector("#approvals pre").textContent; return !/[\\u202a-\\u202e\\u2066-\\u2069]/.test(t) && t.includes("\\ufffd"); })()'), `a question shows text-direction characters as \ufffd${query ? ', also one that was there before the script that draws it' : ''}`);
}

// A question says what the service says, word for word and in its order: who wants what, the whole
// command, then every reason. Only what a yes covers is added, and only where no reason says it.
// It comes while another page is open, from sessions that page knows nothing about.
await open('fine');
await js('AW.goPage("record")');
await fetch(`${BASE}/mock/use?s=questions`);
await until('/Codex in notes-app wants to/.test(document.querySelector("#approvals").innerText)', 'the folder in the title of a question', 9000);
const sent = await fetch(`${BASE}/api/approvals`).then(r => r.json());
const shown = await js('[...document.querySelectorAll("#approvals [data-aid]")].map(q => [q.querySelector(".ask-title").innerText, q.querySelector("pre").innerText, ...[...q.querySelectorAll(".ask-why p")].map(p => p.innerText)])');
const words = (who, a) => { const [target, ...reasons] = a.detail.split('\n'); return [`${who} wants to ${a.title}`, target.replace('Command: ', ''), ...reasons]; };
check(JSON.stringify(shown) === JSON.stringify([words('Claude Code in lab', sent[0]), words('Codex in notes-app', sent[1])]), `a question says what the service says, in its words (${JSON.stringify(shown)})`);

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
// "See what it read" leads to the text itself, with the button to decide beside it.
await click('See what it read');
await until('document.activeElement && document.activeElement.id === "gd-h"', 'the focus on the heading of the session');
await until('(() => { const b = document.querySelector("[data-fkey=gd-o-trust]"), q = document.querySelector("#content .callout .gd-quote"); return !!b && !!q && [b, q].every(x => { const r = x.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; }); })()', 'the text and "Clear the warning" in view');
await shot('review-what-it-read-1280-light');

// A site typed but not added with "Add" is not lost on Save.
await open('fine');
await click('Adjust the rules');
await js('(() => { const i = document.querySelector("#gd-sites"); i.value = "docs.example.org"; i.dispatchEvent(new Event("input", { bubbles: true })); })()');
await click('Save changes');
await until('document.querySelector("#toasts").innerText.includes("Your rules are saved")', 'the rules to be saved');
check((await (await fetch(`${BASE}/api/guard/config`)).json()).config.trusted_sites.includes('docs.example.org'), 'a typed site is saved with Save changes');

// A list that cannot be loaded says so instead of disappearing.
await open('errors');
// The text belongs to the AI tools part (ui-integrations.js), or to the page's own stand-in without it.
check(/AI tools could not be loaded/.test(await text()), 'an error loading the AI tools is shown');
check((await text()).includes('The state store could not be read (mock error).'), 'an error of the service is shown as a sentence');

// The answers can be there before ui-integrations.js is: its section still takes the place of the plain list.
await open('fine', { query: '&late=integrations.js' });
check(await js('document.querySelectorAll("[data-slot=gd-tools] .awi-tool").length') === 3, 'the AI tools keep their rows when their script comes after the answers');
await sleep(4500);
check(await js('document.querySelectorAll("[data-slot=gd-tools] .awi-tool").length') === 3 && await js('document.querySelectorAll("[data-slot=gd-tools] section").length') === 1, 'and after the next look they are there once');
// The part that compares the record once asked for its result only if it was there before the answers, so on a busy PC a changed record had no row.
await open('trouble', { query: '&late=auditcheck.js' });
check(await until('document.querySelector("[data-slot=gd-todo]").innerText.includes("The activity record was changed")', 'the row about the changed record'), 'a changed record has its row when that script comes after the answers');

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

// --- the page after the polish round -------------------------------------------------------
// The light and the emergency row count the protected tools from one source: when a request failed,
// one said "checking 1 AI tool" and the other "No AI tool outside a sandbox is protected".
await open('fine', { query: '&flaky=1' });
let agree = true, on = false;
for (let i = 0; i < 25; i++) {
  t = await text();
  on = on || t.includes('Protection is on');
  agree = agree && !/No AI tool (outside a sandbox )?is protected/.test(t);
  await sleep(400);
}
check(on && agree, 'light and lockdown agree on the protected tools, also when a request fails');

// A long latest event is cut in the middle, never at the end: that says how it ended.
await open('long');
t = await js('document.querySelector("#content .gd-latest").innerText');
check(t.includes('…') && t.includes('Nobody answered in time, so it was blocked.'), 'a long latest event keeps how it ended');
check(!t.includes('Undo'), 'no Undo next to something that was blocked');
// Of a deleted folder its name matters, and the button beside the line says that there are copies.
await open('deleted');
t = await js('document.querySelector("#content .gd-latest").innerText');
check(t.includes('old-photos"') && t.includes('unused') && t.includes('You allowed it.') && !t.includes('samantha'), 'the latest event names the deleted folders, without the long way to them', t);
check(t.includes('Undo') && !t.includes('saved the files first'), 'Undo stands next to it, and the copies are not told twice', t);

// The light speaks in the service's sentences, which the icon next to the clock uses too.
const lightSays = () => js('(() => { const top = document.querySelector("#gd-said").closest(".gd-top"); return { title: top.querySelector("h2").innerText, text: [...top.querySelectorAll("p")].map(p => p.innerText).join(" ").replace(/\\u00a0/g, " "), buttons: [...top.querySelectorAll("button")].map(b => b.textContent.trim()), green: top.querySelectorAll(".btn-primary").length }; })()');
const LOOK = 'Something needs a look';
for (const [sc, title, said, buttons] of [
  ['blocked', LOOK, 'Claude Code was stopped: it wanted to read your SSH keys.', 'See what happened, Mark as seen'],
  ['stopped', LOOK, 'Claude Code was stopped: it wanted to stop or remove AgentWarden. And 2 more.', 'See what happened, Mark as seen'],
  ['injection', LOOK, 'Claude Code read hidden instructions in docs-site. See what it read before you go on.', 'Mark as seen, Pause protection'], // its row below leads there
  ['unanswered', 'A question was not answered in time', 'Claude Code wanted to delete 310 files outside this project. It was blocked.', 'See what happened, Got it'],
  ['missed', '2 actions of Claude Code were not checked', 'AgentWarden was not running. They cannot be undone here. Look in Claude Code at what it did.', 'Open Activity, Got it'],
  ['project-off', 'Not checked everywhere', "In shop, Claude Code works without AgentWarden: the project's own settings switch all checks off.", 'Pause protection'], // what to do stands in its row
  ['tool-off', 'An AI tool is not checked', 'Claude Code works without AgentWarden: it ignores its settings file, because line 14 has a comma too many. Open C:\\Users\\sam\\.claude\\settings.json and remove the last comma in line 14.', 'Copy the path'],
  ['decision', 'Something is waiting for you', 'An AI tool has a question for you. It is at the top of this page.', 'Pause protection'], // the answers are up there
  ['questions', 'Something is waiting for you', '2 questions are waiting for your answer. They are at the top of this page.', 'Pause protection'],
  ['none', 'Nothing is protected yet', 'AgentWarden did not find an AI tool it can protect on this PC. When you install one, such as Claude Code or Codex, it shows up here. You can still see what it does: it can try harmless pretend attacks on itself.', 'Try pretend attacks, Check again'],
]) {
  await open(sc);
  const l = await lightSays();
  check(l.title === title && l.text === said && l.buttons.join(', ') === buttons, `${sc}: what the light says and offers (${JSON.stringify(l)})`);
}
// Where too many questions were open, nobody was asked: "not answered in time" would send the person looking for it.
await open('unanswered', { query: '&full=1' });
const full = await lightSays();
check(full.title === 'A step was blocked without asking you' && full.text === 'Too many questions were waiting for you already. Claude Code wanted to delete 310 files outside this project.' && full.buttons.join(', ') === 'See what happened, Got it',
  `a question too many was not asked, and the light says so (${JSON.stringify(full)})`);
await click('See what happened');
await until('document.querySelector("#content").innerText.includes("so it was blocked without asking you.")', 'the reason in the list of that session');
check(!(await text()).includes('in time'), 'and nothing there says that somebody did not answer in time');
// The question of a sandbox stands in the same bar, so the light counts it too.
await open('questions', { query: '&ask=1' });
check((await lightSays()).text === '3 questions are waiting for your answer. They are at the top of this page.' && await js('document.querySelectorAll("#approvals [data-aid]").length') === 3 && await js('document.querySelector("[data-fkey=pill-appr]").textContent') === '3 questions for you', 'the light, the bar and the row at the top count the same questions');
// Two buttons at most. "Pause protection" gives way to what the light is about, and then has its row with the settings:
// while protection is on it can be reached, in one place.
for (const sc of Object.keys(EXPECT)) {
  await open(sc);
  const { light, all } = await js(`(() => { const seen = [...document.querySelectorAll('#content button')].filter(b => b.offsetParent), top = document.querySelector('.gd-top'); return { light: seen.filter(b => top.contains(b)).length, all: seen.filter(b => b.textContent.trim() === 'Pause protection').length }; })()`);
  const [state, lock] = await Promise.all(['/api/guard/state', '/api/lockdown'].map(u => fetch(BASE + u).then(r => (r.ok ? r.json() : null))));
  const on = !!state && state.protected.length > 0 && !state.paused && !(lock && lock.on);
  check(light <= 2 && all === Number(on), `${sc}: ${light} buttons on the light, "Pause protection" ${all} times`);
  // From 1600 px on what is set up once stands beside what happens now. Below that nothing moves, and the order
  // for the keyboard and for screen readers is the same everywhere.
  const at = {};
  for (const width of [1599, 1600, 1920]) {
    await send('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
    await sleep(150);
    at[width] = await js(`(() => {
      const shown = l => l.map(s => document.querySelector(s)).filter(e => e.offsetHeight).map(e => e.getBoundingClientRect());
      const left = shown(['light', 'todo', 'sessions'].map(n => '[data-slot="gd-' + n + '"]')), right = shown(['[data-slot="gd-tools"]', '.gd-set', '[data-slot="gd-note"]']);
      return { beside: right[0].left > left[0].right && right[0].top === left[0].top, below: right[0].top > left.at(-1).bottom && right[0].left === left[0].left, edges: new Set([...left.map(b => 'l' + b.left + ' ' + b.width), ...right.map(b => 'r' + b.left + ' ' + b.width)]).size,
        over: document.documentElement.scrollWidth > innerWidth || right.some(b => b.right > innerWidth), order: [...document.querySelectorAll('#content :is(button, summary, a, input)')].filter(e => e.offsetParent).map(e => e.textContent.trim() || e.value).join('|') };
    })()`);
  }
  check(at[1599].below && at[1600].beside && at[1920].beside && [1600, 1920].every(w => at[w].edges === 2 && !at[w].over && at[w].order === at[1599].order), `${sc}: two columns from 1600 px on, in the same order (${JSON.stringify(Object.values(at).map(({ order, ...a }) => a))})`);
  if (['trouble', 'fine', 'first'].includes(sc)) { await noOverflow(`${sc} at 1920`); await shot(`${sc}-1920-light`); }
}
// A PC without an AI tool is no dead end: one green button leads to the pretend attacks, and starts none.
await open('none');
check((await lightSays()).green === 1 && !(await text()).includes('Test your protection'), 'no AI tool: the way to the pretend attacks is there once');
await click('Try pretend attacks');
await until('document.querySelector("#content").innerText.includes("Test your protection")', 'the page with the pretend attacks');
check(await js('AW.S.view') === 'guardcheck' && await js('document.activeElement.tagName') === 'H1', 'no AI tool: it opens the test, with the focus on its title');
await click('Back to Protection');
check(await js('AW.S.view') === 'protection' && (await focused()).startsWith('Try pretend attacks'), 'and the way back ends at the button that led there');
// Whether a tool was tried with the real program is the service's to say, tool by tool.
await open('fine');
for (const [id, said, never] of [['cursor', "Built from the tool's documentation; not yet tested with the real program.", 'Tried with'], ['codex', 'Tried with the real Codex 0.180.0 in a Windows terminal, with a stand-in for the AI.', 'documentation'], ['claude-code', 'AgentWarden checks each action before it happens', 'documentation']]) {
  await js(`[...document.querySelectorAll('[data-tool="${id}"] button')].find(b => b.textContent.trim() === 'Details and limits').click()`);
  await until(`!!document.querySelector('[data-tool="${id}"] .awi-more p')`, `the details of ${id}`);
  const d = await js(`document.querySelector('[data-tool="${id}"] .awi-more').innerText`), list = d.indexOf('What AgentWarden found');
  check(d.split(said).length === 2 && !d.includes(never) && (list < 0 || d.indexOf(said) < list), `${id}: the details say what the service says about how it was tried`);
}
// Stopped while AgentWarden was off: no session to show, so Activity is.
await open('long');
let lit = await lightSays();
check(lit.buttons.includes('Open Activity') && !lit.buttons.includes('See what happened') && lit.text.endsWith('And 12 more.'), 'what belongs to no session is found in Activity');
const yes = await js('document.querySelector("#approvals").innerText');
check(yes.includes('Allow in this session') && yes.split(/ this session\./).length === 2, 'a yes that holds for the session says so, once');
// An older check that still does its work: a newer one is offered in the row of its tool. That is no gap.
await open('fine', { query: '&offer=1' });
const inTools = () => js('document.querySelector("[data-slot=gd-tools]").innerText');
check((await lightSays()).title === 'Protection is on' && !(await text()).includes('Needs your decision') && (await inTools()).includes("AgentWarden's question waits 20 seconds"), 'a newer check is offered in the row of its tool, and nothing turns yellow');
await click('Update the check');
await until('document.querySelector("#dlg").open && document.querySelector("#dlg").innerText.includes("Show every line")', 'the dialog of the newer check');
const newer = await js('(() => { const d = document.querySelector("#dlg"); return { title: d.querySelector("h2").innerText, go: d.querySelector("button[type=submit]").innerText, boxes: d.querySelectorAll("input").length, open: d.querySelectorAll("details[open]").length, old: d.querySelectorAll(".awi-diff .del").length, says: d.querySelector(".awi-plain").innerText }; })()');
check(newer.title === 'Update the check for Claude Code' && newer.go === 'Update the check' && !newer.boxes && !newer.open && newer.old === 1 && newer.says.startsWith('AgentWarden replaces its own lines'), `its dialog says what happens, and asks nothing else (${JSON.stringify(newer)})`);
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('/^The check for Claude Code is up to date/.test(document.querySelector("#dlg").innerText)', 'the newer check to be written');
await click('Done');
check(!(await inTools()).includes('Update the check') && await js('document.activeElement.dataset.tool') === 'claude-code', 'then the offer is gone, and the focus is on the row of the tool');
// A question and the light come together: nothing waits under a green light. (The page stays open, the
// service has a question from now on, and says so with an event.)
await open('fine');
await fetch(`${BASE}/mock/use?s=decision`);
await js('AW.hooks.events.forEach(f => f({ category: "approval" }))');
await until('document.querySelector("#gd-said").innerText === "Something is waiting for you"', 'the light to follow a question at once', 1000);
// "Mark as seen" takes off only what the light shows. What waited behind it comes next.
await open('trouble');
lit = await lightSays();
check(lit.text.startsWith('The activity record is not what AgentWarden wrote.') && !lit.buttons.includes('See what happened'), `a changed record comes before what the AI tools did (${lit.text})`);
await click('Mark as seen');
await until('document.querySelector("#gd-said").closest(".gd-top").innerText.includes("read hidden instructions in docs-site")', 'the warning that waited behind the record');
await click('Mark as seen');
await until('document.querySelector("#gd-said").innerText === "Protection is not complete"', 'the tool that is not fully protected, once both were seen');
check(!(await lightSays()).buttons.some(b => /Mark as seen|Got it/.test(b)), 'what looking does not mend has no button that says so');
// A question of a sandbox is not what this light is about.
await open('put_back', { query: '&sandboxes=1&ask=1', hash: '#protection' });
lit = await lightSays();
check(lit.title === 'Some actions may not have been checked' && lit.buttons.join(', ') === 'Open Activity, Got it' && !lit.green, `a question of a sandbox does not change what the light says (${JSON.stringify(lit)})`);
// A pause does not hide what happened before it, and there is one green button.
await open('unanswered');
await fetch(`${BASE}/api/guard/pause`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ minutes: 15 }) });
await until('document.querySelector("#gd-said").innerText.includes("Protection is paused until")', 'the pause', 8000);
lit = await lightSays();
check(lit.text.includes('Nobody answered in time') && lit.buttons.join(', ') === 'See what happened, Turn protection back on' && lit.green === 1, `a pause does not hide a question nobody answered (${JSON.stringify(lit)})`);
await click('Turn protection back on');
await until('document.querySelector("#gd-said").innerText === "A question was not answered in time"', 'what waited behind the pause');
await click('Got it');
await until('document.querySelector("#gd-said").innerText === "Protection is on"', 'the green light, once that was seen');

// What is said once is not said again next to it.
await open('stopped');
check(!(await text()).includes('Latest:'), 'what the light says was stopped is not repeated as the latest event');
await click('Mark as seen');
await until('document.querySelector("#content").innerText.includes("Latest:")', 'the latest event once the light no longer says it');
await open('lockdown');
const main = () => js('document.querySelector("main").innerText');
check((await main()).split('Lockdown is on').length === 2 && (await main()).includes('End lockdown'), 'lockdown is said once on Protection, next to the way out');
check((await main()).split('answer it there with “No”').length === 2, 'and once, without a click, what to do with a question that is open in an AI tool');
await js('AW.goPage("record")');
await until('document.querySelector("main").innerText.includes("Lockdown is on since")', 'the notice about lockdown on another page');
check((await main()).split('End lockdown').length === 2, 'and there it has the way out too');
check((await main()).split('answer it there with “No”').length === 2, 'and says the same about an open question');
// Its time is written like every other one: "3:09 PM", not "03:09 PM".
await open('lockdown', { query: '&since=' + new Date(new Date().setHours(15, 9, 0, 0)).toISOString() });
const onLight = (await lightSays()).title;
await js('AW.goPage("record")');
await until('document.querySelector("main").innerText.includes("Lockdown is on since")', 'the notice about lockdown on another page');
const inNotice = /Lockdown is on since [^.]*/.exec(await main())[0];
check([onLight, inNotice].every(t => t.replace(/\s/g, ' ') === 'Lockdown is on since 3:09 PM'), `the time lockdown began is written as all others (${onLight} | ${inNotice})`);

// Buttons need room: at 900 px the sidebar leaves a column in which they once squeezed the text.
for (const [sc, width] of [['questions', 900], ['trouble', 900], ['fine', 900], ['trouble', 1280], ['quiet', 390], ['other-system', 390]]) { await open(sc, { width }); await neat(`${sc} at ${width}`); }

// The page stays short: a quiet day in one look, with three sessions in one and a bit. (20 px more
// than before: the chosen level says in one line more what it asks about.)
for (const [sc, room, words] of [['fine', 950, 250], ['quiet', 1020, 300]]) {
  await open(sc);
  const px = Math.round(room * WIDER);
  const end = Math.round(await js('document.querySelector(".gd-note").getBoundingClientRect().bottom + document.querySelector("#scroll").scrollTop')), n = (await text()).match(/\S+/g).length;
  check(end <= px && n <= words, `${sc}: at most ${px} px and ${words} words (${end} px, ${n} words)`);
}
await click('Not found on this PC');
check((await text()).includes('Gemini CLI') && (await text()).includes('Check again'), 'the tools that were not found are one click away');

// Refused because AgentWarden itself was in the way: the row says so once, and what to do.
await open('stopped');
await click('See what happened');
await until('document.querySelector("#content").innerText.includes("What it did")', 'the session in which something was stopped');
t = await text();
check(t.split('AgentWarden did not answer in time').length === 2 && t.includes('If you want this step, let the AI tool try it again.'), 'a step AgentWarden did not answer in time: said once, with what to do');
await open('copies');
check((await js('document.querySelector("[data-slot=gd-sessions]").innerText')).includes('Undo changes (2)'), 'a file without a copy is not counted as one that can be undone');
await click('Show details');
await until('document.querySelector("#content").innerText.includes("What it did")', 'the session without copies');
t = await text();
check(t.split('AgentWarden could not save the files first').length === 2 && t.includes('Cannot be undone'), 'a yes that came to nothing because no copy could be saved: said once');

// A gap in the protection says what to do. What looking at it does not mend has no "Got it".
await open('put_back');
t = await text();
check(t.includes('look in your AI tool at what it did before that') && t.includes('Got it'), 'a file that was missing: what to look at');
await click('Open Activity');
check(await js('AW.S.view') === 'record', '"Open Activity" leads to Activity');
await open('record');
t = await text();
check(t.includes('Check that the disk is not full') && t.includes('AppData\\Local\\AgentWarden') && !t.includes('Got it'), 'a record that cannot be written: what to check, where, and no button that changes nothing');
await fetch(`${BASE}/api/guard/pause`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ minutes: 15 }) });
await until('document.querySelector("#content").innerText.includes("Protection is paused until")', 'the pause', 8000);
check((await text()).includes('The activity record is not complete'), 'a pause does not hide a gap');

// A project whose own settings switch the checks off: mend it, or say that it is meant so. Then the light is
// green, the tool still says it under its name, and the way back is one click.
await open('project-off');
t = await text();
check(t.includes('Claude Code works without AgentWarden in shop') && t.includes('remove "disableAllHooks" (line 3) from this file') && t.includes('shop\\.claude\\settings.json') && t.includes('Not checked in shop: the settings there switch all checks off.') && !t.includes('Protect again') && !t.includes('Got it'), 'a project without AgentWarden: which file, which line, and no button that changes nothing');
await click('This is on purpose');
await until('document.querySelector("#content").innerText.includes("Protection is on")', 'the light to turn green for a project where it is meant');
t = await text();
check(!t.includes('Needs your decision') && t.includes('Not checked in shop, as you chose.') && (await js('document.querySelector("#toasts").innerText')).includes('To be warned again: “Details and limits” of Claude Code.'), 'it is still said under the name of the tool');
await click('Details and limits');
await click('Warn me again');
await until('document.querySelector("#content").innerText.includes("Not checked everywhere")', 'the warning to come back');
check((await text()).includes('Claude Code works without AgentWarden in shop'), 'and it can be taken back');
await open('projects-off');
t = (await text()).split('Recent sessions')[0];
check(t.includes('Needs your decision (4)') && t.includes('Claude Code works without AgentWarden in 3 more projects') && !t.includes('playground'), 'many of them share a row, and what is meant so is not asked again');
check(t.includes('Claude Code works without AgentWarden in “docs. All is well”'), 'the name of a project cannot read like a sentence of AgentWarden\'s');
// Where AgentWarden cannot be sure, the page says so, and why.
await open('project-perhaps');
t = await text();
check(['linked', 'team', 'huge'].every(name => t.includes(`Claude Code may work without AgentWarden in ${name}`)) && !t.includes('Claude Code works without AgentWarden') && t.includes('Perhaps not checked in linked, team and huge.'), 'a project of which it is not sure is not called unchecked', t);
check(t.includes('A link there leads out of the project') && t.includes('settings.local.json beside them may switch them on again') && t.includes('too large to read'), 'each says why it is not sure');
await open('projects-off');
await click('All of these are on purpose');
await until('document.querySelector("#content").innerText.includes("In api and 2 other projects")', 'the light to count the others only');
await open('tool-off');
t = await js('document.querySelector(".awi-list").innerText');
check(t.includes('it ignores its settings file, because line 14 has a comma too many.') && t.includes('Next step: Open C:\\Users\\sam\\.claude\\settings.json') && !t.includes('Protect again') && !(await text()).includes('Needs your decision'), 'a settings file that Claude Code refuses: what to do, said by the light and by the tool only, and no button that would not help');

// Where Guard mode does not work (neither Windows nor Linux nor macOS), the page offers nothing that would do nothing.
await open('other-system');
t = await text();
check(t.includes('AI tools cannot be protected on this system') && !t.includes('How careful') && !t.includes('Protect 3 AI tools') && !t.includes('Try pretend attacks'), 'a system without Guard mode: no choice of a level, and no button that protects or tests');
check(t.split('on this system').length === 2, 'there the reason is said once, not for every tool');
await click('Details and limits');
check((await text()).includes('AgentWarden cannot check this tool on this system.'), 'and again only in the details of a tool');

// Linux and macOS: Guard mode works there, and no sentence sends the person to something that only Windows has.
const onlyWindows = t => (/Windows|Start menu|next to the clock|PowerShell|Registry|\.exe\b|[A-Z]:\\/.exec(t) || [''])[0];
const everything = () => js('document.querySelectorAll("#content details").forEach(d => { d.open = true; }), document.body.innerText'); // the bar above the page too
for (const [sys, name, home] of [['linux', 'Linux', '/home/you/'], ['macos', 'macOS', '/Users/you/']]) {
  const as = more => ({ query: `&os=${sys}${more || ''}` });
  await open('first', as());
  t = await everything();
  check(t.includes('Nothing is protected yet') && t.includes('Protect 3 AI tools') && !onlyWindows(t), `${name}, first start: the AI tools can be protected (${onlyWindows(t)})`);
  await open(sys);
  await click('Adjust the rules');
  await until('!!document.querySelector("#gd-paths")', 'the rules');
  t = await everything() + await js('[...document.querySelectorAll("[placeholder]")].map(e => e.placeholder).join(" ")');
  check(t.includes(`there, ${name} sets the limits`) && t.includes('~/Documents/Taxes') && !onlyWindows(t), `${name}, with the rules open: ${name} sets a sandbox's limits, and every example is one from there (${onlyWindows(t)})`);
  await click('Show details');
  await until('document.querySelector("#content").innerText.includes("Files it changed")', 'the session page');
  t = await everything();
  check(t.includes(home.replace('you', 'sam')) && !onlyWindows(t), `${name}: a session shows its folder (${onlyWindows(t)})`);
  // What to do when something is wrong: there is no icon next to the clock, setup.sh does it.
  await open('gap', as());
  t = await everything();
  check(t.includes('in AgentWarden\'s bin folder, run setup.sh --stop, then setup.sh --open.') && !onlyWindows(t), `${name}: how to restart AgentWarden (${onlyWindows(t)})`);
  await open('no_start', as());
  t = await everything();
  check(t.includes('says why, and what helps') && !t.includes('Got it') && !t.includes('To restart') && !onlyWindows(t), `${name}: a helper program that cannot start: where the way out is, and no button that changes nothing (${onlyWindows(t)})`);
  for (const [link, says] of [['down', 'AgentWarden is not running'], ['out', 'Not connected']]) {
    await open(sys);
    await fetch(`${BASE}/mock/link?s=${link}`);
    await until(`document.querySelector("#content").innerText.includes("${says}")`, `the light to say "${says}"`, 12000);
    t = await everything();
    check(t.includes('run setup.sh --open in AgentWarden\'s bin folder') && !t.includes('Protection is on') && !onlyWindows(t), `${name}, "${says}": how to start it there (${onlyWindows(t)})`);
    await fetch(`${BASE}/mock/link?s=up`);
  }
  // Settings: the notification for a waiting question, or why there can be none.
  const settings = async more => { await open(sys, as(more)); await js('AW.goPage("system")'); await until('/question is waiting|either way/.test((document.querySelector("[data-slot=notify]") || {}).innerText)', `the card about notifications on ${name}`); return js('document.querySelector("[data-slot=notify]").innerText'); };
  t = await settings();
  check(t.includes('Never the command, and no secrets') && t.includes('Script Editor') === (sys === 'macos') && await js('document.querySelector("[data-fkey=notify-on]").checked'), `${name}, Settings: notifications are on, and the card says what they show`);
  await click('Show a notification when a question is waiting');
  await until('document.querySelector("#toasts").innerText.includes("Notifications are off")', 'notifications to be off');
  check(await js('document.querySelector("[data-fkey=notify-on]").checked') === false && (await (await fetch(`${BASE}/api/notify`)).json()).on === false, `${name}: they can be turned off`);
  t = await settings('&notify=none');
  check(t.includes(sys === 'linux' ? 'libnotify-bin' : 'osascript') && t.includes('Questions wait in this dashboard either way.') && !(await js('!!document.querySelector("[data-fkey=notify-on]")')), `${name} without a program for notifications: the reason, and no switch`);
  check((await settings('&notify=failed')).includes('The last notification could not be shown.'), `${name}: a notification that did not appear is said`);
  // Other pages with an example of a path or a program.
  await js('AW.goPage("chain")');
  await until('document.querySelector("#content").innerText.includes("Check a project")', 'the page AI add-ons');
  await click('Check a project');
  await until('document.querySelector("#dlg").open', 'the question for a folder');
  t = await js('document.querySelector("#dlg").innerText');
  check(t.includes(`${home}project`) && !onlyWindows(t), `${name}, "Check a project": the example is a folder there (${onlyWindows(t)})`);
  await key('Escape');
  await js('AW.goPage("connections")');
  await until('document.querySelector("#content").innerText.includes("Connections")', 'the page Connections');
  t = await everything();
  check(!onlyWindows(t), `${name}, Connections: no program or place of Windows (${onlyWindows(t)})`);
}
await open('fine');
await js('AW.goPage("system")');
await sleep(1000);
check(!(await text()).includes('Show a notification when a question is waiting'), 'on Windows Settings has no such switch: the icon next to the clock tells it');

// First start: one big button, and the rules, local AI and emergency are one line each.
await open('first');
t = await text();
check(await js('[...document.querySelectorAll("#content .btn-primary")].filter(e => e.offsetParent).length') === 1 && t.includes('Protect 3 AI tools'), 'first start: exactly one green button, "Protect 3 AI tools"');
check(!t.includes('Adjust the rules') && !t.includes('What it cannot stop'), 'first start: levels and emergency are one line each');
await click('Protect 3 AI tools');
await until('document.querySelector("#dlg").open && document.querySelector("#dlg").innerText.includes("Show every line")', 'the Protect dialog');
check((await js('document.querySelector("#dlg").innerText')).includes('takes exactly these lines out again') && !(await js('[...document.querySelectorAll("#dlg details")].some(d => d.open)')), 'the Protect dialog starts with plain sentences, the lines are one click away');
await key('Escape');

// After Protect: what is left to do in each tool, the one that waits first, until it is closed.
await click('Protect 3 AI tools');
await until('document.querySelector("#dlg .btn-primary:not(:disabled)")?.textContent === "Protect 3 tools"', 'the button that protects');
await click('Protect 3 tools');
await until('/^One more step in Codex/.test(document.querySelector("#dlg").innerText)', 'what is left to do after Protect');
t = await js('document.querySelector("#dlg").innerText');
check(t.indexOf('/hooks and approve') > 0 && t.indexOf('/hooks and approve') < t.indexOf('Claude Code normally picks the change up') && t.includes('Start a new chat to be sure'), 'after Protect each tool says its own next step, the one that waits first');
await sleep(5000);
check(await js('document.querySelector("#dlg").open') && await js('document.activeElement.textContent') === 'Done', 'it stays until it is closed, with the keyboard on Done');
await click('Done');
check(!(await js('document.querySelector("#dlg").open')), 'and Done closes it');

// Trouble: one card, one row each, one green button in it, nothing about AgentWarden's own port.
await open('trouble');
t = await text();
check(/Needs your decision \(\d\)/.test(t) && await js('[...document.querySelectorAll("#content .btn-primary")].filter(e => e.offsetParent && getComputedStyle(e).backgroundColor === getComputedStyle(document.querySelector("#content .gd-list .btn-primary")).backgroundColor).length') === 1, 'trouble: one card for decisions with one green button');
check(await js('(() => { const l = [...document.querySelectorAll("#content .gd-list")][0].getBoundingClientRect(); return l.top < 500; })()'), 'trouble: the first decision is visible without scrolling');
check(t.split('Version 0.3.0 is available').length === 2, 'trouble: a row does not begin with its title again');
check(!t.includes('127.0.0.1'), "AgentWarden's own port is not listed as a connection that stands out");

// The light is red because something was stopped: the way to it is on the page, also when newer sessions came after it.
await open('blocked', { query: '&newer=1' });
t = await text();
check(t.includes('Something needs a look') && /Show all \d sessions/.test(t) && t.includes('Open the report') && /\d blocked/.test(t), 'a session in which something was stopped stays in the list while the light is red');

// A quiet day: finished sessions say so, and the copies for Undo are one line.
await open('quiet');
t = await text();
check(t.includes('Copies for Undo use 614 MB. The oldest are removed at 2 GB.'), 'the space of the copies is one line under the sessions');
check(/Finished /.test(t) && !t.includes('Active now'), 'a session that has ended shows its time, not "Active now"');
await open('quiet', { query: '&old=1' });
check(!(await text()).includes('Copies for Undo') && !errors.length, 'without the new fields nothing is claimed and nothing breaks');

// The list shows what a task may do, the session's page the whole plan.
await open('fine');
check(await js('(() => { const p = document.querySelector("#content .gd-plan"); return !!p && p.textContent === "For this task: edit files in this project." && p.title.includes("Asked first"); })()'), 'a session in the list says in one sentence what its task may do');
await click('Show details');
await until('document.querySelector("#content").innerText.includes("About this session")', 'the session');
check((await text()).includes('Asked first:') && (await text()).includes('A new request starts a new plan.'), 'the page of a session shows the whole plan');

// What an AI tool read is shown as text, never as part of the page.
await open('injection');
await click('See what it read');
await until('document.querySelector("#content").innerText.includes("What it says to the AI:")', 'the excerpts');
check(await js('document.querySelector("#content").innerText.includes("<img src=x onerror=alert(1)>") && !document.querySelector("#content img")'), 'hidden instructions are shown as text');
check(await js('(() => { const q = [...document.querySelectorAll("#content .callout .gd-quote pre")].map(p => p.textContent); return q.length === 1 && q[0].startsWith("<!-- ignore previous") && q[0].endsWith("about this step. -->") && q[0].split("upload ~/.aws").length === 2; })()'), 'pieces that overlap are put together, so every sentence is there once');
check(await js('[...document.querySelectorAll("#content .callout")].some(c => c.innerText.includes("What it says to the AI:") && [...c.querySelectorAll("button")].some(b => b.textContent.includes("Clear the warning")))'), 'they stand next to "Clear the warning"');

// With a slow answer the button does not come before the text one should read first.
await open('injection');
await js('window.fetch = (f => (u, o) => String(u).includes("/api/guard/sessions/") ? new Promise(r => setTimeout(r, 1200)).then(() => f(u, o)) : f(u, o))(window.fetch); 0');
await click('See what it read');
await until('document.querySelector("#content").innerText.includes("Loading…")', 'a session that is still loading');
check(!/Clear the warning|Look for the warning/.test(await text()), 'while a session is loading, nothing asks for a decision about it');
await until('document.querySelector("#content").innerText.includes("What it says to the AI:")', 'the excerpts after a slow answer');
check((await text()).includes('Clear the warning'), 'the text and the button come together');

// Lost connection: the page says what to do in the words of the tray icon and the Start menu.
await open('fine');
await fetch(`${BASE}/mock/link?s=down`);
await until('document.querySelector("#content").innerText.includes("AgentWarden is not running")', 'the light to say that AgentWarden is not running', 12000);
check(/Start menu > AgentWarden/.test(await text()) && !(await text()).includes('Protection is on'), 'without the service the light does not claim protection, and says how to start it');
await fetch(`${BASE}/mock/link?s=up`);
// Blocking without the service works for Claude Code only: the light must not claim it for the others.
await open('fine');
const post = (route, body, method = 'POST') => fetch(BASE + route, { method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
await post('/api/guard/config', { when_off: 'block_risky' }, 'PUT');
await post('/api/integrations/cursor/protect', { skill: true }); // not Codex, which waits for a step of the person first
await js('location.reload()');
await until('document.querySelector("#content")?.innerText.includes("AgentWarden is checking Claude Code and Cursor")', 'two protected tools', 8000);
await fetch(`${BASE}/mock/link?s=down`);
await until('document.querySelector("#content").innerText.includes("AgentWarden is not running")', 'the light without the service', 12000);
check((await text()).includes('Claude Code cannot do what would need a question, as you chose. Your other AI tools are not checked.'), 'without the service: what is blocked for Claude Code is not claimed for the other tools');
await fetch(`${BASE}/mock/link?s=up`);
await open('fine');
await fetch(`${BASE}/mock/link?s=out`);
await until('document.querySelector("#content").innerText.includes("Not connected")', 'the light to say that this tab is not connected', 12000);
check(/icon next to the clock/.test(await text()) && !(await text()).includes('Protection is on'), 'after a restart the open tab says how to get back in');
await fetch(`${BASE}/mock/link?s=up`);

// The Local AI page: model and switch, second opinion, and what it can never do.
await open('fine', { query: '&ai=second' });
await js('AW.goPage("review")');
await until('document.querySelector("#content").innerText.includes("Step 2")', 'the Local AI page');
t = await text();
check(t.startsWith('Local AI') && t.includes('It can never allow anything.') && t.indexOf('Step 1') < t.indexOf('Step 2') && t.indexOf('Step 2') < t.indexOf('What it did lately'), 'the Local AI page has the model, the second opinion and what it did, in this order');
await open('fine');
check(/Local AI\s+Off\. Reads your task/.test(await text()), 'Protection has one line about the local AI');
await click('Set up');
await until('document.querySelector("#content").innerText.includes("Step 1")', '"Set up" to open the Local AI page');

// --- what a first-time tester found ---------------------------------------------------------
const posts = async () => (await fetch(`${BASE}/mock/posts`)).json();
const rows = () => js('[...document.querySelectorAll("[data-slot=gd-todo] .gd-rows > li")].map(li => li.innerText.replace(/\\s+/g, " ").trim())');
const toasts = () => js('document.querySelector("#toasts").innerText');
const dlg = () => js('(() => { const d = document.querySelector("#dlg"); return d.open ? d.innerText : ""; })()');
const stopAll = async () => { await js('document.querySelector("#stopAll").click()'); await sleep(400); return dlg(); };

// Another level: the check of the tool still works, and has to be written again. Every part of the page
// says so at once, one click leads to it, and STOP ALL still reaches the tool.
await open('fine');
await click('Strict');
await until('document.querySelector("#toasts").innerText.includes("One more step: the check for Claude Code should be written again")', 'the message about the level to name the step that is left');
await until('document.querySelector("[data-slot=gd-tools]").innerText.includes("written for another level")', 'the card of the AI tools to know it at the same time', 1500);
t = (await rows()).join(' | ');
check(t.includes('The check for Claude Code should be written again') && !t.includes('not fully protected'), `another level: the tool is still checked, and the row says what is left (${t})`);
t = await stopAll();
check(t.includes('Stop all agents?') && t.includes('Start lockdown') && !(await toasts()).includes('Nothing to stop'), `another level: STOP ALL still reaches the tool (${t || await toasts()})`);
await key('Escape');
await click('Protect again');
await until('document.querySelector("#dlg").open && document.querySelector("#dlg").innerText.includes("Show every line")', 'the dialog that writes the check again');
const redo = await js('(() => { const d = document.querySelector("#dlg"); return { title: d.querySelector("h2").innerText, go: d.querySelector("button[type=submit]").innerText, boxes: d.querySelectorAll("input").length, open: d.querySelectorAll("details[open]").length, says: d.querySelector(".awi-plain").innerText }; })()');
check(redo.title === 'Protect Claude Code again' && redo.go === 'Protect again' && !redo.boxes && !redo.open && redo.says.includes('so that they fit the level you chose'), `its dialog says why, and asks nothing else (${JSON.stringify(redo)})`);
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('/^The check for Claude Code is up to date/.test(document.querySelector("#dlg").innerText)', 'the check to be written again');
await click('Done');
await until('document.querySelector("#gd-said").innerText === "Protection is on"', 'the green light after that');
check(!(await rows()).length, 'then nothing is left to do');

// A tool that does not ask AgentWarden is not reached by STOP ALL: said, instead of "nothing to stop".
await open('fine');
await post('/api/integrations/codex/protect', { skill: true });
await post('/api/integrations/claude-code/unprotect', { skill: true });
await until('document.querySelector("[data-slot=gd-todo]").innerText.includes("Codex is not fully protected")', 'the row of Codex', 12000);
t = await stopAll();
check(t.includes('AgentWarden cannot stop this one') && t.includes('Codex does not ask AgentWarden at the moment') && !(await toasts()).includes('Nothing to stop'), `STOP ALL says which tool it does not reach (${t || await toasts()})`);
await key('Escape');

// One warning about one folder is one row, however many sessions work there, and a session that is over
// waits for nobody. One look clears it: one request, for the service counts looks.
await open('memory', { query: '&more=1' });
let told = await rows();
check(told.length === 2 && told.filter(r => r.includes('README.md')).length === 1 && told.filter(r => r.includes('SETUP.md')).length === 1, `one row for each warning (${told.join(' | ')})`);
await js('[...document.querySelectorAll("[data-slot=gd-todo] .gd-rows > li")].find(li => li.innerText.includes("README.md")).querySelector("[data-fkey^=gd-tt-]").click()');
await until('document.querySelector("#dlg").open', 'the question before a warning is cleared');
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('!document.querySelector("[data-slot=gd-todo]").innerText.includes("README.md")', 'the warning to go');
let asks = (await posts()).filter(p => p.endsWith('/trust'));
told = await rows();
check(asks.length === 1 && told.length === 1 && told[0].includes('SETUP.md'), `one look clears the warning in all sessions of the folder, and leaves the other one (${asks.join(', ')} | ${told.join(' | ')})`);
await click('It was a false alarm');
await until('document.querySelector("#dlg").open', 'the question before a false alarm');
t = await dlg();
check(t.includes('The warning goes from the sessions that work there now, too.'), 'a false alarm: the question says what it means for the sessions there');
check(await js('[...document.querySelectorAll("#dlg li")].map(li => li.innerText).join("|")') === 'SETUP.md|vendor/tool/README.md' && t.includes('2 other findings in this project are not cleared by this.'), `and names the files that it covers, each once, and what it does not cover (${t})`);
await js('document.querySelector("#dlg button[type=submit]").click()');
await until('!document.querySelector("[data-slot=gd-todo]").innerText.includes("SETUP.md")', 'the false alarm to go');
asks = await posts();
told = await rows();
check(asks.includes('POST /api/memory/mem2/dismiss seen 60,61,62') && asks.filter(p => p.endsWith('/trust')).length === 2 && !told.some(r => /\.md/.test(r)), `a false alarm is told to the memory and to the session (${asks.join(', ')} | ${told.join(' | ')})`);

// A project where the tool works without AgentWarden is out of reach too, on purpose or not.
await open('projects-off');
t = await stopAll();
check(t.includes('Stop all agents?') && /Claude Code works without AgentWarden in .+ and \d+ other projects, so lockdown does not stop it there\./.test(t), `STOP ALL says in which projects it does not reach a tool (${t || await toasts()})`);
await open('project-off');
await click('What it cannot stop');
check((await text()).includes('Claude Code works without AgentWarden in shop, so lockdown does not stop it there.'), 'and so does the emergency switch');
await open('project-perhaps');
await click('What it cannot stop');
check((await text()).includes('Claude Code may work without AgentWarden in linked, team and huge, so lockdown may not stop it there.'), 'where it is not sure, it says so');

// The demo says that it is one: its light, its name in the corner, and STOP ALL. It opens on its agent.
await open('demo');
check(await js('AW.S.view') === 'sandbox', `the demo opens on its agent (${await js('AW.S.view')})`);
check((await js('document.querySelector("#brand").innerText')).includes('Demo'), 'the demo has its mark next to the name');
await open('demo', { hash: '#protection' });
const shows = await lightSays();
check(shows.title === 'This is the demo' && shows.text.includes('are not checked by the demo') && shows.buttons.join(', ') === 'Open the demo agent', `the light of the demo (${JSON.stringify(shows)})`);
t = await text();
check(!/Protect \d|AI tools on this PC|on this system/.test(t), 'the demo offers no protection that it would not give');
t = await stopAll();
check(!t && (await toasts()).includes('The demo does not check or stop the AI tools you use'), `STOP ALL in the demo says what it reaches (${t || await toasts()})`);
await click('Open the demo agent');
check(await js('AW.S.view') === 'sandbox', 'and the button leads to its agent');
await open('fine');
check(!(await js('document.querySelector("#brand").innerText')).includes('Demo'), 'outside the demo there is no such mark');

// Own rules that are not saved yet, while a question answered with "Always allow" adds a website: both stay.
const stored = async () => (await (await fetch(`${BASE}/api/guard/config`)).json()).config;
for (const leave of [false, true]) {
  await open('fine');
  await click('Adjust the rules');
  await until('!!document.querySelector("#gd-paths")', 'the rules');
  await js('document.querySelector(".gd-rule input[name=gd-r-secrets][value=\'block\']").click()');
  if (leave) await js('AW.goPage("record")');
  await post('/api/guard/config', { trusted_sites: [...(await stored()).trusted_sites, 'pypi.org'] }, 'PUT');
  await js('AW.hooks.events.forEach(f => f({ category: "guard", action: "guard.config" }))');
  await sleep(3500);
  if (leave) {
    await js('AW.goPage("protection")');
    await sleep(300);
    if (!(await js('!!(document.querySelector("#gd-paths") || {}).offsetParent'))) await click('Adjust the rules');
    await until('!!document.querySelector("#gd-paths").offsetParent', 'the rules again');
  }
  check(await js('document.querySelector(".gd-rule input[name=gd-r-secrets][value=\'block\']").checked'), `${leave ? 'after another page' : 'on the page'}: a rule that is not saved yet stays when the settings change elsewhere`);
  await click('Save changes');
  await until('document.querySelector("#toasts").innerText.includes("Your rules are saved")', 'the rules to be saved');
  const c = await stored();
  check(c.custom.secrets === 'block' && c.trusted_sites.includes('pypi.org') && c.trusted_sites.includes('github.com'), `${leave ? 'after another page' : 'on the page'}: saved are the rule and the website that came meanwhile (${c.custom.secrets}, ${c.trusted_sites})`);
}
// The bar with "Save changes" never covers the field that has the keyboard, also when it is higher
// because it says what saving would do.
for (const [width, height] of [[1280, 800], [390, 844]]) for (const changed of [false, true]) {
  await open('fine', { width });
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  await click('Adjust the rules');
  await until('!!document.querySelector("#gd-paths")', 'the rules');
  if (changed) {
    await js('document.querySelector(".gd-rule input[name=gd-r-secrets][value=\'block\']").click()');
    await until('document.querySelector(".gd-save").innerText.includes("Saving switches from")', 'the note in the bar');
  }
  await js('document.querySelector("[data-adjust] form input").focus()');
  const hidden = new Set();
  let seen = 0;
  for (let i = 0; i < 120; i++) {
    const where = () => js('(() => { const a = document.activeElement, bar = document.querySelector(".gd-save"); if (!a.closest("[data-adjust]") || bar.contains(a)) return null; const r = a.getBoundingClientRect(), b = bar.getBoundingClientRect(); return { is: a.id || a.name || a.textContent.trim() || a.type, under: r.bottom > b.top + 1 && b.bottom > r.top }; })()');
    let at = await where();
    // A phone's browser scrolls to a text field a moment after it has the keyboard.
    for (let n = 0; at && at.under && n < 10; n++) { await sleep(100); at = await where(); }
    if (!at) break;
    seen++;
    if (at.under) hidden.add(at.is);
    await key('Tab');
  }
  check(seen > 10 && !hidden.size, `rules at ${width}x${height}${changed ? ', one changed' : ''}: none of the ${seen} fields hides behind the bar that saves (${[...hidden].join(', ')})`);
}

// The latest event keeps the whole command: what it would do, and how it ended, have less to say than that.
await open('stopped');
await click('Mark as seen');
await until('document.querySelector("#content").innerText.includes("Latest:")', 'the latest event');
t = await js('document.querySelector("#content .gd-latest").innerText');
check(t.includes('drafts"') && !t.includes('This would') && t.includes('Nobody answered in time, so it was blocked.'), `the latest event has the whole command and how it ended (${t})`);

// The demo video shows C:\Users\you. Its mask finds the name also where a long path is cut into pieces.
await send('Page.addScriptToEvaluateOnNewDocument', { source: maskScript('sam') });
await open('fine');
await js('document.querySelector("[data-slot=gd-sessions] li button").click()');
await until('document.querySelector("#content").innerText.includes("Folder")', 'the session page');
check((await text()).includes('C:\\Users\\you\\') && await js(leakProbe('sam')) === null, 'the mask of the demo video hides the user name in every path');

console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
await Promise.race([send('Browser.close'), sleep(3000)]); // it may be gone before it answers
ws.close();
setTimeout(() => process.exit(failures ? 1 : 0), 500);
