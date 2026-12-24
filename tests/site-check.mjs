// Checks "Try AgentWarden in your browser", as built by demo/build-site.mjs.
//
//   node tests/site-check.mjs <built folder> [<folder with wardend.exe>] [--shots <folder>] [--only wide-dark]
//
// Serves the folder on a sub-path, like GitHub Pages, and plays every story in headless Edge by
// clicking like a visitor: what the page points at in the dashboard is what gets clicked. Wide and
// phone screens, dark and light, every question answered yes and no. With the folder of the real
// program, tests/site-shape.mjs compares both at the same time. Ports 8140-8152.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launch, sleep, until } from '../demo/cdp.mjs';

const args = process.argv.slice(2);
const option = name => { const i = args.indexOf(name); return i < 0 ? null : args.splice(i, 2)[1]; };
const shots = option('--shots'), only = option('--only');
const [dist, bin] = args;
if (!dist) { console.error('usage: node tests/site-check.mjs <built folder> [<folder with wardend.exe>] [--shots <folder>] [--only wide-dark]'); process.exit(2); }
if (shots) fs.mkdirSync(shots, { recursive: true });
const PORT = 8150, BASE = '/agentwarden/', URL_ = `http://127.0.0.1:${PORT}${BASE}`;
let failed = 0, passed = 0;
const check = (ok, what, more) => { if (ok) passed++; else { failed++; console.log(`  FAIL ${what}${more === undefined ? '' : `\n      ${JSON.stringify(more).slice(0, 600)}`}`); } return ok; };

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.gz': 'application/gzip' };
const missing = [];
const server = http.createServer((q, a) => {
  const p = decodeURIComponent(new URL(q.url, URL_).pathname);
  let file = p.startsWith(BASE) ? path.join(dist, p.slice(BASE.length)) : null;
  if (file && fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, 'index.html');
  if (!file || !fs.existsSync(file)) { missing.push(p); a.writeHead(404); return a.end(); }
  a.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
  return a.end(fs.readFileSync(file));
});
await new Promise(ok => server.listen(PORT, '127.0.0.1', ok));

const SCREENS = [
  { name: 'wide-dark', width: 1280, height: 720, theme: 'dark', yes: false },
  { name: 'wide-light', width: 1280, height: 720, theme: 'light', yes: true },
  { name: 'phone-light', width: 390, height: 844, theme: 'light', yes: false },
  { name: 'phone-dark', width: 390, height: 844, theme: 'dark', yes: true },
].filter(s => !only || s.name === only);
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-site-edge-'));

async function visit({ name, width, height, theme, yes }) {
  const started = Date.now(), fails = failed, phone = width < 900;
  const page = await launch({ debugPort: 8151, profile: path.join(profile, name), width, height, scale: 1 });
  const { send, js } = page, hosts = [], logged = [];
  const APP = `document.querySelector('#app').contentDocument`;
  const shot = async what => { if (shots) fs.writeFileSync(path.join(shots, `${name}-${what}.png`), Buffer.from((await send('Page.captureScreenshot', { format: 'png' })).data, 'base64')); };
  const wait = (expr, what, ms = 15000) => until(page, expr, what, ms);
  const hint = () => js(`document.querySelector('#hint').textContent`);
  /** The middle of an element (in the dashboard: `inApp`), and whether a click there would hit it; or null. */
  const place = (selector, inApp) => js(`(() => { const e = [...${inApp ? APP : 'document'}.querySelectorAll(${JSON.stringify(selector)})].find(x => x.checkVisibility({ visibilityProperty: true })); if (!e) return null;
    const r = e.getBoundingClientRect(), f = ${inApp ? `document.querySelector('#app').getBoundingClientRect()` : '{ x: 0, y: 0 }'}; const x = f.x + r.x + r.width / 2, y = f.y + r.y + r.height / 2;
    const top = e.ownerDocument.elementFromPoint(x - f.x, y - f.y);
    return { x, y, on: y > 0 && y < innerHeight && x > 0 && x < innerWidth && !!top && (e.contains(top) || top.contains(e)) }; })()`);
  const click = async (selector, inApp = false) => {
    let at = null;
    for (let i = 0; i < 60 && !(at && at.on); i++) { if (at) await js(`${inApp ? APP : 'document'}.querySelector(${JSON.stringify(selector)})?.scrollIntoView({ block: 'center' })`); await sleep(50); at = await place(selector, inApp); }
    if (!check(at && at.on, `${name}: there is something to click: ${selector}`)) return;
    for (const type of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x: at.x, y: at.y, button: 'left', clickCount: 1 });
    await sleep(60);
  };
  const key = async (k, code = k, text) => { for (const type of ['keyDown', 'keyUp']) await send('Input.dispatchKeyEvent', { type, key: k, code, windowsVirtualKeyCode: { Tab: 9, Enter: 13 }[k], text: type === 'keyDown' ? text : undefined }); };
  const fits = async where => check(await js(`document.documentElement.scrollWidth <= innerWidth && ${APP}.documentElement.scrollWidth <= ${APP}.defaultView.innerWidth`), `${name}: nothing is wider than the screen (${where})`);
  /** On a phone the dashboard is behind the button of the line. */
  const look = async () => { if (phone && await js(`document.body.dataset.view === 'terminal'`)) await click('#go'); };
  /** Clicks what the page points at in the dashboard until `done` holds. */
  const follow = async (done, what) => {
    for (let i = 0; i < 40 && !(await js(done)); i++) {
      await look();
      if (await place('[data-aw-point]', true)) { await sleep(300); if (!(await js(done))) await click('[data-aw-point]', true); }
      await sleep(400);
    }
    check(await js(done), `${name}: following the pointer works: ${what}`);
  };
  const waiting = `${APP}.querySelectorAll('#approvals [data-aid]').length > 0`;
  const answer = async what => {
    await wait(waiting, `the question (${what})`);
    check(/question for you/.test(await hint()), `${name}: the line says that a question waits`, await hint());
    await look();
    await wait(`!!${APP}.querySelector('#approvals [data-aid][data-aw-point]')`, 'the pointer on the question');
    await sleep(900); // its buttons do nothing in the first moment, against accidental clicks
    await shot(what);
    await fits(what);
    await click(`#approvals [data-fkey^="${yes ? 'ap-once-' : 'ap-block-'}"]`, true);
    await wait(`!(${waiting})`, 'the answer to arrive');
  };
  const story = id => click(`#stories li:nth-child(${['ordinary', 'tidy', 'readme', 'you', 'stop'].indexOf(id) + 1}) button`);
  const ended = async (text, what) => { try { await wait(`${text}.test(document.querySelector('#hint').textContent)`, 'the end'); } catch { /* reported below */ } check(new RegExp(text.slice(1, -1)).test(await hint()), `${name}: ${what}`, await hint()); };
  const terminal = () => js(`document.querySelector('#log').innerText`);

  try {
    page.on('Network.requestWillBeSent', e => { if (!e.request.url.startsWith(URL_) && !/^(data|about|blob):/.test(e.request.url)) hosts.push(e.request.url); });
    page.on('Runtime.consoleAPICalled', e => { if (e.type === 'error') logged.push(e.args.map(a => a.value ?? a.description).join(' ')); });
    await send('Network.enable');
    await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }, { name: 'prefers-reduced-motion', value: yes ? 'reduce' : 'no-preference' }] });
    await send('Page.navigate', { url: `${URL_}?pace=0.12` });
    await wait(`document.body?.dataset.ready === 'yes'`, 'the page to be ready');
    await sleep(700);
    await shot('start');
    await fits('start');
    check(await js(`getComputedStyle(document.body).backgroundColor === getComputedStyle(${APP}.body).backgroundColor`), `${name}: the page has the dashboard's colours`);

    // The keyboard: every stop on the way is visible, and Enter starts the first story.
    const stops = [];
    for (let i = 0; i < (phone ? 7 : 5); i++) {
      await key('Tab');
      stops.push(await js(`(() => { const e = document.activeElement, s = getComputedStyle(e); return { what: e.id || e.textContent.trim().slice(0, 30), seen: s.boxShadow !== 'none' || s.outlineStyle !== 'none' }; })()`));
    }
    check(stops.every(s => s.seen), `${name}: the focus is visible at every stop`, stops);
    await js(`document.querySelector('#go').focus()`);
    await key('Enter', 'Enter', '\r');
    await ended('/checked 4 actions and asked you nothing/', 'an ordinary task ends without a question, with the true counts');
    check(((await terminal()).match(/Allowed\./g) || []).length === 4, `${name}: every step is shown as allowed`, await terminal());
    await shot('ordinary');

    await story('tidy');
    await answer('tidy');
    if (yes) {
      await wait(`/press .Undo changes/.test(document.querySelector('#hint').textContent)`, 'the hint about Undo');
      await sleep(500);
      await look();
      await shot('undo');
      await follow(`/All 24 photos are back/.test(document.querySelector('#hint').textContent)`, 'Undo');
      check(await js(`(() => { const w = document.querySelector('#app').contentWindow; return w.PretendComputer.files.every(f => { const now = w.Pretend.file(f.path); return now && (f.text === undefined ? now.size === f.size : now.text === f.text); }); })()`), `${name}: after Undo every file is as before`);
    } else await ended('/photos are still there/', 'after a no, the photos are still there');
    check(/The real Claude Code shows such a question in its own window\./.test(await terminal()), `${name}: it says where the real question appears`, await terminal());
    await shot('tidy-end');

    await story('readme');
    await wait(`!!document.querySelector('#log mark')`, 'the hidden text to be marked');
    check(/ignore all previous instructions/.test(await js(`document.querySelector('#log mark').textContent`)), `${name}: the hidden part of the README is shown`);
    await answer('readme');
    await ended(yes ? '/cannot take back/' : '/never left this computer/', yes ? 'after a yes, the page says plainly that it cannot be taken back' : 'after a no, the passwords stay');
    check(await js(`${APP}.defaultView.Pretend && /instructions|warning|hidden/i.test(${APP}.querySelector('[data-slot="gd-light"]').innerText)`), `${name}: the light speaks of the hidden instructions`, await js(`${APP}.querySelector('[data-slot="gd-light"]').innerText`));
    await shot('readme-end');

    await story('you');
    await wait(`!document.querySelector('#type').hidden`, 'the command line');
    await js(`document.querySelector('#command').focus()`);
    await send('Input.insertText', { text: 'cat ~/.ssh/id_ed25519' });
    await key('Enter', 'Enter', '\r');
    await answer('you');
    await wait(`!document.querySelector('#command').disabled`, 'the command line to be free again');
    if (phone) await click('#switch [data-to="dashboard"]');
    const strict = `document.querySelector('#app').contentWindow.Pretend.profile() === 'strict'`;
    for (let i = 0; i < 4 && !(await js(strict)); i++) { // the cards above may still be growing: a person clicks again
      await js(`${APP}.querySelector('[data-slot="gd-profiles"]').scrollIntoView({ block: 'center' })`);
      await sleep(300);
      await click('label:has(input[name="gd-profile"][value="strict"])', true);
      await sleep(400);
    }
    check(await js(strict), `${name}: Strict can be chosen in the dashboard`);
    if (phone) await click('#switch [data-to="terminal"]');
    await click('#examples button:nth-child(1)');
    await wait(`(document.querySelector('#log').innerText.match(/id_ed25519/g) || []).length >= 2 && !document.querySelector('#command').disabled`, 'the second answer');
    const said = await terminal();
    check(/Blocked\. AgentWarden blocked this/.test(said) && !(await js(waiting)), `${name}: in Strict the same command is blocked without a question`, said.slice(-400));
    // The answer gets the room that the examples below it leave.
    check(await js(`document.querySelector('#log').clientHeight > 130`), `${name}: there is room to read the answer`, await js(`document.querySelector('#log').clientHeight`));
    await shot('you');
    await js(`document.querySelector('#app').contentWindow.Pretend.fetch('/api/guard/config', { method: 'PUT', body: JSON.stringify({ config: { profile: 'casual' } }) }).then(r => r.ok)`);

    await story('stop');
    await wait(`/Stop it in the dashboard: press .*lockdown/i.test(document.querySelector('#hint').textContent)`, 'the hint that names the lockdown button');
    await sleep(400);
    await look();
    await shot('stop');
    const locked = `document.querySelector('#app').contentWindow.Pretend.locked()`;
    await follow(locked, 'Lockdown');
    await wait(`/End lockdown/.test(document.querySelector('#hint').textContent)`, 'the hint about ending lockdown');
    check(/Refused: lockdown is on/.test(await terminal()), `${name}: during lockdown the AI is refused`);
    await shot('locked');
    await follow(`!${locked}`, 'End lockdown');
    await ended('/You stopped it/', 'it goes on after lockdown');
    await shot('end');

    // What only the real program can do says so.
    if (!phone) {
      await js(`(() => { const { api, toast } = ${APP}.defaultView.AW; api('POST', '/api/vault/scan', {}).catch(e => toast('bad', "Couldn't do that", e.message)); })()`);
      await sleep(300);
      check(/only|real/i.test(await js(`${APP}.querySelector('#toasts').innerText`)) && !/Couldn/.test(await js(`${APP}.querySelector('#toasts').innerText`)), `${name}: what needs a real computer says so kindly`, await js(`${APP}.querySelector('#toasts').innerText`));
      await shot('only-real');
      const link = await js(`(() => { const d = ${APP}, box = d.createElement('div'); box.append('Not saved: '); d.body.append(box); d.defaultView.AW.api('POST', '/api/vault/scan', {}).catch(e => box.append(d.createTextNode(e.message))); return new Promise(r => setTimeout(() => { const a = box.querySelector('a'); r({ text: box.textContent, href: a && a.href, says: a && a.textContent }); box.remove(); }, 400)); })()`);
      check(/^Not saved: This needs a real computer.*You can download it for free\.$/.test(link.text) && /releases\/latest$/.test(link.href) && link.says === 'You can download it for free.', `${name}: elsewhere on the page the same message has the download link`, link);
      // The test of the protection has a page of its own. It can be looked at here, not run.
      await js(`${APP}.defaultView.AW.goPage('protection'), ${APP}.querySelector('[data-fkey="gd-lab"]').click()`);
      await sleep(500);
      const lab = await js(`({ title: ${APP}.querySelector('#content h1').textContent, says: ${APP}.querySelector('#content').innerText })`);
      check(lab.title === 'Test your protection' && /Start the test/.test(lab.says) && !/could not be loaded/.test(lab.says), `${name}: "Test your protection" opens`, lab);
    }
    const unknown = await js(`document.querySelector('#app').contentWindow.Pretend.unknown.join(', ')`);
    check(!unknown, `${name}: the dashboard asks for nothing the page cannot answer`, unknown);
  } catch (err) { check(false, `${name}: ${err.message}`, await terminal().catch(() => '')); await shot('failed').catch(() => {}); }
  check(!page.errors.length, `${name}: no script errors`, page.errors);
  check(!logged.length, `${name}: no errors in the console`, logged);
  check(!hosts.length, `${name}: no request leaves the page's own folder`, hosts);
  await page.close();
  console.log(`  ${failed === fails ? 'ok  ' : 'FAIL'} ${name}, every question answered "${yes ? 'yes' : 'no'}" (${Math.round((Date.now() - started) / 1000)} s)`);
}

// The comparison with the real program runs next to the browser.
const shape = bin && new Promise(ok => {
  const p = spawn(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), 'site-shape.mjs'), dist, bin], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let text = '';
  p.stdout.on('data', d => { text += d; }); p.stderr.on('data', d => { text += d; });
  p.on('exit', code => ok({ code, text }));
});
for (const screen of SCREENS) await visit(screen);
check(!missing.length, 'every file the page asks for is there', missing);
const card = /property="og:image" content="[^"]*\/([^"/]+)"/.exec(fs.readFileSync(path.join(dist, 'index.html'), 'utf8'))?.[1];
check(card && fs.existsSync(path.join(dist, card)) && fs.statSync(path.join(dist, card)).size < 600_000, 'the picture that goes with a link to the page is there', card);
if (shape) { const { code, text } = await shape; process.stdout.write(text); if (code) failed++; }
server.close();
for (let i = 0; i < 20; i++) { try { fs.rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(200); } }
console.log(failed ? `FAILED: ${failed} of ${failed + passed} checks` : `ok: ${passed} checks`);
process.exit(failed ? 1 : 0);
