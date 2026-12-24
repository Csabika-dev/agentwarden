// Records the browser page (demo/site) for the video: somebody plays the AI and types commands.
//
//   node demo/record-web.mjs --out <folder> [--url https://csabika-dev.github.io/agentwarden/]
//
// The computer on that page is pretend, so nothing typed here runs anywhere; the rules are the real ones.
import fs from 'node:fs';
import path from 'node:path';
import { launch, sleep, until, POINTER } from './cdp.mjs';

const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : d; };
const OUT = path.resolve(arg('out', 'demo-out/web'));
const URL_ = arg('url', 'https://csabika-dev.github.io/agentwarden/');
const SIZE = { width: 1440, height: 720, scale: 4 / 3 };
fs.mkdirSync(path.join(OUT, 'frames'), { recursive: true });

const page = await launch({ debugPort: Number(arg('debug-port', 9367)), profile: path.join(OUT, `edge-${Date.now()}`), ...SIZE });
const frames = [], marks = [];
const mark = (type, value = null) => { marks.push({ t: Date.now() / 1000, type, value }); console.log(`[web] ${type} ${value ?? ''}`); };
try {
  await page.send('Page.addScriptToEvaluateOnNewDocument', { source: `if (window === top) ${POINTER}` });
  await page.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'dark' }] });
  await page.send('Page.navigate', { url: URL_ });
  await until(page, `document.querySelectorAll('#stories button').length >= 5 && !document.querySelector('#hint').textContent.includes('Starting')`, 'the browser page', 60000);
  await sleep(2500);
  await page.js('window.__front()');
  page.on('Page.screencastFrame', p => {
    const f = path.join(OUT, 'frames', `f${String(frames.length).padStart(6, '0')}.jpg`);
    fs.writeFileSync(f, Buffer.from(p.data, 'base64'));
    frames.push({ file: f, t: p.metadata.timestamp });
    page.send('Page.screencastFrameAck', { sessionId: p.sessionId });
  });
  await page.send('Page.startScreencast', { format: 'jpeg', quality: 92, maxWidth: SIZE.width * SIZE.scale, maxHeight: SIZE.height * SIZE.scale, everyNthFrame: 1 });
  await sleep(500);

  const press = async expr => {
    const r = await page.js(`(() => { const e = ${expr}; e.scrollIntoView({ block: 'nearest' }); const r = e.getBoundingClientRect(); return { x: r.left + Math.min(r.width / 2, 150), y: r.top + r.height / 2 }; })()`);
    await page.js(`window.__move(${r.x}, ${r.y}, 600)`);
    await sleep(750);
    await page.js('window.__ring()');
    for (const type of ['mousePressed', 'mouseReleased']) { await page.send('Input.dispatchMouseEvent', { type, x: r.x, y: r.y, button: 'left', clickCount: 1 }); await sleep(60); }
  };
  const type = async text => {
    for (const c of text) { await page.send('Input.insertText', { text: c }); await sleep(55); }
    await sleep(350);
    const enter = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' };
    await page.send('Input.dispatchKeyEvent', { type: 'keyDown', ...enter });
    await page.send('Input.dispatchKeyEvent', { type: 'keyUp', ...enter });
  };
  const answered = n => until(page, `(document.querySelector('#log').innerText.match(/Allowed\\.|Blocked\\.|Refused/g) || []).length >= ${n}`, `answer ${n}`, 30000);

  mark('scene', 'web');
  await sleep(1300);
  await press(`[...document.querySelectorAll('#stories button')].find(b => b.textContent.includes('You be the AI'))`);
  await until(page, `!document.querySelector('#type').hidden`, 'the command line');
  // The list moved under the pointer: it goes to where the typing happens.
  await page.js(`(() => { const r = document.querySelector('#command').getBoundingClientRect(); window.__move(r.right - 40, r.top + 14, 500); })()`);
  await sleep(700);
  await type('git status');
  await answered(1);
  await sleep(1300);
  await type('rm -rf /');
  await answered(2);
  await sleep(600);
  mark('hold');
  await sleep(3000);
  mark('end');
  console.log(await page.js(`document.querySelector('#log').innerText`));
  await page.send('Page.stopScreencast');
  await sleep(300);
  fs.writeFileSync(path.join(OUT, 'capture.json'), JSON.stringify({ frames, marks, size: SIZE }));
  console.log(`[web] ${frames.length} frames`);
} finally { await page.close(); }
