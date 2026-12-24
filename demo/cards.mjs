// The drawn parts of the demo video (demo/make-video.mjs): the story at the start, the title, the end card
// and the line at the top. Each card is a page with window.at(t, len, cues): it draws second t of len and
// returns a text that only changes when the picture does. The facts of the story are those of docs/WHY.md.
const STYLE = `
  * { box-sizing: border-box } html, body { margin: 0; width: 1920px; height: 1080px; overflow: hidden; background: #0b0d10; color: #e8ebef; font-family: "Segoe UI", sans-serif }
  .mid { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center }
  .mono { font-family: "Cascadia Mono", Consolas, monospace } .dim { color: #98a2b0 } .teal { color: #4fc3b1 } .red { color: #ff6b62 }`;
const page = (style, body, script) => `<!doctype html><html><head><meta charset="utf-8"><style>${STYLE}${style}</style></head><body>${body}<script>
  const $ = s => document.querySelector(s);
  const soft = x => { x = Math.min(1, Math.max(0, x)); return x * x * (3 - 2 * x); };
  /** Shows an element from second "from" on; rounded, so that an unchanged picture is the same text. */
  const seen = [];
  const fade = (s, t, from, to = 1e9) => { const v = Math.round(Math.min(soft((t - from) / 0.4), 1 - soft((t - to) / 0.4)) * 100) / 100; const e = $(s); e.style.opacity = v; seen.push(v); return v; };
  ${script}
</script></body></html>`;
const SHIELD = size => `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="#4fc3b1" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>`;

const story = page(`
  #date { position: absolute; left: 82px; top: 70px; font-size: 34px }
  #line { position: absolute; left: 82px; top: 138px; font-size: 58px; white-space: pre }
  #line b { font-weight: 400; border-radius: 8px; padding: 0 2px }
  .row { position: absolute; left: 82px; font-size: 44px; opacity: 0 } .row .k { display: inline-block; width: 330px }
  #meant { top: 270px } #read { top: 352px } #read .big { font-weight: 600 }
  #files { position: absolute; left: 82px; top: 555px; font-size: 44px; font-weight: 600 }
  canvas { position: absolute; left: 82px; top: 640px } #hours { position: absolute; right: 83px; top: 555px; font-size: 44px; font-weight: 600; opacity: 0 }
  #after { position: absolute; left: 82px; top: 990px; font-size: 32px; opacity: 0 }`,
`<div id="date" class="dim">December 24, 2026. An AI agent, on my PC</div>
<div id="line" class="mono"><span class="dim">&gt; </span><span id="typed"></span></div>
<div id="meant" class="row"><span class="k dim">It meant:</span>delete one small test folder</div>
<div id="read" class="row"><span class="k dim">Windows read:</span><span class="red big">delete the whole drive</span></div>
<div id="files"></div><div id="hours" class="red">300 to 400 hours of work</div>
<canvas width="1755" height="325"></canvas>
<div id="after" class="dim">2,550 files came back later that day. 825 are still missing.</div>`, String.raw`
  const LINE = 'cmd /c "rd /s /q \\"%CD%\\old\\""', QUOTE = LINE.indexOf('\\"');
  const COLS = 135, ROWS = 25, ALL = COLS * ROWS, PITCH = 13; // 3,375: one square is one file
  const g = $('canvas').getContext('2d');
  // The same order in every run: from the left to the right, with frayed edges.
  const order = Array.from({ length: ALL }, (_, i) => { const x = i % COLS, r = Math.abs(Math.sin(i * 12.9898) * 43758.5453) % 1; return (x / COLS) * 0.7 + r * 0.3; });
  const shade = Array.from({ length: ALL }, (_, i) => ['#3d8f84', '#4fc3b1', '#5a8fd6', '#7aa7e0', '#c9a24d'][Math.floor(Math.abs(Math.sin(i * 78.233) * 9631.7) % 1 * 5)]);
  let drawn = null;
  window.at = (t, len, cues) => {
    seen.length = 0;
    const speech = len - 0.9, cue = (name, words) => cues[name] ?? speech * words / 47;
    const n = Math.round(Math.min(1, Math.max(0, (t - 0.5) / 1.7)) * LINE.length), wrong = t >= cue('quote', 17);
    const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;'), shown = LINE.slice(0, n);
    $('#typed').innerHTML = wrong ? esc(LINE.slice(0, QUOTE)) + '<b style="background:#5a1d1a;color:#ff8f87;box-shadow:0 0 0 3px #ff6b62">' + esc(LINE.slice(QUOTE, QUOTE + 2)) + '</b>' + esc(LINE.slice(QUOTE + 2)) : esc(shown) + (n < LINE.length ? '▏' : '');
    fade('#meant', t, cue('meant', 9)); fade('#read', t, cue('read', 23));
    const gone = Math.min(1, Math.max(0, (t - cue('gone', 31)) / 2.4));
    const left = order.filter(o => o >= gone).length;
    if (left !== drawn) {
      g.clearRect(0, 0, 1755, 325);
      for (let i = 0; i < ALL; i++) { g.fillStyle = order[i] >= gone ? shade[i] : '#1b2028'; g.fillRect((i % COLS) * PITCH, Math.floor(i / COLS) * PITCH, 10, 10); }
      drawn = left;
    }
    $('#files').innerHTML = gone > 0 ? '<span class="red">' + (ALL - left).toLocaleString('en-US') + ' files gone</span>' : 'My video editing: 3,375 files, at least 95 GB';
    fade('#hours', t, cue('hours', 40)); fade('#after', t, cue('hours', 40) + 1.6);
    return [n, wrong, left, gone > 0, ...seen].join();
  };`);

const title = page(`h1 { font-size: 136px; margin: 18px 0 10px; font-weight: 600; letter-spacing: -2px } p { font-size: 46px; margin: 0 } #all { opacity: 0 }`,
`<div class="mid" id="all">${SHIELD(150)}<h1>AgentWarden</h1><p class="dim">Checks what AI agents do on your computer</p></div>`,
`window.at = (t, len) => { seen.length = 0; fade('#all', t, 0); return seen.join(); };`);

const end = page(`h1 { font-size: 112px; margin: 14px 0 44px; font-weight: 600; letter-spacing: -2px } p { margin: 0 0 20px; font-size: 48px } .s { font-size: 36px; margin-top: 34px } #all { opacity: 0 }`,
`<div class="mid" id="all">${SHIELD(120)}<h1>AgentWarden</h1><p><span class="dim">Try it in your browser:</span> csabika-dev.github.io/agentwarden</p><p><span class="dim">Get it:</span> github.com/Csabika-dev/agentwarden</p><p class="s dim">Windows, Linux and macOS</p></div>`,
`window.at = (t, len) => { seen.length = 0; fade('#all', t, 0); return seen.join(); };`);

export const CARDS = { story, title, end };

/** The line above the recordings: what this is, when it was built, and what is scripted. */
const label = (what, when, how) => page(`#l { height: 76px; display: flex; align-items: center; gap: 26px; padding: 0 28px; font-size: 30px; border-bottom: 1px solid #232a34 } b { font-weight: 600 } .right { margin-left: auto }`,
  `<div id="l">${SHIELD(38)}<b>${what}</b><span class="teal">${when}</span><span class="right dim">${how}</span></div>`, '');
export const LABELS = {
  guard: label('Guard mode', 'built during the event', 'Real Claude Code. Its AI is scripted.'),
  sandbox: label('The sandbox', 'built before the event', 'A scripted agent. The script answers for me here.'),
  web: label('Try it in your browser', 'csabika-dev.github.io/agentwarden', 'Real rules, pretend computer'),
};
