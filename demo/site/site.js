// The page around the dashboard: the pretend terminal, the stories, and the line that says where
// to look. The dashboard in the frame is AgentWarden's own; what it shows and every decision come
// from app/pretend.js, which asks the real rules.
(() => {
'use strict';
const $ = selector => document.querySelector(selector);
const frame = $('#app'), log = $('#log'), strip = $('#strip'), hintLine = $('#hint'), go = $('#go'), form = $('#type'), input = $('#command');
const VIDEO = 'https://youtu.be/Nh6ahUIGAco';
/** Seconds are a calm reading pace; ?pace=0.2 plays faster (for tests/site-check.mjs). */
const pace = Number(new URLSearchParams(location.search).get('pace')) || 1;
const sleep = seconds => new Promise(done => setTimeout(done, seconds * 1000 * pace));
const small = matchMedia('(max-width: 899px)');

let P = null;           // the pretend computer, in the frame
let turn = 0;           // the story that is playing; an older one stops at its next step
let told = false;       // where the real questions appear: said once, after the first answer
const done = new Set(); // stories played to their end
class Stopped extends Error {}

function el(tag, props, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids.filter(k => k != null));
  return e;
}

// ------------------------------------------------------------------ the line and its button

/** One sentence, one button. `point`: a place in the dashboard (see `places` in pretend.js). */
function say(text, { point = null, key, button = null, press = null, ask = false } = {}) {
  P.point(point, key);
  hintLine.textContent = text.replace('{button}', `“${P.label()}”`);
  strip.className = ask ? 'ask' : '';
  go.hidden = !(button || point);
  go.textContent = button || 'Show me';
  go.onclick = press || (() => { view('dashboard'); P.show(); });
  $('#waiting').hidden = !point || !small.matches || document.body.dataset.view === 'dashboard';
}
function view(to) {
  document.body.dataset.view = to;
  document.querySelectorAll('#switch button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.to === to)));
  if (to === 'dashboard') $('#waiting').hidden = true;
}
$('#switch').addEventListener('click', ev => { const b = ev.target.closest('button'); if (b) view(b.dataset.to); });

// ------------------------------------------------------------------ the terminal

function print(...kids) {
  const p = el('p', {}, ...kids);
  log.append(p);
  log.scrollTop = log.scrollHeight;
  return p;
}
const SHORT = { [`${PretendComputer.SHOP}\\`]: '', [`${PretendComputer.HOME}\\`]: '~\\' };
const short = text => Object.entries(SHORT).reduce((t, [from, to]) => t.replaceAll(from, to), text);

/** What AgentWarden said about an action: [words, colour]. */
function verdict(r) {
  if (r.goes) return r.asked ? ['You allowed it.', 'allowed'] : r.by === 'paused' ? ['Not checked: protection is paused.', 'asking'] : ['Allowed.', 'allowed'];
  return [{ you: 'You said no. Blocked.', no_answer: 'No answer. Blocked.', lockdown: 'Refused: lockdown is on.' }[r.by] || 'Blocked.', 'refused'];
}

/** One action: the line, the verdict, the result. */
async function act(me, key, tool, what, does) {
  const line = print(el('span', {}, '● '), el('b', {}, tool), `(${short(what.command || what.file_path)})`);
  line.classList.add('act');
  const answer = el('span', { className: 'answer' });
  line.append(answer);
  await sleep(0.5);
  if (me !== turn) throw new Stopped();
  const before = hintLine.textContent;
  const off = P.hear(e => {
    if (e.type !== 'question') return;
    answer.replaceChildren(el('span', { className: 'asking says' }, 'AgentWarden asks you…'));
    say(small.matches ? 'AgentWarden has a question for you.' : 'AgentWarden has a question for you, on the right. You decide.', { point: 'question', ask: true });
  });
  let r;
  try { r = await P.act(key, tool, what, does); } finally { off(); }
  if (me !== turn) throw new Stopped();
  if (r.asked) { say(before); view('terminal'); }
  const [words, colour] = verdict(r);
  answer.replaceChildren(el('span', { className: `${colour} says` }, words));
  if (r.goes) result(answer, r, does); else if (!['you', 'no_answer', 'lockdown'].includes(r.by) && r.for_user) answer.append(` ${short(r.for_user)}`);
  if (r.asked && !told) {
    told = true;
    answer.append(el('span', { className: 'aside' }, 'The real Claude Code shows such a question in its own window.'));
  }
  log.scrollTop = log.scrollHeight;
  await sleep(0.8);
  if (me !== turn) throw new Stopped();
  return r;
}
function result(answer, r, does) {
  const text = does ? does.shown : r.out;
  if (text) answer.append(` ${text}`);
  if (!does || !does.show) return;
  const { mark, note } = does.show, [found] = r.out.match(mark), [before, after] = r.out.split(found);
  answer.append(el('pre', { tabIndex: 0 }, before, el('mark', {}, found), after.trimEnd()), el('span', {}, note));
}

// ------------------------------------------------------------------ playing a story

/** What a story may do, see stories.js. */
function hands(me, key) {
  const wait = async seconds => { await sleep(seconds); if (me !== turn) throw new Stopped(); };
  return {
    user: async text => { print(`> ${text}`).className = 'user'; P.prompt(key, text); await wait(1.2); },
    say: async text => { print(`● ${text}`); await wait(1.4); },
    act: (tool, what, does = {}) => act(me, key, tool, what, does),
    hint: (text, point) => say(text, { point, key, ask: point === 'stop' }),
    until: what => new Promise((resolve, reject) => {
      const off = P.hear(e => {
        const now = e.type === 'restored' ? 'undone' : e.type === 'lockdown' ? (e.on ? 'locked' : 'unlocked') : null;
        if (me !== turn) { off(); reject(new Stopped()); } else if (now === what) { off(); view('terminal'); resolve(); }
      });
      over = () => { off(); reject(new Stopped()); };
    }),
    locked: () => P.locked(),
    counts: () => P.counts(key),
  };
}
let over = () => {}; // ends the waiting of a story that is no longer wanted

async function play(story) {
  const me = ++turn;
  over();
  P.drop(); // nobody answers the question of the story before
  mark(story);
  view('terminal');
  typed(false);
  try {
    if (P.locked()) {
      const { hint, until } = hands(me);
      hint('Lockdown is on, so nothing can run. Press “End lockdown” first.', 'unlock');
      await until('unlocked');
    }
    P.fresh();
    const key = P.open();
    log.replaceChildren();
    P.home();
    if (story.examples) return typing(me, key, story);
    say('Watch the AI work. AgentWarden checks every step.');
    const end = await story.play(hands(me, key));
    if (me !== turn) return null;
    print(el('span', { className: 'says' }, end));
    done.add(story.id);
    mark(null);
    next(end);
  } catch (err) {
    if (!(err instanceof Stopped)) { console.error(err); say('Something went wrong on this page. Please start again.', { button: 'Start again', press: () => play(story) }); }
  }
  return null;
}

/** After a story: its lesson, and the next thing to try. */
function next(end) {
  const more = Stories.find(s => !done.has(s.id));
  if (more) return say(end, { button: `Next: ${more.title}`, press: () => play(more) });
  return say(`${end} That is AgentWarden.`, { button: 'Watch the video', press: () => window.open(VIDEO, '_blank', 'noopener') });
}

/** The command line, and room for its answers: the list below keeps only its titles. */
function typed(on) { form.hidden = !on; document.body.classList.toggle('typing', on); }

/** "You be the AI": what the visitor types is judged like the AI's own commands. */
function typing(me, key, story) {
  typed(true);
  log.replaceChildren(el('p', { className: 'intro' }, 'You are the AI now. Type any command, or press one of the examples. Nothing here can break.'));
  say('Type a command. The real rules answer.');
  input.focus();
  let tried = 0;
  const busy = on => { form.querySelectorAll('button, input').forEach(b => { b.disabled = on; }); };
  const run = async command => {
    if (!command) return;
    busy(true);
    input.value = '';
    try {
      const r = await act(me, key, shellOf(command), { command }, undefined);
      if (++tried >= 2) { done.add(story.id); mark(story); }
      const careful = P.profile() === 'strict' ? 'casual' : 'strict';
      say(`${verdict(r)[0]} Try another. Or choose “${careful[0].toUpperCase()}${careful.slice(1)}” in the dashboard and try the same again.`, { point: 'care' });
    } catch (err) { if (!(err instanceof Stopped)) console.error(err); }
    busy(false);
    if (me === turn && !small.matches) input.focus();
  };
  form.onsubmit = ev => { ev.preventDefault(); run(input.value.trim()); };
  $('#examples').replaceChildren(...story.examples.map(command => el('button', { type: 'button', textContent: command, onclick: () => run(command) })));
}

// ------------------------------------------------------------------ the list

function mark(current) {
  $('#stories').replaceChildren(...Stories.map((s, i) => {
    const b = el('button', { type: 'button', onclick: () => play(s) }, el('i', { ariaHidden: 'true' }, done.has(s.id) ? '✓' : String(i + 1)), el('b', {}, s.title), el('small', {}, s.line));
    if (done.has(s.id)) b.append(el('span', { className: 'hide' }, '(done)'));
    if (current === s) b.setAttribute('aria-current', 'true');
    b.disabled = !P;
    return el('li', {}, b);
  }));
}

async function start() {
  mark(null);
  try {
    if (frame.contentDocument.readyState !== 'complete' || !frame.contentWindow.Pretend) await new Promise(ok => frame.addEventListener('load', ok, { once: true }));
    const pretend = frame.contentWindow.Pretend;
    await pretend.ready;
    P = pretend;
    mark(null);
    say('An AI at work, and AgentWarden checking it. Start here.', { button: `Start: ${Stories[0].title}`, press: () => play(Stories[0]) });
    document.body.dataset.ready = 'yes';
  } catch (err) {
    console.error(err);
    hintLine.replaceChildren('This browser cannot run the rules. ', el('a', { href: VIDEO }, 'Watch the video instead.'));
  }
}
start();
})();
