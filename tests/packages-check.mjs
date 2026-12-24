// Are the packages AgentWarden calls well known (crates/warden-core/src/packages/*.txt) still real and
// still popular? Asks the public registries about every name.
//
// NOT part of CI, nor of tests/all.mjs: it needs the internet and takes about half an hour (it asks
// slowly, as the registries want), and the numbers are other ones every day. Run it before the lists
// are changed, and now and then.
//
//   node tests/packages-check.mjs [npm] [pypi] [crates] [--list <file>] [--answers <file.json>]
//
//   --list      checks the names of another file (one registry only), for example new candidates
//   --answers   keeps every answer in this file and asks again only for what is not in it yet
//
// It sends the name of a package and nothing else, only reads (GET), and never downloads or installs a
// package. Sources: api.npmjs.org and registry.npmjs.org, pypistats.org and pypi.org, crates.io.
// Exit code 0 = every name exists, is not withdrawn, and has at least the downloads its list asks for.
import fs from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = k => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : undefined; };
const ALL = ['npm', 'pypi', 'crates'];
const which = argv.filter((a, i) => !a.startsWith('--') && !['--list', '--answers'].includes(argv[i - 1]));
if (which.some(w => !ALL.includes(w)) || (opt('list') && which.length !== 1)) {
  console.error('usage: node tests/packages-check.mjs [npm] [pypi] [crates] [--list <file>, with one registry] [--answers <file.json>]');
  process.exit(2);
}
const LISTS = path.join(import.meta.dirname, '..', 'crates', 'warden-core', 'src', 'packages');
const answersFile = opt('answers') && path.resolve(opt('answers'));
const answers = answersFile && fs.existsSync(answersFile) ? JSON.parse(fs.readFileSync(answersFile, 'utf8')) : {};
const keep = () => { if (answersFile) fs.writeFileSync(answersFile, JSON.stringify(answers)); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** One question to a registry: JSON, or null when it does not know the name. Never faster than `pause`. */
let last = 0;
async function get(url, pause, { body = true } = {}) {
  for (let tries = 0; ; tries++) {
    await sleep(Math.max(0, last + pause - Date.now()));
    last = Date.now();
    let r;
    try {
      r = await fetch(url, { headers: { 'User-Agent': 'package-list-check/1.0', Accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
    } catch (e) {
      if (tries >= 4) throw new Error(`${url}: ${e.message}`);
      await sleep(5000 * (tries + 1));
      continue;
    }
    if (r.status === 404) { await r.body?.cancel(); return null; }
    if (r.status === 429 || r.status >= 500) {
      await r.body?.cancel();
      if (tries >= 6) throw new Error(`${url}: status ${r.status}`);
      await sleep(Math.max(Number(r.headers.get('retry-after')) || 0, 20 * (tries + 1)) * 1000);
      continue;
    }
    if (!r.ok) throw new Error(`${url}: status ${r.status}`);
    // pypistats says how many questions are left until when.
    const left = Number(r.headers.get('x-ratelimit-remaining') ?? 99), until = Number(r.headers.get('x-ratelimit-reset') ?? 0) * 1000;
    if (left < 3 && until > Date.now()) last = until;
    if (!body) { await r.body?.cancel(); return {}; }
    return r.json();
  }
}

/** For each registry: the downloads of many names, and whether one can still be installed. */
const ask = {
  npm: {
    async downloads(names, got) {
      const plain = names.filter(n => !n.startsWith('@')), scoped = names.filter(n => n.startsWith('@'));
      for (let i = 0; i < plain.length; i += 100) {
        const part = plain.slice(i, i + 100), all = await get(`https://api.npmjs.org/downloads/point/last-month/${part.join(',')}`, 1000);
        // One name alone gets its answer without the name around it.
        for (const n of part) got(n, (part.length === 1 ? all : all?.[n])?.downloads ?? 0);
      }
      for (const n of scoped) got(n, (await get(`https://api.npmjs.org/downloads/point/last-month/${n}`, 350))?.downloads ?? 0);
    },
    async trouble(name) {
      const p = await get(`https://registry.npmjs.org/${name.replace('/', '%2f')}/latest`, 300);
      if (!p) return 'does not exist';
      if (/-security/.test(p.version)) return 'was withdrawn by npm (only a placeholder is left)';
      return p.name === name ? '' : `is called ${p.name}`;
    },
  },
  pypi: {
    async downloads(names, got) {
      for (const n of names) got(n, (await get(`https://pypistats.org/api/packages/${n}/recent`, 1100))?.data?.last_month ?? 0);
    },
    async trouble(name) {
      return (await get(`https://pypi.org/pypi/${name}/json`, 300, { body: false })) ? '' : 'does not exist';
    },
  },
  crates: {
    async downloads(names, got) {
      for (let i = 0; i < names.length; i += 50) {
        const part = names.slice(i, i + 50);
        const all = await get(`https://crates.io/api/v1/crates?per_page=100&${part.map(n => `ids%5B%5D=${n}`).join('&')}`, 1500);
        for (const n of part) {
          const c = all.crates.find(c => c.name === n);
          got(n, c && !c.yanked ? c.recent_downloads : 0);
        }
      }
    },
    // What the count comes from says that too.
    async trouble() { return ''; },
  },
};

let bad = 0;
for (const registry of which.length ? which : ALL) {
  const file = opt('list') ? path.resolve(opt('list')) : path.join(LISTS, `${registry}.txt`);
  const text = fs.readFileSync(file, 'utf8');
  const floor = Number((/^# floor: ([\d,]+)/m.exec(text)?.[1] || '0').replaceAll(',', ''));
  const names = [...new Set(text.split('\n').filter(l => !l.startsWith('#')).flatMap(l => l.split(/\s+/)).filter(Boolean))];
  const known = (answers[registry] ||= {});
  const wrong = [];
  await ask[registry].downloads(names.filter(n => known[n]?.downloads === undefined), (n, downloads) => {
    known[n] = { downloads };
    if (Object.keys(known).length % 50 === 0) keep();
  });
  keep();
  for (const n of names) {
    // A name nobody downloads needs no second look.
    if (known[n].downloads && known[n].trouble === undefined) {
      known[n].trouble = await ask[registry].trouble(n);
      if (Math.random() < 0.05) keep();
    }
    if (!known[n].downloads) wrong.push([n, 'does not exist, or nobody downloads it']);
    else if (known[n].trouble) wrong.push([n, known[n].trouble]);
    else if (known[n].downloads < floor) wrong.push([n, `${known[n].downloads.toLocaleString('en-US')} downloads`]);
  }
  keep();
  bad += wrong.length;
  console.log(`${registry}: ${names.length} names${floor ? `, at least ${floor.toLocaleString('en-US')} downloads each` : ''}: ${wrong.length ? `${wrong.length} do not fit` : 'all fit'}`);
  for (const [n, why] of wrong) console.log(`  ${n}: ${why}`);
}
process.exitCode = bad ? 1 : 0;
