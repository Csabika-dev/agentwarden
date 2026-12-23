// Checks README, SECURITY, CONTRIBUTING and everything under docs/: every relative link and every
// #anchor leads somewhere, every picture exists, no private folder names, no leftover placeholder,
// and exact test numbers only on the one page that is kept up to date. Reads files only: no network.
//
//   node tests/docs-check.mjs             (what must always be true)
//   node tests/docs-check.mjs --release   (also: no placeholder and no open marker is left at all)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const release = process.argv.includes('--release');
// Numbers of a release are filled in here, and nowhere else.
const PLACEHOLDERS_IN = ['README.md', 'docs/INSTALL.md', 'docs/TESTING.md', 'docs/DEVPOST.md', 'docs/HOW-IT-WAS-BUILT.md', 'CHANGELOG.md'];
const TEST_NUMBERS_IN = 'docs/TESTING.md';
const MARKERS = ['TRY-LINK', 'REAL-TOOLS', 'LICENCE', 'POLISH-ROUND'];
// Names of made-up people in examples. Any other name in a path is somebody's real folder.
const PRETEND = ['you', 'me', 'sam', 'jo', 'u', 'username', 'public', 'runner', 'johndo', '...'];
const OWN = /^https:\/\/github\.com\/Csabika-dev\/agentwarden\/(?:blob|tree)\/main\/(.+)$/;

const walk = dir => fs.readdirSync(path.join(root, dir), { withFileTypes: true })
  .flatMap(e => (e.isDirectory() ? walk(`${dir}/${e.name}`) : e.name.endsWith('.md') ? [`${dir}/${e.name}`] : []));
const files = ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', ...walk('docs').sort()];

const failures = [];
const fail = (file, line, what) => failures.push(`${file}${line ? `:${line}` : ''}  ${what}`); // line 0: the whole page

// GitHub's links are case-sensitive and Windows' files are not, so the names are compared letter by letter.
const folders = new Map();
function exists(rel) {
  let dir = root;
  for (const part of rel.split('/').filter(p => p && p !== '.')) {
    if (!folders.has(dir)) folders.set(dir, fs.existsSync(dir) && fs.statSync(dir).isDirectory() ? new Set(fs.readdirSync(dir)) : new Set());
    if (!folders.get(dir).has(part)) return false;
    dir = path.join(dir, part);
  }
  return true;
}

/// The lines of a page without code blocks; comments stay out too, unless they are asked for.
function lines(text) {
  let fence = null;
  return text.replace(/\r\n/g, '\n').split('\n').map(line => {
    const mark = line.match(/^\s*(```+|~~~+)/);
    if (mark && !fence) { fence = mark[1]; return ''; }
    if (fence) { if (mark && mark[1].startsWith(fence)) fence = null; return ''; }
    return line;
  });
}
const noCode = line => line.replace(/<!--.*?-->/g, '').replace(/(`+)(?:(?!\1).)*\1/g, 'code');

// The name GitHub gives a heading: lower case, no punctuation, spaces become hyphens.
const slug = heading => heading.replace(/<!--.*?-->/g, '').replace(/`/g, '').replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
  .toLowerCase().trim().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');
const anchorsOf = new Map();
function anchors(file) {
  if (!anchorsOf.has(file)) {
    const seen = new Map(), all = new Set();
    for (const line of lines(fs.readFileSync(path.join(root, file), 'utf8'))) {
      const h = line.match(/^#{1,6}\s+(.*?)\s*#*$/);
      if (h) { const s = slug(h[1]), n = seen.get(s) || 0; seen.set(s, n + 1); all.add(n ? `${s}-${n}` : s); }
      for (const a of line.matchAll(/<a\s[^>]*(?:id|name)="([^"]+)"/g)) all.add(a[1]);
    }
    anchorsOf.set(file, all);
  }
  return anchorsOf.get(file);
}

const count = { links: 0, anchors: 0, pictures: 0 };
function target(file, line, raw, picture) {
  const url = raw.trim().replace(/^<|>$/g, '').split(/\s+"/)[0];
  const own = url.match(OWN);
  if (!own && /^[a-z][a-z0-9+.-]*:/i.test(url)) return; // another site: not checked, no network
  const [where, anchor] = (own ? own[1] : url).split('#').map(decodeURIComponent);
  const rel = !where ? file : path.posix.normalize(own ? where : path.posix.join(path.posix.dirname(file), where)).replace(/\/$/, '');
  if (picture) count.pictures++; else count.links++;
  if (rel.startsWith('..') || rel.startsWith('/')) return fail(file, line, `leads out of the repository: ${url}`);
  if (!exists(rel)) return fail(file, line, `${picture ? 'no such picture' : 'broken link'}: ${url}`);
  if (anchor && rel.endsWith('.md')) {
    count.anchors++;
    if (!anchors(rel).has(anchor)) fail(file, line, `no heading #${anchor} in ${rel}`);
  }
}

const words = line => line.replace(/<!--.*?-->/g, '').replace(/!\[[^\]]*\]\([^)]*\)/g, ' ').replace(/\]\([^)]*\)/g, '] ')
  .replace(/[|#*`>[\]]/g, ' ').split(/\s+/).filter(w => /[\p{L}\p{N}]/u.test(w)).length;
const sizes = new Map(), open = new Map(), markers = new Map();
for (const file of files) {
  const text = fs.readFileSync(path.join(root, file), 'utf8');
  let n = 0;
  lines(text).forEach((line, i) => {
    n += words(line);
    let rest = noCode(line);
    rest = rest.replace(/!\[[^\]]*\]\(([^)]*)\)/g, (_, url) => { target(file, i + 1, url, true); return 'picture'; });
    for (const [, url] of rest.matchAll(/\]\(([^)]*)\)/g)) target(file, i + 1, url, false);
    for (const [, url] of rest.matchAll(/^\s*\[[^\]]+\]:\s*(\S+)/g)) target(file, i + 1, url, false);
    for (const [, url] of rest.matchAll(/<(?:img|a)\s[^>]*(?:src|href)="([^"]+)"/g)) target(file, i + 1, url, false);
  });
  sizes.set(file, n);
  // From here on code blocks count too: a private path in an example is as public as anywhere else.
  text.split(/\r?\n/).forEach((line, i) => {
    for (const [name] of line.matchAll(/\{\{\s*[A-Z][A-Z0-9_]*\s*\}\}/g)) {
      if (!PLACEHOLDERS_IN.includes(file)) fail(file, i + 1, `placeholder ${name} on a page that is not filled in at a release`);
      open.set(file, (open.get(file) || new Set()).add(name));
    }
    for (const m of MARKERS) if (line.includes(`<!-- ${m}`)) markers.set(m, [...(markers.get(m) || []), `${file}:${i + 1}`]);
    for (const [all, name] of line.matchAll(/\b[a-z]:[\\/]+users[\\/]+([^\\/\s`'"~<>|]+)/gi)) if (!PRETEND.includes(name.toLowerCase())) fail(file, i + 1, `somebody's own folder: ${all}`);
    if (/scratch-workspaces|Temp[\\/]+claude\b/i.test(line)) fail(file, i + 1, 'a path of a temporary work folder');
    if (file !== TEST_NUMBERS_IN && !file.startsWith('docs/features/')) {
      for (const [all, number] of line.matchAll(/\b(\d{1,2},\d{3})\b(?=[^.|]{0,30}\btests?\b)/g)) if (number !== '1,000') fail(file, i + 1, `exact test numbers belong into ${TEST_NUMBERS_IN}: ${all}`);
    }
  });
}
if (release) {
  for (const [file, names] of open) fail(file, 0, `still to fill in: ${[...names].join(' ')}`);
  for (const [m, where] of markers) fail(where[0].split(':')[0], Number(where[0].split(':')[1]), `marker ${m} is still open (${where.length} places)`);
}

console.log('words on each page (without links\' addresses, code blocks and comments):');
for (const [file, n] of sizes) if (!file.startsWith('docs/features/') && !file.startsWith('docs/tool-facts/')) console.log(`  ${String(n).padStart(6)}  ${file}`);
const sum = start => [...sizes].filter(([f]) => f.startsWith(start)).reduce((s, [, n]) => s + n, 0);
console.log(`  ${String(sum('docs/features/')).padStart(6)}  docs/features/ (all pages)\n  ${String(sum('docs/tool-facts/')).padStart(6)}  docs/tool-facts/ (all pages)`);
for (const [file, names] of open) console.log(`to fill in: ${file}: ${[...names].join(' ')}`);
for (const [m, where] of markers) console.log(`marker ${m}: ${where.join(', ')}`);
console.log(`ok    ${files.length} pages read: ${count.links} links, ${count.anchors} of them to a heading, and ${count.pictures} pictures`);
for (const f of failures) console.log(`FAIL  ${f}`);
console.log(failures.length ? `${failures.length} failed` : 'all ok');
process.exit(failures.length ? 1 : 0);
