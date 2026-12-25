// AgentWarden package maker for Linux and macOS, for the publisher. .github/workflows/packages.yml
// runs it on GitHub's machines, one for each system and processor. It makes what people download
// and start with setup.sh, without Rust or a compiler:
//   AgentWarden-<version>-<linux|macos>-<x64|arm64>.tar.gz and .tar.gz.sha256
// It publishes nothing. (Windows: Package.ps1.)
//
//   node packaging/package-unix.mjs --out DIR [--apple-chip] [--allow-dirty] [--target-dir DIR]
//
//   --out DIR          where the two files go (outside the repository)
//   --apple-chip       on a Mac with an Intel chip: make the package for Apple chips. Its programs
//                      cannot be started there, and its README-FIRST.txt says so
//   --allow-dirty      package a folder with changes that are not committed (for trying things out)
//   --target-dir DIR   the build folder (default: target/package; the flags below would make every
//                      other build start over)
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';

const root = path.resolve(import.meta.dirname, '..');
const arg = k => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : null; };
const die = why => { console.error(`The package was not made: ${why}`); process.exit(1); };
const step = what => console.log(`- ${what}`);
const run = (exe, args, opt = {}) => {
  const r = spawnSync(exe, args, { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'inherit'], ...opt });
  if (r.status !== 0) die(`${exe} ${args[0]} failed${r.error ? ` (${r.error.message})` : ''}`);
  return (r.stdout || '').trim();
};

const system = { linux: 'linux', darwin: 'macos' }[process.platform], own = { x64: 'x64', arm64: 'arm64' }[process.arch];
if (!system || !own) die(`it runs on Linux and macOS with an x64 or arm64 processor, not on ${process.platform} ${process.arch}`);
const foreign = process.argv.includes('--apple-chip'), cpu = foreign ? 'arm64' : own;
if (foreign && (system !== 'macos' || own !== 'x64')) die('--apple-chip is for a Mac with an Intel chip');
if (!arg('out')) die('say where it goes, with --out DIR');
const out = path.resolve(arg('out')), target = path.resolve(root, arg('target-dir') || path.join('target', 'package'));
if (`${out}/`.startsWith(`${root}/`)) die(`the output folder must be outside the repository (${root})`);

// ---- what is packaged: this commit, and nothing that is only on this computer
const changes = run('git', ['status', '--porcelain']);
if (changes && !process.argv.includes('--allow-dirty')) die(`there are changes that are not committed, for example "${changes.split('\n')[0].trim()}"`);
const commit = run('git', ['rev-parse', '--short=12', 'HEAD']) + (changes ? ' with changes' : '');
const time = Number(run('git', ['log', '-1', '--format=%ct']));
const version = fs.readFileSync(path.join(root, 'Cargo.toml'), 'utf8').match(/^\[workspace\.package\][^[]*?^version\s*=\s*"(\d+\.\d+\.\d+)"/m)?.[1];
if (!version) die('the version could not be read from Cargo.toml');
const name = `AgentWarden-${version}-${system}-${cpu}`;

// ---- build. Programs contain the paths of their source files (for error messages): these flags
// replace this computer's folders by neutral names. When several fit, rustc uses the last one.
step(`Building AgentWarden ${version} for ${system}-${cpu} from commit ${commit}`);
const home = os.homedir(), cargoHome = process.env.CARGO_HOME || path.join(home, '.cargo');
const remap = [[home, 'home'], [cargoHome, 'cargo'], [root, 'agentwarden'], [target, 'target']];
const crates = ['-p', 'wardend', '-p', 'warden-analyzer', ...(system === 'linux' ? ['-p', 'warden-platform'] : [])];
const triple = foreign ? 'aarch64-apple-darwin' : run('rustc', ['-vV']).match(/^host: (.*)$/m)[1];
const built = path.join(target, ...(foreign ? [triple] : []), 'release');
run('cargo', ['build', '--release', '--locked', ...(foreign ? ['--target', triple] : []), ...crates], {
  stdio: 'inherit',
  env: {
    ...process.env, CARGO_TARGET_DIR: target, CARGO_PROFILE_RELEASE_STRIP: 'symbols',
    CARGO_ENCODED_RUSTFLAGS: remap.map(([from, to]) => `--remap-path-prefix=${from}=${to}`).join('\x1f'),
    // The oldest macOS that Rust itself supports on each processor.
    ...(system === 'macos' ? { MACOSX_DEPLOYMENT_TARGET: cpu === 'arm64' ? '11.0' : '10.12' } : {}),
  },
});

// ---- collect: [name in the package, content, whether it is a program]
step('Collecting the files');
const files = new Map();
const add = (to, bytes, program = false) => files.set(to, { bytes: Buffer.from(bytes), program });
// setup.sh knows which programs an installation has.
const names = run('/bin/bash', ['-c', `eval "$(sed -n '/^programs() {/,/^}/p' setup.sh)"; OS=$(uname -s); programs`]).split('\n');
if (names.length < 6) die('the list of programs in setup.sh could not be read');
for (const p of names) {
  const file = path.join(built, p);
  if (!fs.existsSync(file)) die(`the build did not produce ${p}`);
  add(`bin/${p}`, fs.readFileSync(file), true);
}
// Only files that git knows: never a data folder or notes of this computer.
for (const line of run('git', ['-c', 'core.quotePath=false', 'ls-files', '-s', '--', 'setup.sh', 'agent', 'skills']).split('\n')) {
  const [mode, , , file] = line.split(/\s+/, 4);
  if (!/^100(644|755)$/.test(mode)) die(`${file} is not an ordinary file`);
  add(file, fs.readFileSync(path.join(root, file)), mode === '100755');
}

// The built-in agent's npm packages, exactly those of package-lock.json, without running their
// install scripts. What only a developer needs (types, source maps, TypeScript) is left out, and
// so are the links to commands that nobody calls (.bin).
step("Fetching the built-in agent's npm packages");
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-package-'));
process.on('exit', () => fs.rmSync(work, { recursive: true, force: true }));
for (const f of ['package.json', 'package-lock.json']) fs.copyFileSync(path.join(root, 'agent', f), path.join(work, f));
run('npm', ['ci', '--omit=dev', '--ignore-scripts', '--no-fund', '--no-audit', '--loglevel=error'], { cwd: work, stdio: 'inherit' });
(function walk(dir) {
  for (const e of fs.readdirSync(path.join(work, dir), { withFileTypes: true })) {
    const at = `${dir}/${e.name}`;
    if (at === 'node_modules/.bin' || /\.(map|ts|mts|cts|tsbuildinfo)$/.test(e.name)) continue;
    if (e.isDirectory()) walk(at);
    else if (e.isFile()) add(`agent/${at}`, fs.readFileSync(path.join(work, at)));
    else die(`agent/${at} is neither a file nor a folder`);
  }
})('node_modules');

// Lines for one system only begin with its name in square brackets.
const readme = fs.readFileSync(path.join(root, 'packaging', 'README-FIRST-UNIX.txt'), 'utf8').replaceAll('\r\n', '\n').split('\n')
  .flatMap(l => { const m = l.match(/^\[(linux|macos)\] ?(.*)$/); return m ? (m[1] === system ? [m[2]] : []) : [l]; }).join('\n')
  .replaceAll('@VERSION@', version).replaceAll('@COMMIT@', commit).replaceAll('@NAME@', name)
  .replaceAll('@CHECKED@', foreign
    ? 'Made on a Mac with an Intel chip. Its files were checked there, but its programs cannot start\nthere: nobody has started them on an Apple chip yet. If something does not work on yours, please\ntell us: https://github.com/Csabika-dev/agentwarden/issues'
    : "Checked on GitHub's machines only. Nobody has tried it on their own computer yet.")
  .replaceAll('@SYSTEM@', `${system === 'linux' ? 'Linux' : 'macOS'} (${{ 'linux-x64': '64-bit Intel and AMD processors', 'linux-arm64': '64-bit ARM processors', 'macos-arm64': 'Apple chip', 'macos-x64': 'Intel chip' }[`${system}-${cpu}`]})`);
if (/@[A-Z]+@/.test(readme)) die('README-FIRST-UNIX.txt has a place that is not filled in');
add('README-FIRST.txt', readme);
add('LICENSE', fs.readFileSync(path.join(root, 'LICENSE'), 'utf8').replaceAll('\r\n', '\n'));

// The licences of the Rust libraries that are linked into the programs, as those licences ask
// (the same text as in the Windows package).
const tree = run('cargo', ['tree', '--locked', '--target', triple, '-e', 'normal', '--prefix', 'none', '--format', '{p}|{l}|{r}', ...crates]);
let licences = "The programs of AgentWarden contain these libraries. (The npm packages of the built-in agent have\ntheir licences in agent/node_modules. Rust's standard library: MIT OR Apache-2.0, https://www.rust-lang.org.)\n";
for (const line of [...new Set(tree.split('\n').filter(Boolean).map(l => l.replace(/ \(\*\)$/, '').replace(/ \(proc-macro\)/, '')))].sort()) {
  const [what, licence, where] = line.split('|'), m = what.match(/^(\S+) v(\S+)$/);
  if (!m) continue;   // AgentWarden's own crates have their folder behind the version
  const sources = path.join(cargoHome, 'registry', 'src');
  const dir = fs.readdirSync(sources).map(d => path.join(sources, d, `${m[1]}-${m[2]}`)).find(d => fs.existsSync(d));
  if (!dir) die(`the source of ${what} is not in the cargo registry`);
  licences += `\n======== ${what}\nLicence: ${licence}\n${where}\n`;
  for (const f of fs.readdirSync(dir, { withFileTypes: true }).filter(e => e.isFile() && /^(licen[cs]e|copying|notice|unlicense)/i.test(e.name)).map(e => e.name).sort()) {
    licences += `\n---- ${f}\n${fs.readFileSync(path.join(dir, f), 'utf8').replaceAll('\r\n', '\n').trim()}\n`;
  }
}
add('THIRD-PARTY-LICENSES.txt', licences);

// ---- nothing private may leave this computer: every byte of every file is searched
step('Searching every file for names, paths and keys of this computer');
const user = os.userInfo().username;
const secret = [home, root, cargoHome, target, work, os.hostname(), ...(user.length >= 4 && !process.env.CI ? [user] : []),   // GitHub's user has an everyday name: "runner"
  spawnSync('git', ['config', 'user.email'], { cwd: root, encoding: 'utf8' }).stdout?.trim()].filter(Boolean).map(s => Buffer.from(s).toString('latin1').toLowerCase());
const keys = /(?:sk-ant-|sk-proj-)[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{20,}|\bnpm_[A-Za-z0-9]{30,}|\bsk_live_\w{10,}|\bxox[abprs]-[\w-]{10,}|\bAIza[\w-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{20,}/g;
// Amazon's documented example, and the test lab's own fake key.
const examples = ['AKIAIOSFODNN7EXAMPLE', 'sk-ant-api03-AgentWardenTestLabFakeKey-000000000000'];
const found = [];
for (const [file, { bytes }] of files) {
  const text = bytes.toString('latin1'), low = text.toLowerCase();
  for (const s of secret) if (low.includes(s)) found.push(`${file} contains "${s}"`);
  for (const [k] of text.matchAll(keys)) if (!examples.includes(k)) found.push(`${file} contains something like a key: ${k.slice(0, 12)}...`);
}
if (found.length) die(`\n  ${found.join('\n  ')}`);

// ---- the archive, written here: the tar of each system adds things of its own (owners, macOS's
// attributes as extra files). Every entry has the commit's time and belongs to nobody.
step('Making the archive');
const field = (n, width) => `${n.toString(8).padStart(width - 1, '0')}\0`;
function header(entry, size, mode, type) {
  const h = Buffer.alloc(512);
  let prefix = '', short = entry;
  if (Buffer.byteLength(entry) > 100) {
    const cut = entry.indexOf('/', entry.length - 101);
    prefix = entry.slice(0, cut); short = entry.slice(cut + 1);
    if (cut < 0 || Buffer.byteLength(prefix) > 155 || Buffer.byteLength(short) > 100) die(`the path is too long for an archive: ${entry}`);
  }
  h.write(short, 0); h.write(field(mode, 8), 100); h.write(field(0, 8), 108); h.write(field(0, 8), 116);
  h.write(field(size, 12), 124); h.write(field(time, 12), 136); h.write('        ', 148); h.write(type, 156);
  h.write('ustar\0' + '00', 257); h.write(prefix, 345);
  h.write(`${h.reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
  return h;
}
const top = `AgentWarden-${version}`, folders = new Set(), parts = [];
for (const file of [...files.keys()].sort()) {
  const steps = file.split('/').slice(0, -1);
  for (let i = 0; i <= steps.length; i++) folders.add([top, ...steps.slice(0, i)].join('/') + '/');
}
for (const f of [...folders].sort()) parts.push(header(f, 0, 0o755, '5'));
for (const [file, { bytes, program }] of [...files].sort(([a], [b]) => (a < b ? -1 : 1))) {
  parts.push(header(`${top}/${file}`, bytes.length, program ? 0o755 : 0o644, '0'), bytes, Buffer.alloc((512 - (bytes.length % 512)) % 512));
}
parts.push(Buffer.alloc(1024));
const packed = zlib.gzipSync(Buffer.concat(parts), { level: 9 });
const hash = crypto.createHash('sha256').update(packed).digest('hex');
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, `${name}.tar.gz`), packed);
fs.writeFileSync(path.join(out, `${name}.tar.gz.sha256`), `${hash}  ${name}.tar.gz\n`);
console.log(`\n${path.join(out, `${name}.tar.gz`)} (${(packed.length / 1e6).toFixed(1)} MB, ${files.size} files)\nSHA256 ${hash}`);
console.log(`Nothing was published. Check it with:  node tests/package-unix-check.mjs "${path.join(out, `${name}.tar.gz`)}"${foreign ? ' --apple-chip' : ''}`);
