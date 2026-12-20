// Mock release server for the update tests (tests/update-e2e.mjs). No dependencies.
// Stands in for GitHub's release downloads on 127.0.0.1, with the same addresses and the
// same two redirects the real site sends (checked on December 20, 2026):
//
//   GET /releases/latest/download/<file>   -> 302 /releases/download/<tag>/<file>
//   GET /releases/download/<tag>/<file>    -> 302 /_blob/<release>/<file>
//   GET /_blob/<release>/<file>            -> the file
//
//   node tests/mock-release-server.mjs <releases dir> <log file> [port]
//
// <releases dir>\<name>\ holds the files of one release. Which release is "latest", and how
// the server misbehaves, is set while it runs:
//
//   POST /_control  { latest: "<name>" | null, tag: "v1.2.3", down: true, faults: { ... } }
//   GET  /_control  the current settings
//
// down: answer every request with 503 (the server is there but does not work).
// faults (all optional; file names are release file names):
//   missing:   ["file", ...]            answer 404
//   truncate:  { "file": bytes }        send only the first bytes, and say so in Content-Length
//   cut:       { "file": bytes }        promise the whole file, drop the connection after bytes
//   pad:       { "file": bytes }        send extra bytes, and say so in Content-Length
//   pad_chunked: { "file": bytes }      send extra bytes without a Content-Length
//   swap:      { "file": "other file" } send another file's content under this name
//   flip:      { "file": offset }       change one byte at offset
//   redirect:  { "file": "http://..." } send the download somewhere else
//
// Every request is written to the log file as one JSON line with its headers, so the test
// can check what the updater tells the server about the PC (it must be nothing).
// Prints "listening <port>" when ready.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const [dir, logFile, portArg] = process.argv.slice(2);
if (!dir || !logFile) {
  console.error('usage: node tests/mock-release-server.mjs <releases dir> <log file> [port]');
  process.exit(2);
}

let settings = { latest: null, tag: null, faults: {} };
const SAFE = /^[A-Za-z0-9._-]+$/;

function tagOf(name) {
  if (settings.tag) return settings.tag;
  try { return 'v' + JSON.parse(fs.readFileSync(path.join(dir, name, 'agentwarden-manifest.json'), 'utf8')).version; } catch { return 'v0.0.0'; }
}
// The release folder whose tag is `tag` (the latest one first, so an overridden tag still resolves).
function releaseFor(tag) {
  if (settings.latest && tagOf(settings.latest) === tag) return settings.latest;
  for (const name of fs.readdirSync(dir)) {
    if (fs.existsSync(path.join(dir, name, 'agentwarden-manifest.json')) && 'v' + JSON.parse(fs.readFileSync(path.join(dir, name, 'agentwarden-manifest.json'), 'utf8')).version === tag) return name;
  }
  return null;
}

function send(res, status, headers, body) {
  res.writeHead(status, headers);
  res.end(body);
}
const notFound = res => send(res, 404, { 'content-type': 'text/plain' }, 'Not Found');
const redirect = (res, to) => send(res, 302, { location: to }, '');

function blob(res, release, file) {
  const f = settings.faults || {};
  if ((f.missing || []).includes(file)) return notFound(res);
  if (f.redirect && f.redirect[file]) return redirect(res, f.redirect[file]);
  const source = path.join(dir, release, (f.swap && f.swap[file]) || file);
  if (!fs.existsSync(source)) return notFound(res);
  let data = fs.readFileSync(source);
  if (f.flip && f.flip[file] !== undefined) { data = Buffer.from(data); data[f.flip[file]] ^= 0xff; }
  if (f.truncate && f.truncate[file] !== undefined) data = data.subarray(0, f.truncate[file]);
  if (f.pad && f.pad[file]) data = Buffer.concat([data, Buffer.alloc(f.pad[file], 0x41)]);
  if (f.pad_chunked && f.pad_chunked[file]) {
    res.writeHead(200, { 'content-type': 'application/octet-stream' });
    res.write(data);
    return res.end(Buffer.alloc(f.pad_chunked[file], 0x41));
  }
  if (f.cut && f.cut[file] !== undefined) {
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': data.length });
    res.write(data.subarray(0, f.cut[file]), () => res.socket.destroy());
    return;
  }
  send(res, 200, { 'content-type': 'application/octet-stream', 'content-length': data.length }, data);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts[0] === '_control') {
    if (req.method === 'GET') return send(res, 200, { 'content-type': 'application/json' }, JSON.stringify(settings));
    let raw = '';
    req.on('data', c => { raw += c; });
    req.on('end', () => {
      try { settings = { latest: null, tag: null, faults: {}, ...JSON.parse(raw || '{}') }; } catch { return send(res, 400, {}, 'bad json'); }
      send(res, 200, { 'content-type': 'application/json' }, JSON.stringify(settings));
    });
    return;
  }
  fs.appendFileSync(logFile, JSON.stringify({ method: req.method, url: req.url, headers: req.headers }) + '\n');
  if (settings.down) return send(res, 503, { 'content-type': 'text/plain' }, 'Service Unavailable');
  if (req.method !== 'GET' || !parts.every(p => SAFE.test(p))) return notFound(res);
  // /releases/latest/download/<file>
  if (parts.length === 4 && parts[0] === 'releases' && parts[1] === 'latest' && parts[2] === 'download') {
    if (!settings.latest) return notFound(res);
    return redirect(res, `/releases/download/${tagOf(settings.latest)}/${parts[3]}`);
  }
  // /releases/download/<tag>/<file>
  if (parts.length === 4 && parts[0] === 'releases' && parts[1] === 'download') {
    const release = releaseFor(parts[2]);
    if (!release) return notFound(res);
    return redirect(res, `/_blob/${release}/${parts[3]}`);
  }
  if (parts.length === 3 && parts[0] === '_blob') return blob(res, parts[1], parts[2]);
  notFound(res);
});

server.listen(Number(portArg || 0), '127.0.0.1', () => console.log('listening ' + server.address().port));
