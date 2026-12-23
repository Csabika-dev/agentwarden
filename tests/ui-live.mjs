// Shows the dashboard files of this checkout (crates/wardend/static) in front of a running
// AgentWarden service, so a change to a page can be tried without compiling anything: reload the
// page and it is there. Everything else (the API, the live events, the sign-in) comes from the
// service itself. For development only: never part of the product.
//
//   node tests/ui-live.mjs <port to open> <port of the running service>
//
// Then open http://127.0.0.1:<port to open>/auth?t=<token of that service>. The service must be
// one that was started for a test. Never port 7878.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const [port, service] = process.argv.slice(2).map(Number);
if (!port || !service) { console.error('usage: node tests/ui-live.mjs <port to open> <port of the running service>'); process.exit(2); }
if (port === 7878 || service === 7878) { console.error('not the real port'); process.exit(2); }
const STATIC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'crates', 'wardend', 'static');

http.createServer((q, s) => {
  const { pathname } = new URL(q.url, 'http://x');
  const script = pathname.match(/^\/ui\/([a-z]+\.js)$/);
  if (script && fs.existsSync(path.join(STATIC, `ui-${script[1]}`))) {
    s.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store' });
    return s.end(fs.readFileSync(path.join(STATIC, `ui-${script[1]}`)));
  }
  // The service answers only requests that name its own address.
  const headers = { ...q.headers, host: `127.0.0.1:${service}` };
  for (const k of ['origin', 'referer']) if (headers[k]) headers[k] = headers[k].replace(`127.0.0.1:${port}`, `127.0.0.1:${service}`);
  const up = http.request({ host: '127.0.0.1', port: service, method: q.method, path: q.url, headers }, r => {
    const page = pathname === '/' && r.statusCode === 200;
    const h = { ...r.headers };
    if (page) { delete h['content-length']; delete h['content-encoding']; }
    s.writeHead(r.statusCode, h); s.flushHeaders();
    if (page) { r.resume(); s.end(fs.readFileSync(path.join(STATIC, 'index.html'))); } else r.pipe(s);
  });
  up.on('error', () => { if (!s.headersSent) s.writeHead(502); s.end(); });
  s.on('close', () => up.destroy());
  q.pipe(up);
}).listen(port, '127.0.0.1', () => console.log(`http://127.0.0.1:${port} shows this checkout's pages in front of the service on ${service}`));
