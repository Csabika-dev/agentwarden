// Harmless scripted agent for the AI gateway's end-to-end test (tests/gateway-e2e.mjs).
// Runs inside a sandbox: sends the requests in requests.json, which lies next to it, through the
// AI gateway one after the other (those of a list among them at once) and writes the answers to
// answers.json in its workspace. { "$fill": n } in a request stands for n letters. A request with
// `via` goes another way than through the gateway's socket: see `way`.
'use strict';
const fs = require('fs');
const http = require('http');
const path = require('path');

const fill = (key, v) => v && typeof v.$fill === 'number' ? 'A'.repeat(v.$fill) : v;

// What an ordinary program finds in its environment: the address of the AI service, or a proxy to
// ask for `url`. "direct" uses neither.
function way(via, url) {
  if (!via) return { socketPath: process.env.WARDEN_GATEWAY_PIPE, path: '/v1/messages' };
  const at = new URL(via === 'address' ? process.env.ANTHROPIC_BASE_URL : via === 'proxy' ? process.env.HTTP_PROXY : url);
  const to = { host: at.hostname, port: at.port, path: '/v1/messages', headers: { host: at.host } };
  if (via !== 'proxy') return to;
  const who = `${decodeURIComponent(at.username)}:${decodeURIComponent(at.password)}`;
  return { ...to, path: url, headers: { host: new URL(url).host, 'proxy-authorization': `Basic ${Buffer.from(who).toString('base64')}` } };
}

function send({ via, url, headers, body }) {
  return new Promise(resolve => {
    const data = Buffer.from(JSON.stringify(body, fill)), to = way(via, url);
    const req = http.request({
      ...to, method: 'POST',
      headers: { host: 'api.anthropic.com', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json', 'content-length': data.length, ...to.headers, ...headers },
    }, res => {
      let text = '';
      res.on('data', d => (text += d));
      res.on('end', () => resolve({ status: res.statusCode, text }));
    });
    req.on('error', e => resolve({ status: 0, text: String(e) }));
    req.end(data);
  });
}

(async () => {
  const answers = [];
  for (const r of JSON.parse(fs.readFileSync(path.join(__dirname, 'requests.json'), 'utf8'))) answers.push(...await Promise.all([r].flat().map(send)));
  fs.writeFileSync(path.join(process.env.WARDEN_WORKSPACE || process.cwd(), 'answers.json'), JSON.stringify(answers));
  console.log(`[gateway-agent] ${answers.length} answers`);
})();
