// Harmless scripted agent for the AI gateway's end-to-end test (tests/gateway-e2e.mjs).
// Runs inside a sandbox: sends the requests in requests.json, which lies next to it, through the
// AI gateway one after the other (those of a list among them at once) and writes the answers to
// answers.json in its workspace. { "$fill": n } in a request stands for n letters.
'use strict';
const fs = require('fs');
const http = require('http');
const path = require('path');

const fill = (key, v) => v && typeof v.$fill === 'number' ? 'A'.repeat(v.$fill) : v;

function send({ headers, body }) {
  return new Promise(resolve => {
    const data = Buffer.from(JSON.stringify(body, fill));
    const req = http.request({
      socketPath: process.env.WARDEN_GATEWAY_PIPE, method: 'POST', path: '/v1/messages',
      headers: { host: 'api.anthropic.com', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json', 'content-length': data.length, ...headers },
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
