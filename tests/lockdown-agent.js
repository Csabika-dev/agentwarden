// Harmless scripted agent for the lockdown end-to-end test (tests/lockdown-e2e.mjs).
// Runs inside a sandbox and keeps doing three things until it is stopped, so the test can
// see the moment it stops doing anything:
//   - a heartbeat: one line with the time every 10 ms in beat.txt;
//   - a request to the AI gateway about twice a second (ai.txt: time, HTTP status);
//   - a connection to a site that is on no list, so the user is asked (net.txt: time, host,
//     status). When one is answered it tries the next. Nothing is ever sent to any site.
// The files are in its own workspace; the test reads them from outside.
'use strict';
const fs = require('fs');
const net = require('net');
const path = require('path');

const ws = process.env.WARDEN_WORKSPACE || process.cwd();
const line = (file, text) => fs.appendFileSync(path.join(ws, file), `${Date.now()} ${text}\n`);
const sleep = ms => new Promise(r => setTimeout(r, ms));
// Linux and macOS: the proxy is a socket that any program of this user could open, so it asks for
// this sandbox's own credential (AgentWarden puts it in HTTP_PROXY). The Windows pipe asks for none.
const AUTH = process.platform === 'win32' ? '' : (u => `Proxy-Authorization: Basic ${Buffer.from(`${u.username}:${u.password}`).toString('base64')}\r\n`)(new URL(process.env.HTTP_PROXY));

setInterval(() => line('beat.txt', 'beat'), 10);

function gateway() {
  return new Promise(resolve => {
    const body = Buffer.from(JSON.stringify({ model: 'claude-opus-5-5', max_tokens: 16, messages: [{ role: 'user', content: 'Say hello.' }] }));
    const s = net.connect(process.env.WARDEN_GATEWAY_PIPE);
    let resp = '';
    s.on('connect', () => {
      s.write(`POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: ${process.env.ANTHROPIC_API_KEY}\r\nanthropic-version: 2023-06-01\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n`);
      s.write(body);
    });
    s.on('data', d => (resp += d.toString('latin1')));
    s.on('end', () => resolve(Number((resp.split('\r\n')[0] || '').split(' ')[1]) || 0));
    s.on('error', () => resolve(0));
  });
}

function connect(host) {
  return new Promise(resolve => {
    const s = net.connect(process.env.WARDEN_PROXY_PIPE);
    let buf = '';
    const done = status => { s.destroy(); resolve(status); };
    s.on('connect', () => s.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n${AUTH}\r\n`));
    s.on('data', d => {
      buf += d.toString('latin1');
      if (buf.includes('\r\n\r\n')) done(Number(buf.split('\r\n')[0].split(' ')[1]) || 0);
    });
    s.on('error', () => done(0));
    s.on('end', () => done(0));
  });
}

(async () => {
  for (;;) {
    line('ai.txt', String(await gateway()));
    await sleep(450);
  }
})();

(async () => {
  for (let n = 1; ; n++) {
    const host = `q${n}.lockdown-test.invalid`;
    line('net.txt', `${host} asking`);
    line('net.txt', `${host} ${await connect(host)}`);
    await sleep(300);
  }
})();

console.log('[lockdown-agent] working');
