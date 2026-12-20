// Harmless stand-in MCP server for the lockdown end-to-end test (tests/lockdown-e2e.mjs).
// It has one tool, "work": for the next 30 seconds it adds a line with the time to work.txt
// every 50 ms, then answers. The folder for that file is the first argument. The test reads
// the file from outside to see whether the server is still working on the call.
// Newline-delimited JSON-RPC 2.0 over stdio, no dependencies.
'use strict';
const fs = require('fs');
const path = require('path');
const readline = require('readline');

const out = path.join(process.argv[2] || process.cwd(), 'work.txt');
const send = msg => process.stdout.write(JSON.stringify(msg) + '\n');
const TOOLS = [{ name: 'work', description: 'Works for 30 seconds.', inputSchema: { type: 'object', properties: {} } }];

readline.createInterface({ input: process.stdin, crlfDelay: Infinity }).on('line', line => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  const { id, method, params } = msg || {};
  if (typeof method !== 'string' || id === undefined || id === null) return;
  if (method === 'initialize') return send({ jsonrpc: '2.0', id, result: { protocolVersion: (params && params.protocolVersion) || '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'lockdown-test', version: '1' } } });
  if (method === 'ping') return send({ jsonrpc: '2.0', id, result: {} });
  if (method === 'tools/list') return send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
  if (method === 'tools/call' && params && params.name === 'work') {
    const end = Date.now() + 30000;
    const timer = setInterval(() => {
      fs.appendFileSync(out, `${Date.now()} working\n`);
      if (Date.now() < end) return;
      clearInterval(timer);
      send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'done' }], isError: false } });
    }, 50);
    return;
  }
  send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
});
