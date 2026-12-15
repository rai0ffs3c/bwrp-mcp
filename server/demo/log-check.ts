// Checks the traffic log (Repeater, Intruder, Scanner, extensions) end to end through MCP.
// Prints metadata only: id, source, method, status, sizes. No hosts, paths or content.
//
// Run: node demo/log-check.ts   (from server/)

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const here = dirname(fileURLToPath(import.meta.url));
const env = { ...process.env } as Record<string, string>;
delete env.BWRP_FIXTURE;

const client = new Client({ name: 'bwrp-log-check', version: '0.0.1' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [join(here, '..', 'src', 'main.ts')], env }));

const r = (await client.callTool({
  name: 'execute',
  arguments: {
    code: `
const log = burp.query({ source: ['repeater', 'intruder', 'scanner', 'extension', 'target', 'sequencer', 'organizer', 'burp_ai'] }, { limit: 1000 });
const rows = log.items.map(i => {
  const full = burp.get(i.id, { body: { length: 0 } });
  return {
    id: i.id, source: i.source, time: i.time, method: i.method, status: i.status, complete: i.complete,
    reqLen: i.reqLen, respLen: i.respLen,
    reqHeaders: full.req.headers.length, respHeaders: full.resp ? full.resp.headers.length : null,
    reqLine: full.req.line.split(' ')[0] + ' ... ' + full.req.line.split(' ').at(-1),
  };
});
const bySource = {};
for (const r of rows) bySource[r.source] = (bySource[r.source] || 0) + 1;
return { total: log.total, bySource, last5: rows.slice(-5) };`,
  },
})) as { content: { text: string }[]; isError?: boolean };
console.log(JSON.stringify(JSON.parse(r.content.at(-1)!.text), null, 2));
await client.close();
