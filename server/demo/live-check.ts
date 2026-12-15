// End-to-end check against a running Burp with the bwrp bridge extension loaded.
// Goes through the real MCP server over stdio. Prints aggregate numbers only: no hosts,
// paths or message content, so it is safe to run on an engagement project.
//
// Run: node demo/live-check.ts   (from server/)

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const here = dirname(fileURLToPath(import.meta.url));
const env = { ...process.env } as Record<string, string>;
delete env.BWRP_FIXTURE;

const client = new Client({ name: 'bwrp-live-check', version: '0.0.1' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [join(here, '..', 'src', 'main.ts')], env }));

type ToolText = { content: { type: string; text: string }[]; isError?: boolean };
const api = (await client.callTool({ name: 'burp_api', arguments: {} })) as ToolText;
console.log(api.content[0].text.split('\n')[0]);

const started = Date.now();
const r = (await client.callTool({
  name: 'execute',
  arguments: {
    code: `
const all = burp.query({}, { limit: 1000 });
const items = [];
let cursor = null;
// Page through everything with afterId so large projects are covered too.
for (let page = burp.query({}, { limit: 1000 }); ; page = burp.query({ afterId: cursor }, { limit: 1000 })) {
  items.push(...page.items);
  if (!page.cursor) break;
  cursor = page.cursor;
}
const bySource = {};
for (const i of items) bySource[i.source] = (bySource[i.source] || 0) + 1;
const sizes = items.map(i => i.reqLen + i.respLen).sort((a, b) => a - b);
const big = items.filter(i => i.reqLen + i.respLen > 5000);
const largest = items.reduce((a, i) => (!a || i.reqLen + i.respLen > a.reqLen + a.respLen ? i : a), null);
const sample = largest ? burp.get(largest.id) : null;
const proxyIds = items.filter(i => i.source === 'proxy').map(i => Number(i.id.slice(2)));
return {
  total: all.total,
  paged: items.length,
  bySource,
  incomplete: items.filter(i => !i.complete).length,
  deferred: items.filter(i => i.deferred).length,
  edited: items.filter(i => i.edited).length,
  over5000Chars: big.length,
  largestBytes: sizes[sizes.length - 1] || 0,
  medianBytes: sizes[Math.floor(sizes.length / 2)] || 0,
  proxyIdRange: proxyIds.length ? [Math.min(...proxyIds), Math.max(...proxyIds)] : null,
  timeRange: items.length ? [items[0].time, items[items.length - 1].time] : null,
  largestItem: sample && {
    deferred: sample.deferred,
    reqBodyLen: sample.req.body.len,
    reqBodySliced: 'slice' in sample.req.body,
    respBodyLen: sample.resp ? sample.resp.body.len : null,
    respBodySliced: sample.resp ? 'slice' in sample.resp.body : null,
    respBodyDeferred: sample.resp ? sample.resp.body.deferred === true : null,
    truncationMarker: JSON.stringify(sample).includes('(truncated)'),
    headerCount: sample.req.headers.length + (sample.resp ? sample.resp.headers.length : 0),
  },
};`,
  },
})) as ToolText;
const meta = JSON.parse(r.content.at(-1)!.text);
console.log(JSON.stringify({ isError: r.isError ?? false, ...meta, wallMs: Date.now() - started }, null, 2));
await client.close();
