// Side-by-side demo on the same fixture history:
//   1. "PortSwigger mcp-server": a faithful port of its history serialisation
//      (HistoryItemJson.kt limitHistoryItemJson + GetProxyHttpHistoryRegex), so we see
//      exactly what an agent would have received.
//   2. bwrp-mcp: the real MCP server, started over stdio and called through the MCP SDK
//      client, the same way Claude Code calls it.
// Writes demo/RESULTS.md and prints it.
//
// Run: node demo/compare.ts   (from server/)

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(here, '..', '..', 'fixtures', 'history.ndjson');
const CANARY = 'bwrp-canary-7f3a';

// ---------------------------------------------------------------------------
// 1. Port of PortSwigger mcp-server (commit 2910340), schema/HistoryItemJson.kt
// ---------------------------------------------------------------------------
const MAX_HISTORY_ITEM_LENGTH = 5_000;
const TRUNCATION_MARKER = '... (truncated)';

function truncateTo(s: string, max: number): string {
  if (s.length <= max) return s;
  let prefix = max - TRUNCATION_MARKER.length;
  if (prefix > 0 && /[\uD800-\uDBFF]/.test(s[prefix - 1]) && /[\uDC00-\uDFFF]/.test(s[prefix])) prefix--;
  return s.slice(0, prefix) + TRUNCATION_MARKER;
}

function truncateStrings(v: unknown, max: number): unknown {
  if (typeof v === 'string') return truncateTo(v, max);
  if (Array.isArray(v)) return v.map((x) => truncateStrings(x, max));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, truncateStrings(x, max)]));
  return v;
}

function limitHistoryItemJson(serialized: string): string {
  if (serialized.length <= MAX_HISTORY_ITEM_LENGTH) return serialized;
  const item = JSON.parse(serialized);
  let lo = TRUNCATION_MARKER.length;
  let hi = serialized.length;
  let best: string | null = null;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const candidate = JSON.stringify(truncateStrings(item, mid));
    if (candidate.length <= MAX_HISTORY_ITEM_LENGTH) {
      best = candidate;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  if (best === null) throw new Error('structure exceeds limit');
  return best;
}

interface Wire {
  id: string;
  source: string;
  host: string;
  path: string;
  req_b64: string;
  resp_b64: string | null;
}
const wire: Wire[] = readFileSync(FIXTURE, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
// The old server reads proxy().history() only: Repeater traffic is invisible (B8).
const proxy = wire.filter((w) => w.source === 'proxy');
const raw = (w: Wire) => ({
  request: Buffer.from(w.req_b64, 'base64').toString('utf8'),
  response: w.resp_b64 ? Buffer.from(w.resp_b64, 'base64').toString('utf8') : '<no response>',
});

/** get_proxy_http_history_regex(regex, count, offset) as the old server answers it. */
function oldRegexTool(regex: string, count = 20, offset = 0): { text: string; items: { w: Wire; json: string }[] } {
  const re = new RegExp(regex);
  const matched = proxy.filter((w) => {
    const r = raw(w);
    return re.test(r.request + r.response); // it.contains(Pattern): the whole message
  });
  const items = matched.slice(offset, offset + count).map((w) => ({ w, json: limitHistoryItemJson(JSON.stringify({ ...raw(w), notes: null })) }));
  return { text: items.length ? items.map((i) => i.json).join('\n\n') : 'Reached end of items', items };
}

// ---------------------------------------------------------------------------
// 2. bwrp-mcp over stdio
// ---------------------------------------------------------------------------
const client = new Client({ name: 'bwrp-demo', version: '0.0.1' });
await client.connect(
  new StdioClientTransport({ command: process.execPath, args: [join(here, '..', 'src', 'main.ts')], env: { ...process.env, BWRP_FIXTURE: FIXTURE } as Record<string, string> }),
);

type ToolText = { content: { type: string; text: string }[]; isError?: boolean };
async function execute(code: string) {
  const r = (await client.callTool({ name: 'execute', arguments: { code } })) as ToolText;
  const text = r.content.map((c) => c.text).join('\n');
  return { text, bytes: Buffer.byteLength(text), isError: r.isError === true, meta: JSON.parse(r.content.at(-1)!.text) };
}

const out: string[] = [];
const say = (s = '') => out.push(s);
const fence = (s: string, lang = '') => say('```' + lang + '\n' + s.trimEnd() + '\n```');
const kb = (n: number) => `${(n / 1024).toFixed(1)} KB`;

say('# bwrp-mcp M0 demo: same history, two servers');
say();
say(`Fixture: \`fixtures/history.ndjson\`, ${wire.length} items (${proxy.length} proxy, ${wire.length - proxy.length} Repeater), all synthetic. Regenerate with \`node fixtures/generate.ts\`.`);
say();

// --- Scenario 1: the canary check (A1, A2, E2, B8) -------------------------
say('## 1. Did the canary reach DisableTfa / DeleteProof?');
say();
say(`The tester sent \`${CANARY}\` in a header after a ~4 KB \`Cookie\` and in the JSON body.`);
say();
const old1 = oldRegexTool('DisableTfa|DeleteProof');
const withCanary = old1.items.filter((i) => i.json.includes(CANARY)).length;
const cut = old1.items.filter((i) => i.json.includes(TRUNCATION_MARKER)).length;
say(`**PortSwigger mcp-server** \`get_proxy_http_history_regex(regex="DisableTfa|DeleteProof", count=20, offset=0)\``);
say();
say(`- Returned ${old1.items.length} items, ${kb(Buffer.byteLength(old1.text))} into the context.`);
say(`- ${cut} of ${old1.items.length} items were cut to fit 5,000 chars; the marker \`${TRUNCATION_MARKER}\` sits inside the request string.`);
say(`- Items whose returned text contains the canary: **${withCanary} of ${old1.items.length}**. An agent concluding from this would report "canary absent".`);
say(`- The Repeater replay is not in the result at all.`);
say();
say('What the agent actually saw for the first item (request field, last 160 chars):');
fence(JSON.parse(old1.items[0].json).request.slice(-160));
say();
const new1 = await execute(`
const r = burp.assertAbsent('${CANARY}',
  { hostSuffix: 'account.example.com', method: ['POST'], path: '^/proofs/(DisableTfa|DeleteProof)$' },
  { in: ['req.headers', 'req.body'] });
const bySource = burp.query({ hostSuffix: 'account.example.com', path: '^/proofs/' }).items
  .reduce((m, i) => (m[i.source] = (m[i.source] || 0) + 1, m), {});
print({ absent: r.absent, hitCount: r.hitCount, firstHit: r.firstHits[0], scannedItems: r.scannedItems, skipped: r.skipped, bySource });
`);
say('**bwrp-mcp** `execute`:');
fence(`const r = burp.assertAbsent('${CANARY}',
  { hostSuffix: 'account.example.com', method: ['POST'], path: '^/proofs/(DisableTfa|DeleteProof)$' },
  { in: ['req.headers', 'req.body'] });`, 'javascript');
say(`Reply, ${new1.bytes} bytes:`);
fence(new1.text);
say();

// --- Scenario 2: which requests are GetCredentialType? (B2, E3) -----------
say('## 2. Which requests call GetCredentialType?');
say();
const old2 = oldRegexTool('GetCredentialType');
say(`**PortSwigger mcp-server** \`get_proxy_http_history_regex(regex="GetCredentialType")\` returned ${old2.items.length} items (${kb(Buffer.byteLength(old2.text))}):`);
for (const i of old2.items) say(`- \`${i.w.host}${i.w.path.split('?')[0]}\`${i.w.path.endsWith('.js') ? ' (a JS bundle that only mentions the name, B2)' : ''}`);
say();
const new2 = await execute(`
return burp.query({ hostSuffix: 'login.example.com', method: ['POST'], path: 'GetCredentialType' })
  .items.map(i => i.id + ' ' + i.method + ' ' + i.host + i.path);
`);
say(`**bwrp-mcp**, filter on the parsed host and path (\`hostSuffix\` also rejects \`login.example.com.evil.test\`, E3). Reply, ${new2.bytes} bytes:`);
fence(new2.text);
say();

// --- Scenario 3: response Date headers (B5, B6) ----------------------------
say('## 3. When did each proof call get its response?');
say();
const old3 = proxy.filter((w) => /\/proofs\//.test(w.path)).map((w) => /\r\nDate: (.*)/.exec(raw(w).response)?.[1] ?? null);
say(`**PortSwigger mcp-server**: items carry no timestamp (B5). The regex \`\\r\\nDate:\` finds ${old3.filter(Boolean).length} of ${old3.length}: these responses use bare LF and a lowercase \`date:\` (B6).`);
say();
const new3 = await execute(`
return burp.timeline({ hostSuffix: 'account.example.com', path: '^/proofs/' }).rows.map(r =>
  [r.id, r.source, r.time, r.path, r.status, burp.header(burp.get(r.id), 'resp', 'date')[0] || '-'].join('  '));
`);
say(`**bwrp-mcp**: Burp's own request time on every row, headers parsed whatever the line ending. Reply, ${new3.bytes} bytes:`);
fence(new3.text);
say();

// --- Scenario 4: errors are errors (B1, E1) --------------------------------
say('## 4. A mistake in the call');
say();
say('**PortSwigger mcp-server**: a missing `offset` comes back as a result whose text starts with `Error:`; a helper that ignores `isError` reads it as "0 items" (B1, E1).');
say();
const new4 = await execute(`return burp.query({ hostname: 'login.example.com' }).total;`);
say(`**bwrp-mcp**: a typo in a filter key throws; the tool result has \`isError: ${new4.isError}\`:`);
fence(new4.text);
say();

// --- Scenario 5: overflow is explicit (A4) ---------------------------------
say('## 5. Printing too much');
say();
const new5 = await execute(`print(burp.get('p:13').resp.body.text);`);
const ov = new5.meta.overflow;
say(`Printing a ${kb(ov.totalBytes)} JS bundle returns the first ${kb(ov.returnedBytes)} and an overflow handle instead of a silent cut:`);
fence(JSON.stringify(new5.meta, null, 2), 'json');
const more = (await client.callTool({ name: 'read_output', arguments: { handle: ov.handle, offset: ov.returnedBytes, length: 200 } })) as ToolText;
say('`read_output` continues byte-exact from that offset:');
fence(more.content.at(-1)!.text, 'json');
say();

// --- Totals -----------------------------------------------------------------
const oldTotal = [old1, old2].reduce((n, r) => n + Buffer.byteLength(r.text), 0);
const newTotal = [new1, new2].reduce((n, r) => n + r.bytes, 0);
say('## Context cost for scenarios 1 and 2');
say();
say('| Server | Bytes into context | Correct answer |');
say('| --- | --- | --- |');
say(`| PortSwigger mcp-server | ${oldTotal.toLocaleString('en-US')} | No: canary "absent", bundle counted as auth call, Repeater replay missing |`);
say(`| bwrp-mcp | ${newTotal.toLocaleString('en-US')} | Yes, with coverage (assertAbsent scanned ${JSON.parse(new1.text.split('\n\n')[0]).scannedItems} items, ${JSON.parse(new1.text.split('\n\n')[0]).skipped} skipped) |`);

await client.close();
const report = out.join('\n') + '\n';
writeFileSync(join(here, 'RESULTS.md'), report);
console.log(report);
