// End-to-end check of the M3 actions against a running Burp, through MCP.
// Prints counts and codes only: no hosts, paths or content.
//
//   node demo/actions-check.ts                 read-only checks + an out-of-scope send (refused in Burp, nothing leaves)
//   node demo/actions-check.ts --send p:123    also replay that item (Burp shows the approval dialog)
//   node demo/actions-check.ts --repeater p:123  also open it in a Repeater tab named "bwrp-check"

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const here = dirname(fileURLToPath(import.meta.url));
const arg = (name: string) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const sendId = arg('--send');
const repeaterId = arg('--repeater');

const env = { ...process.env } as Record<string, string>;
delete env.BWRP_FIXTURE;
const client = new Client({ name: 'bwrp-actions-check', version: '0.0.1' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [join(here, '..', 'src', 'main.ts')], env }));

async function step(name: string, code: string) {
  const t = Date.now();
  const r = (await client.callTool({ name: 'execute', arguments: { code, timeout_ms: 60_000 } })) as { content: { text: string }[] };
  const meta = JSON.parse(r.content.at(-1)!.text);
  console.log(JSON.stringify({ step: name, ms: Date.now() - t, ok: meta.ok, result: meta.result, error: meta.error?.code, run_id: meta.run_id }));
}

await step('issues', `
const all = burp.issues();
const bySeverity = {};
for (const i of all) bySeverity[i.severity] = (bySeverity[i.severity] || 0) + 1;
const withEvidence = all.find(i => i.evidence.length);
const ev = withEvidence ? burp.get(withEvidence.evidence[0]) : null;
return { issues: all.length, bySeverity, evidenceItems: all.reduce((n, i) => n + i.evidence.length, 0),
         sampleEvidence: ev && { source: ev.source, method: ev.method, status: ev.status, reqLen: ev.reqLen, respLen: ev.respLen },
         evidenceHiddenFromHistory: !burp.query({}, { limit: 1000 }).items.some(i => i.source === 'issue') };`);

await step('websocket', `
const r = burp.ws({}, { limit: 1000 });
const byDirection = {};
for (const m of r.messages) byDirection[m.direction] = (byDirection[m.direction] || 0) + 1;
return { total: r.total, byDirection, deferred: r.messages.filter(m => m.deferred).length, connections: new Set(r.messages.map(m => m.wsId)).size };`);

await step('collaborator', `
const p = burp.collaborator.payload('bwrplivecheck');
const seen = burp.collaborator.interactions(p.id);
return { payloadLooksValid: p.payload.length > 10 && p.payload.includes('.'), idMatches: p.payload.startsWith(p.id), interactionsForNewPayload: seen.length, totalStored: burp.collaborator.interactions().length };`);

await step('send-out-of-scope', `
burp.send({ raw: 'GET / HTTP/1.1\\r\\nHost: bwrp-out-of-scope.invalid\\r\\n\\r\\n', host: 'bwrp-out-of-scope.invalid' });`);

if (repeaterId) await step('repeater', `return burp.repeater({ from: ${JSON.stringify(repeaterId)}, name: 'bwrp-check' });`);

if (sendId) {
  await step('send-replay', `
const before = burp.get(${JSON.stringify(sendId)});
const after = burp.send({ from: ${JSON.stringify(sendId)} });
return { source: after.source, id: after.id.replace(/\\.\\d+$/, '.N'), statusBefore: before.status, statusAfter: after.status,
         sameRequestBytes: after.reqLen === before.reqLen, storedAsBwrp: burp.query({ source: ['bwrp'] }).total >= 1 };`);
}

await client.close();
