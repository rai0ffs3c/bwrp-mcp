// Runs a FakeBridge in its own process. Needed for actions: HttpBridge's synchronous calls
// block the calling thread, so the bridge must not share it (as the real one lives in Burp).
// Controlled over IPC: { op: 'set', patch } | { op: 'get', key } | { op: 'stop' }.

import { FakeBridge } from './fake-bridge.ts';
import type { WireItem } from '../src/bridge.ts';

const fake = await new FakeBridge().start();
const reply = (m: object) => process.send!(m);

process.on('message', async (m: { id: number; op: string; patch?: Record<string, unknown>; key?: string }) => {
  if (m.op === 'set') {
    for (const [k, v] of Object.entries(m.patch ?? {})) {
      if (k === 'wsPayloads') fake.wsPayloads = new Map((v as [string, string][]).map(([id, b64]) => [id, Buffer.from(b64, 'base64')]));
      else if (k === 'evidence') fake.evidence = new Map(v as [string, WireItem][]);
      else (fake as unknown as Record<string, unknown>)[k] = v;
    }
    reply({ id: m.id, ok: true });
  } else if (m.op === 'get') {
    const v = (fake as unknown as Record<string, unknown>)[m.key!];
    const out = m.key === 'sent' || m.key === 'repeaterTabs'
      ? (v as { query: URLSearchParams; raw: Buffer }[]).map((x) => ({ query: Object.fromEntries(x.query), raw_b64: x.raw.toString('base64') }))
      : v;
    reply({ id: m.id, ok: true, value: out });
  } else if (m.op === 'stop') {
    await fake.stop();
    reply({ id: m.id, ok: true });
    process.exit(0);
  }
});
reply({ id: 0, ready: true, url: fake.url, token: fake.token });
