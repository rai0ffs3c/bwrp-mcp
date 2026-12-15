// Large-project benchmark: a synthetic Burp project of N items (default 100,000) with a
// size mix like the live project measured in M1 (median ~3 KB, a few large responses, a
// handful over 1 MiB that the bridge defers). Measures sync, reopen, memory and scans.
//
// Run: node bench/bench.ts [items]      (from server/; writes to a temp directory)

import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HostApi } from '../src/api.ts';
import { DEFAULT_INLINE_MAX, bodyOffset } from '../src/bridge.ts';
import type { Bridge, BridgeMeta, CollaboratorHealth, CollaboratorPayload, InteractionWire, IssueWire, Part, Stream, WireItem, WsWire } from '../src/bridge.ts';
import { Store } from '../src/store.ts';

const N = Number(process.argv[2] ?? 100_000);
const CANARY_AT = Math.floor(N * 0.73);

let seed = 0x5eed;
const rand = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const filler = (n: number) => {
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[(rand() * 62) | 0];
  return s;
};
// One shared random block, sliced per item: realistic sizes without spending the run on RNG.
const BLOCK = filler(1 << 20);
const chunk = (n: number) => {
  let s = '';
  while (s.length < n) {
    const off = (rand() * (BLOCK.length - 1024)) | 0;
    s += BLOCK.slice(off, off + Math.min(n - s.length, BLOCK.length - off));
  }
  return s;
};

function respSize(): number {
  const r = rand();
  if (r < 0.0002) return 2_000_000 + ((rand() * 8_000_000) | 0); // ~20 deferred responses per 100k
  if (r < 0.01) return 100_000 + ((rand() * 400_000) | 0);
  if (r < 0.2) return 5_000 + ((rand() * 30_000) | 0);
  return 200 + ((rand() * 3_000) | 0);
}

const hosts = ['app.example.com', 'api.example.com', 'login.example.com', 'cdn.example.net', 'telemetry.example.org', 'static.example.com'];

function makeItem(n: number): { line: WireItem; raw: { req: Buffer; resp: Buffer } } {
  const host = hosts[(rand() * hosts.length) | 0];
  const post = rand() < 0.3 || n === CANARY_AT;
  const path = `/${filler(6)}/${filler(8)}${rand() < 0.4 ? `?q=${filler(10)}` : ''}`;
  const body = post ? JSON.stringify({ id: n, data: chunk(200 + ((rand() * 1500) | 0)), ...(n === CANARY_AT ? { canary: 'bwrp-bench-canary' } : {}) }) : '';
  const req = Buffer.from(
    `${post ? 'POST' : 'GET'} ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: bench\r\nCookie: s=${chunk(300 + ((rand() * 2500) | 0))}\r\n` +
      (post ? `Content-Type: application/json\r\nContent-Length: ${body.length}\r\n` : '') + `\r\n${body}`,
  );
  const rb = chunk(respSize());
  const resp = Buffer.from(`HTTP/1.1 200 OK\r\nDate: Mon, 15 Dec 2026 10:00:00 GMT\r\nContent-Type: text/html\r\nContent-Length: ${rb.length}\r\n\r\n${rb}`);
  const msg = (p: Part, b: Buffer) => {
    const off = bodyOffset(b);
    const deferred = b.length > DEFAULT_INLINE_MAX;
    return {
      [`${p}_len`]: b.length,
      [`${p}_body_offset`]: off,
      [`${p}_deferred`]: deferred,
      [`${p}_b64`]: deferred ? null : b.toString('base64'),
      [`${p}_head_b64`]: deferred ? b.subarray(0, off).toString('base64') : null,
    };
  };
  const line = {
    id: `p:${n}`,
    cursor: n,
    source: 'proxy',
    time: new Date(Date.UTC(2026, 11, 1) + n * 1000).toISOString(),
    host,
    port: 443,
    secure: true,
    method: post ? 'POST' : 'GET',
    path,
    status: 200,
    mime: 'HTML',
    edited: false,
    complete: true,
    notes: null,
    ...msg('req', req),
    ...msg('resp', resp),
  } as unknown as WireItem;
  return { line, raw: { req, resp } };
}

/** Generates items on demand; keeps only deferred messages' bytes for raw() reads. */
class BenchBridge implements Bridge {
  private readonly big = new Map<string, Buffer>();
  bytes = 0;
  async meta(): Promise<BridgeMeta> {
    return { kind: 'fixture', instanceId: 'bench', projectId: `bench-${N}`, description: 'bench', proxyMaxId: N, logMaxSeq: 0, logDropped: 0, agentPorts: [] };
  }
  async history(stream: Stream, after: number, limit: number): Promise<WireItem[]> {
    if (stream !== 'proxy') return [];
    const out: WireItem[] = [];
    for (let n = after + 1; n <= Math.min(N, after + limit); n++) {
      const { line, raw } = makeItem(n);
      this.bytes += raw.req.length + raw.resp.length;
      if (line.resp_deferred) this.big.set(`${line.id}/resp`, raw.resp);
      out.push(line);
    }
    return out;
  }
  async item(): Promise<WireItem | null> {
    return null;
  }
  async ws(): Promise<WsWire[]> {
    return [];
  }
  raw(id: string, part: Part, offset: number, length: number): Buffer {
    return this.big.get(`${id}/${part}`)!.subarray(offset, offset + length);
  }
  itemSync(): WireItem | null {
    return null;
  }
  wsRaw(): Buffer {
    throw new Error('no ws');
  }
  send(): WireItem {
    throw new Error('read-only');
  }
  repeater(): void {}
  issues(): IssueWire[] {
    return [];
  }
  collaboratorPayload(): CollaboratorPayload {
    throw new Error('no');
  }
  collaboratorInteractions(): InteractionWire[] {
    return [];
  }
  collaboratorHealth(): CollaboratorHealth {
    throw new Error('no');
  }
  config(): string {
    throw new Error('no');
  }
  configSet(): void {
    throw new Error('no');
  }
  scopeCheck(urls: string[]): boolean[] {
    return urls.map(() => true);
  }
  scopeChange(): boolean {
    throw new Error('no');
  }
}

const mb = (n: number) => `${(n / 1e6).toFixed(1)} MB`;
const rss = () => process.memoryUsage().rss;
const row = (name: string, ms: number, extra = '') => console.log(`${name.padEnd(46)} ${String(Math.round(ms)).padStart(7)} ms  ${extra}`);
async function time<T>(name: string, fn: () => T | Promise<T>, extra: (r: T) => string = () => ''): Promise<T> {
  const t = performance.now();
  const r = await fn();
  row(name, performance.now() - t, extra(r));
  return r;
}

const root = mkdtempSync(join(tmpdir(), 'bwrp-bench-'));
const bridge = new BenchBridge();
console.log(`bwrp bench: ${N.toLocaleString('en-US')} items, store in ${root}`);

const store1 = new Store({ root });
await time('initial sync', () => store1.sync(bridge), (n) => `${n} items, ${mb(bridge.bytes)} of messages`);
const dbPath = store1.dbPath!;
store1.close();
row('database size', 0, mb(statSync(dbPath).size));

const before = rss();
const store = new Store({ root });
await time('reopen + load (new session)', () => store.sync(bridge), () => `rss +${mb(rss() - before)}`);
const host = new HostApi(store, () => bridge);
host.resetRun(Number.POSITIVE_INFINITY);

await time('query: metadata filter (hostSuffix + method)', () => host.query({ hostSuffix: 'example.com', method: ['POST'] }, { limit: 50 }), (r) => `total ${r.total}`);
await time('query: path regex', () => host.query({ path: '^/a' }, { limit: 50 }), (r) => `total ${r.total}`);
await time('timeline: one host', () => host.timeline({ host: 'login.example.com' }), (r) => `${r.rows.length} rows`);
await time('grep: req.headers literal', () => host.grep({}, 'User-Agent: bench', { in: ['req.headers'], max: 10 }), (r) => `${r.totalHits} hits, ${mb(r.scannedBytes)}`);
await time('assertAbsent: canary in req.body (all items)', () => host.assertAbsent('bwrp-bench-canary', {}, { in: ['req.body'] }), (r) => `absent=${r.absent} scanned ${r.scannedItems} ${mb(r.scannedBytes)}`);
await time('assertAbsent: missing string, req+resp bodies', () => host.assertAbsent('never-present-zz9', {}, { in: ['req.body', 'resp.body'] }), (r) => `absent=${r.absent} skipped=${r.skipped} ${mb(r.scannedBytes)}`);
await time('assertAbsent: same, deep (pulls deferred bodies)', () => host.assertAbsent('never-present-zz9', {}, { in: ['resp.body'], deep: true }), (r) => `absent=${r.absent} skipped=${r.skipped} ${mb(r.scannedBytes)}`);
await time('get: 100 random items with bodies', () => {
  for (let i = 0; i < 100; i++) host.get(`p:${1 + ((rand() * N) | 0)}`);
});
row('rss at end', 0, mb(rss()));
store.close();
rmSync(root, { recursive: true, force: true });
