// End-to-end test against a real, headless Burp Suite with the Bwrp MCP extension.
//
//   npm run e2e                                  checks on ~1,000 proxied items
//   npm run e2e -- --measure 1000,10000,100000   then times Montoya at each history size
//   ... --repeat 3                               median of 3 first syncs per size
//
// It starts a local HTTP target, launches Burp headless with a temporary data dir (Community
// Edition unless that dir holds a licence), sends traffic through two proxy listeners (the
// human's and the agent's), and checks the results through the real MCP server over stdio.
// Needs extension/build/libs/bwrp-mcp.jar (./gradlew build in extension/) and Burp Suite
// installed; BURP_JAR and BURP_JAVA point elsewhere. Exits 0 when every check passes.

import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BIG_LEN, CANARY_TAIL, VI_TEXT, bodyFor, closeAgents, drive, findBurp, rssMb, sha256, startBurp, startMcp, startTarget,
} from './harness.ts';
import type { BurpRun } from './harness.ts';

const args = process.argv.slice(2);
const measureAt = (() => {
  const i = args.indexOf('--measure');
  return i < 0 ? [] : args[i + 1].split(',').map(Number).filter((n) => n > 0).sort((a, b) => a - b);
})();
const repeat = (() => {
  const i = args.indexOf('--repeat');
  return i < 0 ? 1 : Math.max(1, Number(args[i + 1]) || 1);
})();
const out = (() => {
  const i = args.indexOf('--out');
  return i < 0 ? null : args[i + 1];
})();
const CHECK_ITEMS = 1000;
/** The test's own traffic, as a filter literal for scripts (the listener probes go to '/'). */
const OURS = `{ host: '127.0.0.1', path: '^/(item|vi|big)' }`;

const results: { name: string; ok: boolean; detail: string }[] = [];
async function check(name: string, fn: () => Promise<string | void>) {
  try {
    const detail = (await fn()) ?? '';
    results.push({ name, ok: true, detail });
    console.log(`  ok    ${name}${detail ? ` (${detail})` : ''}`);
  } catch (e) {
    results.push({ name, ok: false, detail: (e as Error).message });
    console.log(`  FAIL  ${name}: ${(e as Error).message.split('\n').slice(0, process.env.E2E_VERBOSE ? 40 : 1).join('\n')}`);
  }
}

const found = findBurp();
if ('missing' in found) {
  console.log(`e2e skipped: ${found.missing}`);
  process.exit(0);
}

const target = await startTarget();
let burp: BurpRun | null = null;
const storeRoot = mkdtempSync(join(tmpdir(), 'bwrp-e2e-store-'));
try {
  const t0 = Date.now();
  burp = await startBurp(found.paths, { heapMb: measureAt.some((n) => n > 20_000) ? 4096 : undefined });
  const meta0 = await burp.bridge.meta();
  console.log(`${meta0.burp_version}: bridge up in ${((Date.now() - t0) / 1000).toFixed(1)} s, proxy :${burp.proxyPort}, agent :${burp.agentPort}`);
  const base = meta0.proxy_max_id; // the listener probes

  // ------------------------------------------------------------ traffic for the checks
  const humanPaths = Array.from({ length: CHECK_ITEMS - 13 }, (_, i) => `/item/${i}`);
  const agentPaths = Array.from({ length: 10 }, (_, i) => `/item/${100_000 + i}`);
  await drive(burp.proxyPort, target.port, humanPaths);
  await drive(burp.proxyPort, target.port, ['/vi', '/big']);
  await drive(burp.agentPort, target.port, agentPaths);
  await drive(burp.agentPort, target.port, ['/vi']);
  const expected = base + humanPaths.length + 2 + agentPaths.length + 1;
  await burp.bridge.waitForItems(expected);
  console.log(`${expected - base} items proxied; checks:`);

  const mcp = await startMcp(join(burp.home, 'bridge.json'), storeRoot);
  try {
    await check('burp_api connects and counts the history', async () => {
      const r = await mcp.call('burp_api', {});
      const head = r.text[0].split('\n');
      assert.match(head[0], new RegExp(`; ${expected} history items`));
      assert.match(head[1], new RegExp(`agent proxy listener ports: ${burp!.agentPort}`));
      return `first sync ${Math.round(r.ms)} ms`;
    });

    await check('query sees every proxied item, none incomplete or edited', async () => {
      const r = await mcp.exec(`const a = burp.query({ host: '127.0.0.1', path: '^/(item|vi|big)' }, { limit: 1 });
        const bad = burp.query({ host: '127.0.0.1', path: '^/(item|vi|big)' }, { limit: 1000 });
        let incomplete = 0, edited = 0, page = bad;
        for (;;) { for (const i of page.items) { if (!i.complete) incomplete++; if (i.edited) edited++; }
          if (!page.cursor) break; page = burp.query({ host: '127.0.0.1', path: '^/(item|vi|big)', afterId: page.cursor }, { limit: 1000 }); }
        return { total: a.total, incomplete, edited };`);
      assert.equal(r.ok, true, JSON.stringify(r.error));
      assert.deepEqual(r.result, { total: expected - base, incomplete: 0, edited: 0 });
    });

    await check('bodies are byte-exact (sha256 of 100 sampled responses)', async () => {
      const r = await mcp.exec(`const rows = [];
        for (let p = burp.query({ path: '^/item/' }, { limit: 1000 }); ; p = burp.query({ path: '^/item/', afterId: p.cursor }, { limit: 1000 })) {
          for (const i of p.items) if (rows.length < 100 && Number(i.path.slice(6)) % 9 === 0) rows.push([i.id, i.path]);
          if (!p.cursor || rows.length >= 100) break; }
        return rows.map(([id, path]) => [path, burp.get(id).resp.body.sha256]);`);
      assert.equal(r.ok, true, JSON.stringify(r.error));
      for (const [path, hash] of r.result as [string, string][]) assert.equal(hash, sha256(bodyFor(path)), path);
      return `${r.result.length} compared`;
    });

    await check('a 3 MiB response is deferred, sliced by range, never truncated', async () => {
      const r = await mcp.exec(`const it = burp.query({ path: '^/big$' }, { limit: 1 }).items[0];
        const tail = burp.get(it.id, { body: { offset: ${BIG_LEN - 100}, length: ${CANARY_TAIL.length} } }).resp.body;
        const head = burp.get(it.id).resp.body;
        return { deferred: it.deferred, len: head.len, slice: head.slice, tail: tail.text, marker: JSON.stringify(head).includes('truncated') };`);
      assert.equal(r.ok, true, JSON.stringify(r.error));
      assert.equal(r.result.deferred, true);
      assert.equal(r.result.len, BIG_LEN);
      assert.deepEqual(r.result.slice, { offset: 0, length: 65536 });
      assert.equal(r.result.tail, CANARY_TAIL);
      assert.equal(r.result.marker, false);
    });

    await check('assertAbsent: null without deep, found with deep, true when absent', async () => {
      const r = await mcp.exec(`const F = ${OURS};
        return [
        burp.assertAbsent('${CANARY_TAIL}', F, { in: ['resp.body'] }),
        burp.assertAbsent('${CANARY_TAIL}', F, { in: ['resp.body'], deep: true }),
        burp.assertAbsent('bwrp-e2e-never-sent', F, { in: ['url', 'req.headers', 'resp.headers', 'resp.body'], deep: true }),
      ].map(a => ({ absent: a.absent, hits: a.hitCount, skipped: a.skipped, scanned: a.scannedItems }));`);
      assert.equal(r.ok, true, JSON.stringify(r.error));
      const [shallow, deep, never] = r.result;
      assert.equal(shallow.absent, null);
      assert.equal(shallow.skipped, 1); // the deferred body was not read
      assert.equal(deep.absent, false);
      assert.equal(deep.hits, 1);
      assert.equal(never.absent, true);
      assert.equal(never.skipped, 0);
      assert.equal(never.scanned, expected - base);
    });

    await check('grep byteOffset points get() at the hit in Vietnamese text', async () => {
      const r = await mcp.exec(`const h = burp.grep({ path: '^/vi$' }, 'token=', { in: ['resp.body'] }).hits[0];
        return { chars: h.offset, bytes: h.byteOffset, at: burp.get(h.id, { body: { offset: h.byteOffset, length: 6 } }).resp.body.text };`);
      assert.equal(r.ok, true, JSON.stringify(r.error));
      assert.equal(r.result.chars, VI_TEXT.indexOf('token='));
      assert.equal(r.result.bytes, Buffer.from(VI_TEXT).indexOf('token='));
      assert.equal(r.result.at, 'token=');
    });

    await check('traffic through the agent listener is labelled, the rest is not', async () => {
      const r = await mcp.exec(`const a = burp.query({ ...${OURS}, agent: true }, { limit: 1000 });
        return { agent: a.total, paths: a.items.map(i => i.path).sort(), human: burp.query({ ...${OURS}, agent: false }, { limit: 1 }).total,
          note: burp.meta(a.items[0].id).notes };`);
      assert.equal(r.ok, true, JSON.stringify(r.error));
      assert.equal(r.result.agent, agentPaths.length + 1);
      assert.deepEqual(r.result.paths, [...agentPaths, '/vi'].sort());
      assert.equal(r.result.human, humanPaths.length + 2);
      assert.match(String(r.result.note), /^agent/);
    });

    await check('send to a target outside Burp scope is refused with OUT_OF_SCOPE', async () => {
      const r = await mcp.exec(`const id = burp.query({ path: '^/item/1$' }, { limit: 1 }).items[0].id; return burp.send({ from: id });`);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, 'OUT_OF_SCOPE');
    });

    await check('a reopened store syncs nothing new and keeps every item', async () => {
      await mcp.close();
      const again = await startMcp(join(burp!.home, 'bridge.json'), storeRoot);
      try {
        const r = await again.call('burp_api', {});
        assert.match(r.text[0], new RegExp(`; ${expected} history items`));
        return `reopen + sync ${Math.round(r.ms)} ms`;
      } finally {
        await again.close();
      }
    });
  } finally {
    await mcp.close().catch(() => {});
  }

  // ------------------------------------------------------------ measurements
  const rows: string[] = [];
  let count = (await burp.bridge.meta()).proxy_max_id;
  let next = 200_000;
  for (const level of measureAt) {
    if (level > count) {
      // In chunks, waiting for Burp to record each, so the proxy is never far behind.
      const added = level - count;
      const started = Date.now();
      while (count < level) {
        const n = Math.min(10_000, level - count);
        await drive(burp.proxyPort, target.port, Array.from({ length: n }, () => `/item/${next++}`), 32);
        count += n;
        await burp.bridge.waitForItems(count, 1_800_000);
      }
      const ms = Date.now() - started;
      console.log(`history at ${level}: ${added} more items in ${(ms / 1000).toFixed(1)} s (${Math.round(added / (ms / 1000))}/s), Burp RSS ${rssMb(burp.pid)} MB`);
    }
    rows.push(await measure(burp, level, storeRoot));
  }
  if (rows.length) {
    const table = [
      '| Items | `/v1/meta` | Item by id, median / p95 | First page (500) | Last page (1000) | 64 KiB slice of 3 MiB body | MCP first sync | MCP reopen + sync | Scan all bodies | Burp RSS |',
      '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |',
      ...rows,
    ].join('\n');
    console.log(`\n${table}`);
    if (out) writeFileSync(out, `${table}\n`);
  }
} finally {
  closeAgents();
  await burp?.stop();
  await target.close();
  rmSync(storeRoot, { recursive: true, force: true });
}

async function measure(burp: BurpRun, level: number, root: string): Promise<string> {
  const b = burp.bridge;
  const times = async (n: number, f: (i: number) => Promise<{ ms: number; status: number }>) => {
    const ms: number[] = [];
    for (let i = 0; i < n; i++) {
      const r = await f(i);
      assert.equal(r.status, 200);
      ms.push(r.ms);
    }
    return ms.sort((x, y) => x - y);
  };
  const median = (a: number[]) => a[Math.floor(a.length / 2)];
  const p95 = (a: number[]) => a[Math.min(a.length - 1, Math.floor(a.length * 0.95))];
  const fmt = (ms: number) => (ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`);
  const meta = await times(5, () => b.get('/v1/meta'));
  const ids = Array.from({ length: 20 }, (_, i) => 1 + Math.floor(((i + 0.5) / 20) * (level - 1)));
  const item = await times(ids.length, (i) => b.get(`/v1/items/${encodeURIComponent(`p:${ids[i]}`)}`));
  // The first page is what a first sync asks for most often: everything is after the cursor.
  const first500 = await times(3, () => b.get('/v1/history?stream=proxy&after=0&limit=500'));
  const page = await times(3, () => b.get(`/v1/history?stream=proxy&after=${Math.max(0, level - 1000)}&limit=1000`));
  const bigId = JSON.parse((await b.get('/v1/history?stream=proxy&after=0&limit=1000')).text.split('\n').find((l) => l.includes('"/big"')) ?? 'null');
  const slice = bigId ? await times(3, () => b.get(`/v1/items/${encodeURIComponent(bigId.id)}/raw?part=resp&offset=1000&length=65536`)) : [NaN];
  // A fresh store each time: the first burp_api call syncs the whole history. --repeat N
  // takes the median of N first syncs, which vary by about a second at 100,000 items.
  const firsts: number[] = [];
  let fresh = '';
  let reopen = NaN, scan = NaN;
  for (let r = 0; r < repeat; r++) {
    fresh = mkdtempSync(join(root, `l${level}-`));
    const mcp = await startMcp(join(burp.home, 'bridge.json'), fresh);
    try {
      firsts.push((await mcp.call('burp_api', {})).ms);
      if (r === repeat - 1) {
        const s = await mcp.exec(`return burp.assertAbsent('bwrp-e2e-never-sent', {}, { in: ['resp.body'] }).scannedItems;`, 120_000);
        scan = s.ms;
      }
    } finally {
      await mcp.close();
    }
  }
  firsts.sort((x, y) => x - y);
  const first = median(firsts);
  if (repeat > 1) console.log(`first syncs at ${level}: ${firsts.map(fmt).join(', ')}`);
  const again = await startMcp(join(burp.home, 'bridge.json'), fresh);
  try {
    reopen = (await again.call('burp_api', {})).ms;
  } finally {
    await again.close();
  }
  const row = `| ${level.toLocaleString('en-US')} | ${fmt(median(meta))} | ${fmt(median(item))} / ${fmt(p95(item))} | ${fmt(median(first500))} | ${fmt(median(page))} | ${fmt(median(slice))} | ${fmt(first)} | ${fmt(reopen)} | ${fmt(scan)} | ${rssMb(burp.pid) ?? '?'} MB |`;
  console.log(row);
  return row;
}

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
