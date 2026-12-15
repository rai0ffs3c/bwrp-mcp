// M4 hardening: host-side work that the sandbox cannot interrupt is bounded by the worker
// watchdog; output and inputs have limits; the host API never fails in an unexpected way.

import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { ApiError, HostApi } from '../src/api.ts';
import { FixtureBridge } from '../src/bridge.ts';
import { IsolatedRuntime } from '../src/isolated.ts';
import { runScript } from '../src/sandbox.ts';
import { Store } from '../src/store.ts';

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures', 'history.ndjson');

/** A fixture with one request whose body is the classic ReDoS input. */
function redosFixture(): string {
  const req = Buffer.from(`POST /x HTTP/1.1\r\nHost: app.example.com\r\n\r\n${'a'.repeat(40)}!`);
  const line = {
    id: 'p:1', cursor: 1, source: 'proxy', time: '2026-12-15T10:00:00.000Z', host: 'app.example.com', port: 443, secure: true,
    method: 'POST', path: '/x', status: 200, mime: 'HTML', edited: false, complete: true,
    req_b64: req.toString('base64'), resp_b64: Buffer.from('HTTP/1.1 200 OK\r\n\r\nok').toString('base64'), notes: null,
  };
  const path = join(mkdtempSync(join(tmpdir(), 'bwrp-redos-')), 'history.ndjson');
  writeFileSync(path, JSON.stringify(line) + '\n');
  return path;
}

test('a catastrophic case-insensitive regex is stopped by the watchdog; the next call works', { timeout: 60_000 }, async () => {
  const rt = new IsolatedRuntime({ bridge: { kind: 'fixture', path: redosFixture() }, root: null }, { graceMs: 500 });
  try {
    const t = Date.now();
    // 'i' keeps V8 on its backtracking engine, so only the watchdog can stop this.
    const r = await rt.execute(`return burp.grep({}, '(a+)+$', { in: ['req.body'], flags: 'i' }).totalHits;`, 1_000);
    const took = Date.now() - t;
    assert.equal(r.ok, false);
    assert.equal(r.error?.code, 'TIMEOUT');
    assert.ok(took < 15_000, `took ${took} ms`);
    assert.equal(rt.restarts, 1);
    const after = await rt.execute(`return burp.query({}).total;`, 5_000);
    assert.deepEqual([after.ok, after.result], [true, 1]);
  } finally {
    await rt.close();
  }
});

test('the same pattern without flags finishes: V8 falls back to its linear engine', { timeout: 60_000 }, async () => {
  const rt = new IsolatedRuntime({ bridge: { kind: 'fixture', path: redosFixture() }, root: null }, { graceMs: 500 });
  try {
    const r = await rt.execute(`return burp.grep({}, '(a+)+$', { in: ['req.body'] }).totalHits;`, 5_000);
    assert.deepEqual([r.ok, r.result], [true, 0]);
    assert.equal(rt.restarts, 0);
  } finally {
    await rt.close();
  }
});

test('calls queued behind a stuck one are failed, not lost, and the worker keeps serving', { timeout: 60_000 }, async () => {
  const rt = new IsolatedRuntime({ bridge: { kind: 'fixture', path: redosFixture() }, root: null }, { graceMs: 500 });
  try {
    const stuck = rt.execute(`return burp.grep({}, '(a+)+$', { in: ['req.body'], flags: 'i' }).totalHits;`, 1_000);
    const queued = rt.execute(`return 1;`, 1_000);
    const [a, b] = await Promise.all([stuck, queued]);
    assert.equal(a.error?.code, 'TIMEOUT');
    assert.equal(b.error?.code, 'WORKER_RESTARTED');
    assert.equal((await rt.execute(`return 2;`, 1_000)).result, 2);
  } finally {
    await rt.close();
  }
});

test('a script that prints without end stops at the output limit', { timeout: 60_000 }, async () => {
  const bridge = new FixtureBridge(FIXTURE);
  const store = new Store();
  await store.sync(bridge);
  const host = new HostApi(store, () => bridge);
  const r = await runScript(`const s = 'x'.repeat(1 << 20); for (;;) print(s);`, host, { timeoutMs: 30_000, memoryBytes: 64 << 20 });
  assert.equal(r.ok, false);
  assert.equal(r.error?.code, 'OUTPUT_LIMIT');
  assert.ok(r.stdout.length <= (64 << 20) + (1 << 20) + 1);
});

test('fuzz: every host function either returns or throws an ApiError with a code', { timeout: 120_000 }, async () => {
  const bridge = new FixtureBridge(FIXTURE);
  const store = new Store();
  await store.sync(bridge);
  const host = new HostApi(store, () => bridge);
  host.resetRun(Number.POSITIVE_INFINITY);
  const codes = new Map<string, number>();
  const seeds = process.env.FUZZ_SEED ? [Number(process.env.FUZZ_SEED)] : [1234, 7, 99, 2026, 31337];
  for (const s0 of seeds) {
  let seed = s0;
  const rand = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const pick = <T>(xs: T[]) => xs[(rand() * xs.length) | 0];
  const atoms: unknown[] = [null, undefined, 0, -1, 1e308, NaN, '', 'p:23', 'x:1', 'i:k.0', 'w:1', '(', '[a-', '.*', 'a'.repeat(5000), true, false, '__proto__', 'constructor'];
  const keys = ['source', 'host', 'hostSuffix', 'method', 'path', 'status', 'since', 'until', 'afterId', 'match', 'in', 're', 'flags', 'limit', 'order', 'deep', 'body', 'offset', 'length', 'raw', 'rawB64', 'from', 'port', 'secure', 'http2', 'name', 'severity', 'direction', 'wsId', '__proto__'];
  const value = (depth: number): unknown => {
    const r = rand();
    if (depth > 2 || r < 0.45) return pick(atoms);
    if (r < 0.65) return Array.from({ length: (rand() * 3) | 0 }, () => value(depth + 1));
    const o: Record<string, unknown> = {};
    for (let i = (rand() * 4) | 0; i > 0; i--) o[pick(keys)] = value(depth + 1);
    return o;
  };
  const fns = ['query', 'get', 'grep', 'assertAbsent', 'timeline', 'b64decode', 'b64encode', 'urlDecode', 'jwtDecode', 'run', 'send', 'repeater', 'rawRequest', 'issues', 'ws', 'wsGet', 'collabPayload', 'collabInteractions', 'collabHealth', 'nope'];
  for (let i = 0; i < 3_000; i++) {
    const fn = pick(fns);
    const args = Array.from({ length: (rand() * 4) | 0 }, () => value(0));
    // Same path as the sandbox: arguments arrive as JSON.
    const decoded = JSON.parse(JSON.stringify(args)) as unknown[];
    const t = Date.now();
    try {
      host.call(fn, decoded);
    } catch (e) {
      assert.ok(e instanceof ApiError, `seed ${s0}: ${fn}(${JSON.stringify(decoded).slice(0, 200)}) threw ${(e as Error)?.constructor?.name}: ${(e as Error).message}`);
      codes.set(e.code, (codes.get(e.code) ?? 0) + 1);
    }
    assert.ok(Date.now() - t < 2_000, `${fn} took ${Date.now() - t} ms`);
  }
  }
  assert.ok(codes.size >= 5, `few distinct codes: ${[...codes.keys()]}`);
});
