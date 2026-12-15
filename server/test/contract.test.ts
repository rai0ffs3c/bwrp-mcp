// Contract tests for the rules in the design doc ("Truncation rules and context budget",
// "Security, scope and approval"), run against the synthetic fixture.

import assert from 'node:assert/strict';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { before, test } from 'node:test';
import { HostApi } from '../src/api.ts';
import { FixtureBridge } from '../src/bridge.ts';
import { OutputStore } from '../src/output.ts';
import { runScript } from '../src/sandbox.ts';
import { Store, parseMessage } from '../src/store.ts';

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures', 'history.ndjson');
const CANARY = 'bwrp-canary-7f3a';
const OPTS = { timeoutMs: 5_000, memoryBytes: 64 * 1024 * 1024 };
let host: HostApi;

before(async () => {
  const store = new Store();
  await store.sync(new FixtureBridge(FIXTURE));
  host = new HostApi(store);
});

const run = (code: string, opts = OPTS) => runScript(code, host, opts);

async function deferredHost() {
  // Same fixture, but messages over 16 KiB are deferred: the 29 KB JS bundle (p:13) is.
  const bridge = new FixtureBridge(FIXTURE, { inlineMax: 16 << 10 });
  const store = new Store();
  await store.sync(bridge);
  return new HostApi(store, () => bridge);
}

test('no returned string carries a truncation marker', async () => {
  const r = await run(`return [burp.get('p:23'), burp.get('p:13', { body: { offset: 10, length: 50 } }), burp.grep({}, 'canary', { in: ['req.body'] })];`);
  assert.equal(r.ok, true);
  assert.doesNotMatch(JSON.stringify(r.result), /\(truncated\)/);
});

test('a partial body reports its true length and slice', async () => {
  const r = await run(`return burp.get('p:13', { body: { offset: 10, length: 50 } }).resp.body;`);
  const b = r.result as { len: number; slice: { offset: number; length: number }; text: string };
  assert.ok(b.len > 20_000);
  assert.deepEqual(b.slice, { offset: 10, length: 50 });
  assert.equal(b.text.length, 50);
});

test('request and response do not share a budget (A1)', async () => {
  const r = await run(`const i = burp.get('p:23'); return [i.req.body.text.includes('${CANARY}'), burp.header(i, 'req', 'x-request-canary')[0]];`);
  assert.deepEqual(r.result, [true, CANARY]);
});

test('assertAbsent finds the canary behind a 4 KB cookie, with coverage (E2)', async () => {
  const r = await run(`return burp.assertAbsent('${CANARY}', { hostSuffix: 'account.example.com' }, { in: ['req.headers'] });`);
  const a = r.result as { absent: boolean; scannedItems: number; skipped: number };
  assert.equal(a.absent, false);
  assert.equal(a.skipped, 0);
  assert.equal(a.scannedItems, 7);
});

test('assertAbsent returns true only with full coverage', async () => {
  const r = await run(`return burp.assertAbsent('never-sent-xyz', {}, { in: ['req.headers', 'req.body'] });`);
  const a = r.result as { absent: boolean; skipped: number; scannedItems: number };
  assert.equal(a.absent, true);
  assert.equal(a.skipped, 0);
  assert.equal(a.scannedItems, 37);
});

test('assertAbsent returns null when the scan was cut short', async () => {
  host.resetRun(Date.now() - 1); // deadline already passed
  const a = host.assertAbsent('never-sent-xyz', {}, { in: ['req.body'] });
  assert.equal(a.absent, null);
  assert.ok(a.skipped > 0);
});

test('hostSuffix compares parsed hosts, not URL substrings (E3)', async () => {
  const r = await run(`return burp.query({ hostSuffix: 'login.example.com' }).items.map(i => i.host);`);
  assert.deepEqual([...new Set(r.result as string[])], ['login.example.com']);
});

test('Repeater traffic is visible with its source (B8)', async () => {
  const r = await run(`return burp.query({ source: ['repeater'] }).items.map(i => i.id);`);
  assert.deepEqual(r.result, ['x:1']);
});

test('bare-LF response heads still parse headers (B6)', () => {
  const m = parseMessage(Buffer.from('HTTP/2 200\ndate: Thu, 10 Dec 2026 14:49:12 GMT\ncontent-type: application/json\n\n{"ok":true}'));
  assert.deepEqual(m.headers[0], ['date', 'Thu, 10 Dec 2026 14:49:12 GMT']);
  assert.equal(m.body!.toString(), '{"ok":true}');
});

test('bad input throws with a code instead of returning empty data (B1, E1)', async () => {
  for (const [code, expected] of [
    [`burp.query({ hostname: 'x' })`, 'BAD_FILTER'],
    [`burp.grep({}, '(', { in: ['url'] })`, 'BAD_REGEX'],
    [`burp.get('p:99999')`, 'NOT_FOUND'],
    [`burp.grep({}, 'x', { in: ['body'] })`, 'BAD_FILTER'],
    [`burp.send({})`, 'BAD_ARGUMENT'],
    [`burp.send({ from: 'p:23', bogus: 1 })`, 'BAD_ARGUMENT'],
  ] as const) {
    const r = await run(code);
    assert.equal(r.ok, false, code);
    assert.equal(r.error?.code, expected, code);
  }
});

test('the sandbox has no fs, net or process', async () => {
  const r = await run(`return [typeof require, typeof process, typeof fetch, typeof XMLHttpRequest, typeof __host, typeof std, typeof os];`);
  assert.deepEqual(r.result, Array(7).fill('undefined'));
});

test('the burp object cannot be replaced or extended', async () => {
  const r = await run(`'use strict'; try { burp.query = () => 1; return 'mutated'; } catch (e) { return e.name; }`);
  assert.equal(r.result, 'TypeError');
});

test('deferred bodies are skipped, not silently missed, unless deep', async () => {
  const h = await deferredHost();
  const f = { host: 'teams.example.com', path: 'bundle' };
  const shallow = h.assertAbsent('GetCredentialType', f, { in: ['resp.body'] });
  assert.equal(shallow.absent, null);
  assert.deepEqual(shallow.skippedIds, ['p:13']);
  const deep = h.assertAbsent('GetCredentialType', f, { in: ['resp.body'], deep: true });
  assert.equal(deep.absent, false);
  assert.equal(deep.skipped, 0);
  // Headers of a deferred message are always searchable.
  assert.equal(h.assertAbsent('application/javascript', f, { in: ['resp.headers'] }).absent, false);
  // query with a body match reports the unknown item instead of dropping it.
  const q = h.query({ match: [{ in: ['resp.body'], re: 'GetCredentialType' }] });
  assert.equal(q.total, 0);
  assert.ok(q.skippedIds.includes('p:13'));
  assert.equal(h.query({ match: [{ in: ['resp.body'], re: 'GetCredentialType' }] }, { deep: true }).total, 1);
});

test('get() reads a deferred body by slice, with its true length', async () => {
  const h = await deferredHost();
  const item = h.get('p:13', { body: { offset: 0, length: 10 } });
  const b = item.resp!.body;
  assert.equal(b.deferred, true);
  assert.equal(b.text, '/*bundle*/');
  assert.equal(b.sha256, null);
  assert.ok(b.len > 29_000);
  assert.deepEqual(b.slice, { offset: 0, length: 10 });
  const tail = h.get('p:13', { body: { offset: b.len - 2, length: 100 } }).resp!.body;
  assert.equal(tail.text, '";');
  assert.equal(h.query({ path: 'bundle' }).items[0].deferred, true);
});

test('runaway scripts are interrupted', async () => {
  const r = await run('while (true) {}', { ...OPTS, timeoutMs: 200 });
  assert.equal(r.error?.code, 'TIMEOUT');
});

test('memory exhaustion is contained', async () => {
  const r = await run(`const a = []; for (;;) a.push('x'.repeat(1 << 20));`, { ...OPTS, memoryBytes: 16 * 1024 * 1024 });
  assert.equal(r.ok, false);
  assert.equal(r.error?.code, 'MEMORY_LIMIT');
});

test('async scripts resolve', async () => {
  const r = await run(`return (async () => { await null; return burp.query({}, { limit: 1 }).total; })();`);
  assert.equal(r.result, 37);
});

test('output over the ceiling becomes a handle and reads back byte-exact', () => {
  const outputs = new OutputStore(100);
  const text = 'é'.repeat(80) + 'END';
  const f = outputs.fit(text, null);
  assert.ok(f.overflow);
  let all = f.stdout;
  let offset = f.overflow.returnedBytes;
  for (;;) {
    const r = outputs.read(f.overflow.handle, offset);
    all += r.text;
    offset = r.slice.offset + r.slice.length;
    if (r.done) break;
  }
  assert.equal(all, text);
});
