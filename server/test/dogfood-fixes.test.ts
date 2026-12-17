// Issues found by the first agent run on a live project (dogfood, runs 38-68).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApiError, GREP_MAX_HITS, HostApi } from '../src/api.ts';
import { HttpBridge } from '../src/bridge.ts';
import { OutputStore } from '../src/output.ts';
import { runScript } from '../src/sandbox.ts';
import { Store } from '../src/store.ts';
import { FakeBridge, wire } from './fake-bridge.ts';

const VI = 'Đăng nhập thành công; mã phiên: ';

async function setup(t: { after: (fn: () => unknown) => void }) {
  const fake = await new FakeBridge().start();
  t.after(() => fake.stop());
  fake.proxy = [
    wire('p:1', 1, 'proxy', true, 'app.example.com', `POST /login HTTP/1.1\r\nHost: app.example.com\r\n\r\n${VI}token=abc123`),
    wire('p:2', 2, 'proxy', true, 'app.example.com', 'POST /bin HTTP/1.1\r\nHost: app.example.com\r\n\r\n\xff\xfe token=zzz', 'latin1'),
  ];
  const store = new Store();
  await store.sync(new HttpBridge({ url: fake.url, token: fake.token }));
  return new HostApi(store);
}

test('grep and assertAbsent give a byteOffset that get() reads at', async (t) => {
  const h = await setup(t);
  const hit = h.grep({ host: 'app.example.com' }, 'token=', { in: ['req.body'] }).hits.find((x) => x.id === 'p:1')!;
  assert.equal(hit.offset, VI.length);
  assert.equal(hit.byteOffset, Buffer.byteLength(VI));
  assert.notEqual(hit.offset, hit.byteOffset); // the dogfood bug: these differ for Vietnamese text
  assert.equal(h.get('p:1', { body: { offset: hit.byteOffset!, length: 6 } }).req.body.text, 'token=');
  const first = h.assertAbsent('token=', {}, { in: ['req.body'] }).firstHits.find((x) => x.id === 'p:1')!;
  assert.equal(first.byteOffset, hit.byteOffset);
  // Not valid UTF-8: no exact mapping, so null rather than a wrong number.
  const bin = h.grep({}, 'token=', { in: ['req.body'] }).hits.find((x) => x.id === 'p:2')!;
  assert.equal(bin.byteOffset, null);
  // Headers are latin1: one byte per character.
  const head = h.grep({}, 'Host', { in: ['req.headers'] }).hits[0];
  assert.equal(head.byteOffset, head.offset);
});

test('grep max above the limit throws instead of capping silently', async (t) => {
  const h = await setup(t);
  assert.throws(() => h.grep({}, 'a', { in: ['url'], max: GREP_MAX_HITS + 1 }), (e: ApiError) => e.code === 'BAD_ARGUMENT');
  assert.throws(() => h.grep({}, 'a', { in: ['url'], max: 0 }), (e: ApiError) => e.code === 'BAD_ARGUMENT');
  const g = h.grep({}, '.', { in: ['url'], max: GREP_MAX_HITS });
  assert.equal(g.hits.length, g.totalHits); // fewer than the limit: all returned
});

test('meta(id) gives metadata without messages; util.parseUrl and byteLength fill sandbox gaps', async (t) => {
  const h = await setup(t);
  const r = await runScript(
    `const m = burp.meta('p:1');
     return { m: [m.id, m.method, m.path, m.reqLen, 'req' in m],
              u: burp.util.parseUrl('https://a.example.com/x/y?id=7&q=%C3%A9#f'),
              n: burp.util.byteLength('${VI}'),
              noUrl: typeof URL, noEnc: typeof TextEncoder };`,
    h, { timeoutMs: 5000, memoryBytes: 64 << 20 },
  );
  assert.equal(r.ok, true, JSON.stringify(r.error));
  const v = r.result as Record<string, unknown>;
  assert.deepEqual(v.m, ['p:1', 'POST', '/login', h.get('p:1').reqLen, false]);
  assert.deepEqual(v.u, { protocol: 'https', host: 'a.example.com', port: 443, path: '/x/y', query: 'id=7&q=%C3%A9', params: [['id', '7'], ['q', 'é']], fragment: 'f' });
  assert.equal(v.n, Buffer.byteLength(VI));
  assert.deepEqual([v.noUrl, v.noEnc], ['undefined', 'undefined']); // documented, not silently missing
  assert.throws(() => h.call('meta', ['p:99']), (e: ApiError) => e.code === 'NOT_FOUND');
  assert.throws(() => h.call('parseUrl', ['/relative']), (e: ApiError) => e.code === 'BAD_ARGUMENT');
});

test('an overflowing return value is stored compact, not indented', () => {
  const out = new OutputStore(100);
  const result = { rows: Array.from({ length: 50 }, (_, i) => ({ i, v: 'x' })) };
  const fit = out.fit('', result);
  let all = '';
  for (let off = 0, done = false; !done; ) {
    const r = out.read(fit.overflow!.handle, off, 100); // read_output pages at the ceiling
    all += r.text;
    off = r.slice.offset + r.slice.length;
    done = r.done;
  }
  assert.ok(all.includes(JSON.stringify(result)));
  assert.ok(!all.includes('\n  '));
});
