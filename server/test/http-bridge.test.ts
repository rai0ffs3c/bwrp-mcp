// HttpBridge + Store.sync against a fake bridge that speaks the extension's wire protocol
// (extension/src/main/kotlin/bwrp/bridge/BridgeServer.kt).

import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { HttpBridge } from '../src/bridge.ts';
import { Store } from '../src/store.ts';
import { FakeBridge, wire } from './fake-bridge.ts';


test('sync pulls both streams and re-fetches pending responses', async (t) => {
  const fake = await new FakeBridge().start();
  t.after(() => fake.stop());
  fake.proxy = [wire('p:1', 1, 'proxy'), wire('p:2', 2, 'proxy', false)];
  fake.log = [wire('x:aaaa0001.1', 1, 'repeater')];
  const bridge = new HttpBridge({ url: fake.url, token: fake.token });
  const store = new Store();

  assert.equal(await store.sync(bridge), 3);
  assert.equal(store.get('p:2')!.complete, false);
  assert.equal(store.get('p:2')!.resp, null);
  assert.equal(store.get('x:aaaa0001.1')!.source, 'repeater');

  // The response arrives in Burp; the next sync re-fetches p:2 by id.
  fake.proxy[1] = wire('p:2', 2, 'proxy', true);
  assert.equal(await store.sync(bridge), 0);
  assert.equal(store.get('p:2')!.complete, true);
  assert.equal(store.get('p:2')!.resp!.body!.toString(), 'ok');
  assert.ok(fake.requests.some((r) => r.startsWith('/v1/items/p%3A2?')));
  // Order is kept: the updated item did not move.
  assert.deepEqual(store.all().map((i) => i.id), ['p:1', 'p:2', 'x:aaaa0001.1']);
  await fake.stop();
});

test('sync only asks for items after its cursors', async (t) => {
  const fake = await new FakeBridge().start();
  t.after(() => fake.stop());
  fake.proxy = [wire('p:1', 1, 'proxy')];
  const bridge = new HttpBridge({ url: fake.url, token: fake.token });
  const store = new Store();
  await store.sync(bridge);
  fake.proxy.push(wire('p:7', 7, 'proxy'));
  fake.requests = [];
  assert.equal(await store.sync(bridge), 1);
  assert.ok(fake.requests.some((r) => r.startsWith('/v1/history?stream=proxy&after=1&')));
  assert.ok(fake.requests.some((r) => r.startsWith('/v1/history?stream=proxy&after=7&')));
  await fake.stop();
});

test('an extension reload restarts the log cursor but keeps old rows', async (t) => {
  const fake = await new FakeBridge().start();
  t.after(() => fake.stop());
  fake.log = [wire('x:aaaa0001.1', 1, 'repeater'), wire('x:aaaa0001.2', 2, 'intruder')];
  const bridge = new HttpBridge({ url: fake.url, token: fake.token });
  const store = new Store();
  await store.sync(bridge);
  fake.instance = 'bbbb0002';
  fake.log = [wire('x:bbbb0002.1', 1, 'repeater')];
  assert.equal(await store.sync(bridge), 1);
  assert.deepEqual(store.all().map((i) => i.id), ['x:aaaa0001.1', 'x:aaaa0001.2', 'x:bbbb0002.1']);
  await fake.stop();
});

test('a wrong token is BRIDGE_AUTH and a dead bridge is BRIDGE_DOWN', async () => {
  const fake = await new FakeBridge().start();
  await assert.rejects(new HttpBridge({ url: fake.url, token: 'nope' }).meta(), { code: 'BRIDGE_AUTH' });
  await fake.stop();
  await assert.rejects(new HttpBridge({ url: fake.url, token: fake.token, timeoutMs: 2000 }).meta(), { code: 'BRIDGE_DOWN' });
  await assert.rejects(new HttpBridge({ file: '/nonexistent/bridge.json' }).meta(), { code: 'BRIDGE_DOWN' });
});

test('a Burp restart (new port and token in bridge.json) needs no MCP restart', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'bwrp-'));
  const file = join(dir, 'bridge.json');
  const first = await new FakeBridge().start();
  writeFileSync(file, JSON.stringify({ url: first.url, token: first.token }));
  const bridge = new HttpBridge({ file, timeoutMs: 2000 });
  assert.equal((await bridge.meta()).instanceId, 'aaaa0001');

  await first.stop();
  const second = await new FakeBridge().start();
  second.token = 'rotated-token';
  second.instance = 'cccc0003';
  writeFileSync(file, JSON.stringify({ url: second.url, token: second.token }));

  await assert.rejects(bridge.meta(), { code: 'BRIDGE_DOWN' }); // old port is gone; forgets the connection
  assert.equal((await bridge.meta()).instanceId, 'cccc0003'); // re-reads bridge.json
  await second.stop();
});

test('a bridge turned off in Burp is BRIDGE_DOWN with Burp\'s reason', async (t) => {
  const fake = await new FakeBridge().start();
  t.after(() => fake.stop());
  fake.enabled = false;
  const bridge = new HttpBridge({ url: fake.url, token: fake.token });
  await assert.rejects(new Store().sync(bridge), (e: Error & { code?: string }) => e.code === 'BRIDGE_DOWN' && /Bwrp MCP tab/.test(e.message));
});
