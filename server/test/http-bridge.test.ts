// HttpBridge + Store.sync against a fake bridge that speaks the extension's wire protocol
// (extension/src/main/kotlin/bwrp/bridge/BridgeServer.kt).

import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { HttpBridge } from '../src/bridge.ts';
import type { WireItem } from '../src/bridge.ts';
import { Store } from '../src/store.ts';


function wire(id: string, cursor: number, source: string, complete = true): WireItem {
  const req = Buffer.from(`GET /${id} HTTP/1.1\r\nHost: app.example.com\r\n\r\n`);
  const resp = Buffer.from('HTTP/1.1 200 OK\r\n\r\nok');
  return {
    id,
    cursor,
    source,
    time: new Date().toISOString(),
    host: 'app.example.com',
    port: 443,
    secure: true,
    method: 'GET',
    path: `/${id}`,
    status: complete ? 200 : null,
    mime: complete ? 'HTML' : null,
    edited: false,
    complete,
    req_len: req.length,
    req_body_offset: req.length,
    req_deferred: false,
    req_b64: req.toString('base64'),
    req_head_b64: null,
    resp_len: complete ? resp.length : null,
    resp_body_offset: complete ? 19 : null,
    resp_deferred: false,
    resp_b64: complete ? resp.toString('base64') : null,
    resp_head_b64: null,
    notes: null,
  };
}

class FakeBridge {
  token = 'secret-token';
  instance = 'aaaa0001';
  proxy: WireItem[] = [];
  log: WireItem[] = [];
  requests: string[] = [];
  private server: Server | null = null;
  port = 0;

  async start(port = 0) {
    this.server = createServer((req, res) => {
      this.requests.push(req.url ?? '');
      if (req.headers.authorization !== `Bearer ${this.token}`) {
        res.writeHead(401).end('{"ok":false,"code":"UNAUTHORIZED"}');
        return;
      }
      const u = new URL(req.url ?? '/', 'http://x');
      if (u.pathname === '/v1/meta') {
        res.end(JSON.stringify({ kind: 'burp', instance_id: this.instance, project_id: 'proj', project_name: 'test', burp_version: 'fake', proxy_max_id: this.proxy.length, log_max_seq: this.log.length, log_dropped: 0 }));
      } else if (u.pathname === '/v1/history') {
        const after = Number(u.searchParams.get('after'));
        const limit = Number(u.searchParams.get('limit'));
        const src = u.searchParams.get('stream') === 'proxy' ? this.proxy : this.log;
        res.setHeader('Content-Type', 'application/x-ndjson');
        res.end(src.filter((i) => i.cursor > after).slice(0, limit).map((i) => JSON.stringify(i) + '\n').join(''));
      } else if (u.pathname.startsWith('/v1/items/')) {
        const id = decodeURIComponent(u.pathname.slice('/v1/items/'.length));
        const item = [...this.proxy, ...this.log].find((i) => i.id === id);
        if (item) res.end(JSON.stringify(item));
        else res.writeHead(404).end('{"ok":false,"code":"NOT_FOUND"}');
      } else res.writeHead(404).end();
    });
    await new Promise<void>((r) => this.server!.listen(port, '127.0.0.1', r));
    this.port = (this.server!.address() as { port: number }).port;
    return this;
  }

  get url() {
    return `http://127.0.0.1:${this.port}`;
  }

  async stop() {
    this.server?.closeAllConnections();
    await new Promise((r) => (this.server?.listening ? this.server.close(r) : r(undefined)));
  }
}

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
  assert.equal(store.get('p:2')!.resp!.body.toString(), 'ok');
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
