// M2: the SQLite evidence store survives restarts, keeps projects apart, and logs runs.

import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { FixtureBridge } from '../src/bridge.ts';
import type { Bridge, BridgeMeta, Part, SendInput, Stream, WireItem } from '../src/bridge.ts';
import { createServer } from '../src/main.ts';
import { Store, projectKey } from '../src/store.ts';

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures', 'history.ndjson');
const tmpRoot = () => mkdtempSync(join(tmpdir(), 'bwrp-store-'));

/** Wraps a bridge to record history calls and override the project id. */
class Spy implements Bridge {
  calls: string[] = [];
  private readonly inner: Bridge;
  projectId: string;
  constructor(inner: Bridge, projectId = 'proj-a') {
    this.inner = inner;
    this.projectId = projectId;
  }
  async meta(): Promise<BridgeMeta> {
    return { ...(await this.inner.meta()), projectId: this.projectId };
  }
  async history(stream: Stream, after: number, limit: number): Promise<WireItem[]> {
    this.calls.push(`${stream}>${after}`);
    return this.inner.history(stream, after, limit);
  }
  item(id: string) {
    return this.inner.item(id);
  }
  raw(id: string, part: Part, offset: number, length: number) {
    return this.inner.raw(id, part, offset, length);
  }
  ws(after: number, limit: number) {
    return this.inner.ws(after, limit);
  }
  itemSync(id: string) {
    return this.inner.itemSync(id);
  }
  wsRaw(id: string, offset: number, length: number) {
    return this.inner.wsRaw(id, offset, length);
  }
  send(req: SendInput) {
    return this.inner.send(req);
  }
  repeater(req: SendInput, name: string) {
    return this.inner.repeater(req, name);
  }
  issues() {
    return this.inner.issues();
  }
  collaboratorPayload(customData?: string) {
    return this.inner.collaboratorPayload(customData);
  }
  collaboratorInteractions(payloadId?: string) {
    return this.inner.collaboratorInteractions(payloadId);
  }
  collaboratorHealth() {
    return this.inner.collaboratorHealth();
  }
  config(kind: 'project' | 'user', paths: string[]) {
    return this.inner.config(kind, paths);
  }
  configSet(kind: 'project' | 'user', json: string) {
    this.inner.configSet(kind, json);
  }
  scopeCheck(urls: string[]) {
    return this.inner.scopeCheck(urls);
  }
  scopeChange(op: 'include' | 'exclude', url: string) {
    return this.inner.scopeChange(op, url);
  }
}

test('a reopened store has every item and byte, and syncs only what is new', async () => {
  const root = tmpRoot();
  const first = new Store({ root });
  assert.equal(await first.sync(new Spy(new FixtureBridge(FIXTURE))), 37);
  const before = first.get('p:23')!;
  const reqBody = Buffer.from(before.req.body!);
  const respHead = Buffer.from(before.resp!.head);
  const reqHeaders = before.req.headers;
  const beforeTime = before.time;
  first.close();

  const spy = new Spy(new FixtureBridge(FIXTURE));
  const second = new Store({ root });
  assert.equal(await second.sync(spy), 0);
  assert.deepEqual(spy.calls, ['proxy>36', 'log>1']); // resumed from the saved cursors
  assert.equal(second.size, 37);
  const after = second.get('p:23')!;
  assert.ok(after.req.body!.equals(reqBody));
  assert.ok(after.resp!.head.equals(respHead));
  assert.deepEqual(after.req.headers, reqHeaders);
  assert.equal(after.time, beforeTime);
  assert.equal(second.all().length, first.all().length);
  assert.deepEqual(second.all().map((i) => i.id), first.all().map((i) => i.id)); // ids are metadata, still in memory
  second.close();
});

test('a schema v2 database (WITHOUT ROWID blobs) migrates to v3 with every byte', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const root = tmpRoot();
  const store = new Store({ root });
  await store.sync(new Spy(new FixtureBridge(FIXTURE)));
  const original = Buffer.from(store.get('p:23')!.req.body!);
  const originalHead = Buffer.from(store.get('p:13')!.resp!.head);
  store.recordRun({ code: 'return 1', ok: true, stdout: 'kept', result: 1, stats: {} });
  const path = store.dbPath!;
  store.close();
  // Rewrite it into the v2 layout.
  const db = new DatabaseSync(path);
  db.exec(`CREATE TABLE blobs (item_id TEXT NOT NULL, part TEXT NOT NULL, head BLOB NOT NULL, body BLOB, PRIMARY KEY (item_id, part)) WITHOUT ROWID;
    INSERT INTO blobs SELECT i.id, CASE m.key % 2 WHEN 0 THEN 'req' ELSE 'resp' END, m.head, m.body FROM msgs m JOIN items i ON i.seq = m.key / 2;
    DROP TABLE msgs; UPDATE meta SET value = '2' WHERE key = 'schema_version';`);
  db.close();
  const reopened = new Store({ root });
  assert.equal(await reopened.sync(new Spy(new FixtureBridge(FIXTURE))), 0);
  assert.ok(reopened.get('p:23')!.req.body!.equals(original));
  assert.ok(reopened.get('p:13')!.resp!.head.equals(originalHead));
  assert.equal(reopened.run(1)!.stdout, 'kept');
  reopened.close();
  const { statSync: st } = await import('node:fs');
  assert.equal(st(`${path}.v2.bak`).mode & 0o777, 0o600); // the old layout is kept as a backup
  const backup = new DatabaseSync(`${path}.v2.bak`);
  assert.equal(backup.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get()!.value, '2');
  backup.close();
  const check = new DatabaseSync(path);
  assert.equal(check.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get()!.value, '4');
  assert.equal(check.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'blobs'").get()!.n, 0);
  check.close();
});

test('the database is private and in WAL mode', async () => {
  const root = tmpRoot();
  const store = new Store({ root });
  await store.sync(new Spy(new FixtureBridge(FIXTURE)));
  const dir = join(root, 'projects', projectKey('proj-a'));
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  assert.equal(statSync(join(dir, 'evidence.db')).mode & 0o777, 0o600);
  assert.ok(existsSync(join(dir, 'evidence.db-wal')));
  store.close();
});

test('each Burp project gets its own database', async () => {
  const root = tmpRoot();
  const store = new Store({ root });
  const spy = new Spy(new FixtureBridge(FIXTURE), 'proj-a');
  await store.sync(spy);
  store.recordRun({ code: 'return 1', ok: true, stdout: '', result: 1, stats: {} });
  spy.projectId = 'proj-b';
  assert.equal(await store.sync(spy), 37); // empty store for B, filled from scratch
  assert.equal(store.run(1), null); // A's run log is not visible from B
  spy.projectId = 'proj-a';
  assert.equal(await store.sync(spy), 0); // back to A: nothing new
  assert.equal(store.run(1)!.code, 'return 1');
  assert.deepEqual(readdirSync(join(root, 'projects')).sort(), [projectKey('proj-a'), projectKey('proj-b')].sort());
  store.close();
});

test('two bwrp processes can share one project database', async () => {
  const root = tmpRoot();
  const a = new Store({ root });
  const b = new Store({ root });
  // Both sync at once: their writes interleave in one WAL database.
  await Promise.all([a.sync(new Spy(new FixtureBridge(FIXTURE))), b.sync(new Spy(new FixtureBridge(FIXTURE)))]);
  assert.equal(a.size, 37);
  assert.equal(b.size, 37);
  assert.deepEqual(b.all().map((i) => [i.seq, i.id]), a.all().map((i) => [i.seq, i.id])); // one row per item, same order
  // A third process opening later sees exactly those rows.
  const c = new Store({ root });
  await c.sync(new Spy(new FixtureBridge(FIXTURE)));
  assert.deepEqual(c.all().map((i) => i.id), a.all().map((i) => i.id));
  c.close();
  a.close();
  b.close();
});

test('project keys are file-safe and do not collide', () => {
  assert.match(projectKey('../../etc/passwd'), /^[A-Za-z0-9_-]+$/);
  assert.notEqual(projectKey('a/b'), projectKey('a_b'));
});

test('execute replies carry a run_id that burp.run reads back, across restarts', async () => {
  const root = tmpRoot();
  const connect = async () => {
    const server = createServer({ bridge: () => new Spy(new FixtureBridge(FIXTURE)), root });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await server.connect(st);
    const client = new Client({ name: 't', version: '0' });
    await client.connect(ct);
    const exec = async (code: string) => {
      const r = (await client.callTool({ name: 'execute', arguments: { code } })) as { content: { text: string }[] };
      return JSON.parse(r.content.at(-1)!.text);
    };
    return { client, exec };
  };
  const s1 = await connect();
  const r1 = await s1.exec(`print('canary check'); return burp.assertAbsent('bwrp-canary-7f3a', {}, { in: ['req.body'] }).absent;`);
  assert.equal(r1.result, false);
  assert.equal(typeof r1.run_id, 'number');
  await s1.client.close();

  const s2 = await connect(); // a new MCP session: same project database
  const r2 = await s2.exec(`const r = burp.run(${r1.run_id}); return [r.ok, r.stdout, r.result, r.code.includes('assertAbsent')];`);
  assert.deepEqual(r2.result, [true, 'canary check\n', false, true]);
  const missing = await s2.exec(`return burp.run(99999)`);
  assert.equal(missing.error.code, 'NOT_FOUND');
  await s2.client.close();
});
