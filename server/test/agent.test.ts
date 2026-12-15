// Backlog: the agent's own proxy traffic is labelled by Burp and selectable with `agent`.

import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { HostApi, ApiError } from '../src/api.ts';
import { FixtureBridge } from '../src/bridge.ts';
import type { BridgeMeta, Stream, WireItem } from '../src/bridge.ts';
import { Store } from '../src/store.ts';

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures', 'history.ndjson');
const tmpRoot = () => mkdtempSync(join(tmpdir(), 'bwrp-agent-'));

/** The fixture as a bridge that labels p:1-p:6 as the agent's. */
class LabellingBridge extends FixtureBridge {
  constructor() {
    super(FIXTURE);
  }
  async meta(): Promise<BridgeMeta> {
    return { ...(await super.meta()), agentPorts: [8081] };
  }
  async history(stream: Stream, after: number, limit: number): Promise<WireItem[]> {
    return (await super.history(stream, after, limit)).map((w) => {
      const n = Number(w.id.slice(2));
      if (w.id.startsWith('p:') && n >= 1 && n <= 6) return { ...w, agent: 'agent' };
      return w;
    });
  }
}

async function api(root = tmpRoot()) {
  const store = new Store({ root });
  await store.sync(new LabellingBridge());
  return { store, api: new HostApi(store) };
}

test('the agent filter selects the agent or everyone else', async () => {
  const { store, api: h } = await api();
  const ids = (f: object) => h.query(f, { limit: 1000 }).items.map((i: { id: string }) => i.id);
  assert.deepEqual(ids({ agent: true }), ['p:1', 'p:2', 'p:3', 'p:4', 'p:5', 'p:6']);
  const human = ids({ agent: false });
  assert.equal(human.length, store.size - 6);
  assert.ok(!human.includes('p:1'));
  assert.equal(h.query({ agent: true }, { limit: 1 }).items[0].agent, true);
  assert.equal(h.query({ agent: false }, { limit: 1 }).items[0].agent, false);
  // Content scans honour it too.
  const absent = h.assertAbsent('no-such-needle-anywhere', { agent: false }, { in: ['url'] });
  assert.equal(absent.absent, true);
  assert.throws(() => h.query({ agent: 1 }, {}), (e: ApiError) => e.code === 'BAD_FILTER');
  assert.throws(() => h.query({ agent: 'login-flow' }, {}), (e: ApiError) => e.code === 'BAD_FILTER');
  store.close();
});

test('labels survive a reopen of the store', async () => {
  const root = tmpRoot();
  (await api(root)).store.close();
  const again = new Store({ root });
  assert.equal(await again.sync(new LabellingBridge()), 0); // opens the project's database; nothing new
  assert.equal(again.get('p:6')!.agent, 'agent');
  assert.equal(again.get('p:7')!.agent, null);
  again.close();
});

test('a schema v3 database gains the agent column; the agent\'s own sends are labelled', async () => {
  const root = tmpRoot();
  const { store } = await api(root);
  const path = store.dbPath!;
  store.close();
  const db = new DatabaseSync(path);
  db.exec(`UPDATE items SET source = 'bwrp' WHERE id = 'x:1'; ALTER TABLE items DROP COLUMN agent;
    UPDATE meta SET value = '3' WHERE key = 'schema_version';`);
  db.close();
  const reopened = new Store({ root });
  assert.equal(await reopened.sync(new LabellingBridge()), 0);
  assert.equal(reopened.get('x:1')!.agent, 'agent');
  assert.equal(reopened.get('p:6')!.agent, null); // labels from before v4 are not known
  reopened.close();
  const check = new DatabaseSync(path);
  assert.equal(check.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get()!.value, '4');
  check.close();
});
