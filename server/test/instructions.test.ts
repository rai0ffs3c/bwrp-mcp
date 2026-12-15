// Every MCP client receives the core rules in the initialize response, with nothing to install.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { FixtureBridge } from '../src/bridge.ts';
import { INSTRUCTIONS, createServer } from '../src/main.ts';

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(here, '..', '..', 'fixtures', 'history.ndjson');

test('initialize carries the core rules and the package version', async () => {
  const server = createServer({ bridge: () => new FixtureBridge(FIXTURE), root: null });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  const client = new Client({ name: 't', version: '0' });
  await client.connect(b);
  const text = client.getInstructions()!;
  assert.equal(text, INSTRUCTIONS);
  const rules = text.split('\n').filter((l) => /^\d+\. /.test(l));
  assert.ok(rules.length >= 8 && rules.length <= 12, `${rules.length} rules`);
  assert.ok(text.length < 2000, `${text.length} chars: keep it short, burp_api has the rest`);
  for (const must of ['burp_api', 'assertAbsent', 'len', 'slice', 'OUT_OF_SCOPE', 'hostSuffix', 'run_id', 'untrusted']) {
    assert.ok(text.includes(must), `mentions ${must}`);
  }
  const pkg = JSON.parse(readFileSync(join(here, '..', 'package.json'), 'utf8'));
  assert.equal(client.getServerVersion()!.version, pkg.version);
  await client.close();
  await server.runtime.close();
});

test('every SKILL.md recipe runs against the fixture without an error', async () => {
  const { HostApi } = await import('../src/api.ts');
  const { Store } = await import('../src/store.ts');
  const { runScript } = await import('../src/sandbox.ts');
  const skill = readFileSync(join(here, '..', '..', 'skills', 'bwrp-mcp', 'SKILL.md'), 'utf8');
  assert.match(skill, /^---\nname: bwrp-mcp\ndescription: .+\n---\n/);
  const blocks = [...skill.matchAll(/```js\n([\s\S]*?)```/g)].map((m) => m[1]);
  const runnable = blocks.filter((b) => !b.startsWith('// needs live Burp'));
  assert.ok(runnable.length >= 6, `${runnable.length} runnable recipes`);
  const bridge = new FixtureBridge(FIXTURE);
  const store = new Store();
  await store.sync(bridge);
  const host = new HostApi(store, () => bridge);
  for (const code of runnable) {
    const r = await runScript(code, host, { timeoutMs: 5_000, memoryBytes: 64 * 1024 * 1024 });
    assert.equal(r.ok, true, `${code.split('\n')[0]} -> ${JSON.stringify(r.error)}`);
    assert.notEqual(r.result, undefined);
  }
});
