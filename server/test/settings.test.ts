// Target scope and Burp settings through the real sandbox and HttpBridge, against a fake bridge:
// reading the scope, the inScope filter, approved changes, refusals and secret redaction.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { HostApi, redactSecrets } from '../src/api.ts';
import { FixtureBridge, HttpBridge } from '../src/bridge.ts';
import { runScript } from '../src/sandbox.ts';
import { Store } from '../src/store.ts';
import { RemoteFake, wire } from './fake-bridge.ts';

const OPTS = { timeoutMs: 10_000, memoryBytes: 64 * 1024 * 1024 };
const HISTORY = [
  wire('p:1', 1, 'proxy', true, 'app.example.com', 'GET /api/me HTTP/1.1\r\nHost: app.example.com\r\n\r\n'),
  wire('p:2', 2, 'proxy', true, 'cdn.example.net', 'GET /lib.js HTTP/1.1\r\nHost: cdn.example.net\r\n\r\n'),
  wire('p:3', 3, 'proxy', true, 'app.example.com', 'GET /admin/users HTTP/1.1\r\nHost: app.example.com\r\n\r\n'),
];

async function setup(t: TestContext, patch: Record<string, unknown> = {}) {
  const fake = await RemoteFake.start();
  t.after(() => fake.stop());
  await fake.set({ proxy: HISTORY, ...patch });
  const bridge = new HttpBridge({ url: fake.url, token: fake.token, timeoutMs: 10_000 });
  const store = new Store();
  await store.sync(bridge);
  const host = new HostApi(store, () => bridge);
  const run = (code: string, opts = OPTS) => runScript(code, host, opts);
  return { fake, run };
}

test('scope rules, check and the inScope filter use Burp’s own answers', async (t) => {
  const { run } = await setup(t, { scopeExclude: ['https://app.example.com/admin'] });
  const r = await run(`
    return { rules: burp.scope.rules(),
             one: burp.scope.check('https://app.example.com/x'),
             many: burp.scope.check(['https://cdn.example.net/', 'https://app.example.com/admin/1']),
             inScope: burp.query({ inScope: true }).items.map(i => i.id),
             outOfScope: burp.query({ inScope: false }).items.map(i => i.id),
             grep: burp.grep({ inScope: true }, 'GET', { in: ['url', 'req.headers'] }).hits.map(h => h.id) };`);
  assert.equal(r.ok, true, JSON.stringify(r.error));
  assert.deepEqual(r.result, {
    rules: { advanced: false, include: [{ enabled: true, prefix: 'https://app.example.com/' }], exclude: [{ enabled: true, prefix: 'https://app.example.com/admin' }] },
    one: true,
    many: [false, false],
    inScope: ['p:1'],
    outOfScope: ['p:2', 'p:3'],
    grep: ['p:1'],
  });
  const bad = await run(`burp.query({ inScope: 'yes' })`);
  assert.equal(bad.error?.code, 'BAD_FILTER');
  const badUrl = await run(`burp.scope.check('javascript:alert(1)')`);
  assert.equal(badUrl.error?.code, 'BAD_ARGUMENT');
});

test('scope.include changes the scope after approval and the next filter sees it', async (t) => {
  const { fake, run } = await setup(t);
  const r = await run(`
    const before = burp.query({ inScope: true }).total;
    const res = burp.scope.include('https://cdn.example.net/');
    return { before, res, after: burp.query({ inScope: true }).total };`);
  assert.equal(r.ok, true, JSON.stringify(r.error));
  assert.deepEqual(r.result, { before: 2, res: { ok: true, inScope: true }, after: 3 });
  assert.equal((await fake.get<unknown[]>('changes')).length, 1);
});

test('refused changes throw their code and change nothing', async (t) => {
  for (const code of ['DENIED', 'APPROVAL_TIMEOUT', 'NO_UI', 'FORBIDDEN_SETTING']) {
    const { fake, run } = await setup(t, { changeDecision: code });
    const a = await run(`burp.scope.include('https://cdn.example.net/')`);
    assert.equal(a.error?.code, code);
    const b = await run(`burp.config.set({ proxy: { intercept_client_requests: { do_intercept: false } } })`);
    assert.equal(b.error?.code, code);
    assert.equal((await fake.get<unknown[]>('changes')).length, 0);
  }
});

test('config.get redacts secrets; config.set merges, re-reads what it touched and refuses the placeholder', async (t) => {
  const { fake, run } = await setup(t);
  const got = await run(`return burp.config.get('proxy.upstream', { user: true });`);
  assert.equal(got.ok, true, JSON.stringify(got.error));
  const server = (got.result as { proxy: { upstream: { servers: Record<string, unknown>[] } } }).proxy.upstream.servers[0];
  assert.equal(server.password, '<redacted>');
  assert.equal(server.username, 'me');
  assert.ok(!JSON.stringify(got.result).includes('hunter2'));

  const roundTrip = await run(`const c = burp.config.get('proxy.upstream', { user: true }); return burp.config.set(c, { user: true });`);
  assert.equal(roundTrip.error?.code, 'BAD_ARGUMENT');
  assert.match(roundTrip.error!.message, /redacted/);

  const set = await run(`return burp.config.set({ proxy: { request_listeners: [{ listen_mode: 'loopback_only', listener_port: 8081, running: true }] } });`);
  assert.equal(set.ok, true, JSON.stringify(set.error));
  assert.deepEqual(set.result, { applied: true, now: { proxy: { request_listeners: [{ listen_mode: 'loopback_only', listener_port: 8081, running: true }] } } });
  const changes = await fake.get<{ kind: string; body: string }[]>('changes');
  assert.equal(changes[0].kind, 'project');
  assert.match(changes[0].body, /\n {2}"proxy"/); // pretty-printed for the approval dialog

  for (const code of [`burp.config.set({})`, `burp.config.set([1])`, `burp.config.get('target..scope')`, `burp.config.get('x', { team: true })`]) {
    assert.equal((await run(code)).error?.code, 'BAD_ARGUMENT', code);
  }
});

test('waiting for a human to approve a change does not count against the script budget', async (t) => {
  const { run } = await setup(t, { approvalDelayMs: 1_500 });
  const r = await run(`const x = burp.scope.include('https://cdn.example.net/'); return x.inScope;`, { ...OPTS, timeoutMs: 800 });
  assert.equal(r.ok, true, JSON.stringify(r.error));
  assert.equal(r.result, true);
});

test('redactSecrets hides secret-looking keys at any depth and keeps everything else', () => {
  const v = { a: { password: 'x', api_key: 'k', token: 't', csrf_token_name: 'n', passphrase: 'p', client_secret: 's', list: [{ private_key: 'pk', port: 1 }] }, empty: { password: '' } };
  assert.deepEqual(redactSecrets(v), {
    a: { password: '<redacted>', api_key: '<redacted>', token: '<redacted>', csrf_token_name: 'n', passphrase: '<redacted>', client_secret: '<redacted>', list: [{ private_key: '<redacted>', port: 1 }] },
    empty: { password: '' },
  });
});

test('the fixture bridge refuses scope and settings with NOT_AVAILABLE', async () => {
  const fixture = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures', 'history.ndjson');
  const bridge = new FixtureBridge(fixture);
  const store = new Store();
  await store.sync(bridge);
  const host = new HostApi(store, () => bridge);
  for (const code of [`burp.scope.rules()`, `burp.query({ inScope: true })`, `burp.config.get('target.scope')`, `burp.scope.include('https://a.example/')`]) {
    const r = await runScript(code, host, OPTS);
    assert.equal(r.error?.code, 'NOT_AVAILABLE', code);
  }
});
