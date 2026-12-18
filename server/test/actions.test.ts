// M3 actions through the real sandbox and HttpBridge, against a fake bridge:
// send (scope + approval refusals, approval wait), Repeater, Scanner issues, WebSocket,
// Collaborator.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { HostApi, formatWarnings } from '../src/api.ts';
import { FixtureBridge, HttpBridge } from '../src/bridge.ts';
import { runScript } from '../src/sandbox.ts';
import { Store } from '../src/store.ts';
import { RemoteFake, wire, wsWire } from './fake-bridge.ts';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const OPTS = { timeoutMs: 10_000, memoryBytes: 64 * 1024 * 1024 };

type Sent = { query: Record<string, string>; raw_b64: string };
const PROXY_1 = wire('p:1', 1, 'proxy', true, 'app.example.com', 'POST /api/profile HTTP/1.1\r\nHost: app.example.com\r\nX-Odd:   spaced  \r\n\r\n{"name":"é"}');

async function setup(t: TestContext, patch: Record<string, unknown> = {}) {
  const fake = await RemoteFake.start();
  t.after(() => fake.stop());
  await fake.set({ proxy: [PROXY_1], ...patch });
  const bridge = new HttpBridge({ url: fake.url, token: fake.token, timeoutMs: 10_000 });
  const store = new Store();
  await store.sync(bridge);
  const host = new HostApi(store, () => bridge);
  const run = async (code: string, opts = OPTS) => {
    await store.sync(bridge);
    return runScript(code, host, opts);
  };
  return { fake, store, run };
}

test('send delivers the exact bytes, returns the recorded item and stores it', async (t) => {
  const { fake, run } = await setup(t);
  const raw = 'PUT /api/x HTTP/1.1\r\nHost: app.example.com\r\nX-Odd:   spaced  \r\n\r\n{"emoji":"ü✓"}';
  const r = await run(`const i = burp.send({ raw: ${JSON.stringify(raw)}, host: 'app.example.com', http2: false }); return [i.source, i.status, i.id];`);
  assert.equal(r.ok, true, JSON.stringify(r.error));
  const [source, status, id] = r.result as [string, number, string];
  assert.deepEqual([source, status], ['bwrp', 200]);
  const sent = await fake.get<Sent[]>('sent');
  assert.ok(Buffer.from(sent[0].raw_b64, 'base64').equals(Buffer.from(raw, 'utf8')));
  assert.equal(sent[0].query.mode, 'h1');
  assert.equal(sent[0].query.port, '443');
  const q = await run(`return burp.query({ source: ['bwrp'] }).items.map(i => i.id);`);
  assert.deepEqual(q.result, [id]);
});

test('send warns about format slips in raw input but still sends the bytes as given', async (t) => {
  const { fake, run } = await setup(t);
  const bad = 'POST /api/x HTTP/1.1\nHost: app.example.com\nContent-Length: 5\n\n{"a":"ü"}';
  const good = 'POST /api/x HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 10\r\n\r\n{"a":"ü"}';
  const r = await run(`const h = { host: 'app.example.com' };
    return [burp.send({ raw: ${JSON.stringify(bad)}, ...h }).warnings, 'warnings' in burp.send({ raw: ${JSON.stringify(good)}, ...h })];`);
  assert.equal(r.ok, true, JSON.stringify(r.error));
  const [warnings, goodHasKey] = r.result as [string[], boolean];
  assert.equal(warnings.length, 2);
  assert.match(warnings[0], /4 bare LF/);
  assert.match(warnings[1], /Content-Length is "5" but the body is 10 bytes/);
  assert.equal(goodHasKey, false);
  const sent = await fake.get<Sent[]>('sent');
  assert.ok(Buffer.from(sent[0].raw_b64, 'base64').equals(Buffer.from(bad, 'utf8')));
});

test('formatWarnings: blank line, body framing, chunked and duplicate Content-Length', () => {
  const w = (s: string) => formatWarnings(Buffer.from(s, 'utf8'));
  assert.deepEqual(w('GET / HTTP/1.1\r\nHost: a\r\n\r\n'), []);
  assert.match(w('GET / HTTP/1.1\r\nHost: a\r\n').join(), /no blank line/);
  assert.match(w('POST / HTTP/1.1\r\nHost: a\r\n\r\nx=1').join(), /no Content-Length/);
  assert.deepEqual(w('POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nx=1\r\n0\r\n\r\n'), []);
  assert.match(w('POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\ncontent-length: 3\r\n\r\nx=1').join(), /2 Content-Length headers/);
  assert.deepEqual(w('POST / HTTP/1.1\r\nHost: a\r\nContent-Length:  3 \r\n\r\nx=1'), []);
});

test('send({ from }) replays the original request unchanged', async (t) => {
  const { fake, run } = await setup(t);
  const r = await run(`return burp.send({ from: 'p:1' }).method;`);
  assert.equal(r.result, 'POST');
  const original = Buffer.from(PROXY_1.req_b64!, 'base64');
  const sent = await fake.get<Sent[]>('sent');
  assert.ok(Buffer.from(sent[0].raw_b64, 'base64').equals(original));
  assert.equal(sent[0].query.host, 'app.example.com');
  assert.equal(sent[0].query.mode, 'auto');
});

test('rawRequest gives editable text that re-encodes to the same bytes', async (t) => {
  const { run } = await setup(t);
  const original = Buffer.from(PROXY_1.req_b64!, 'base64');
  const r = await run(`const t = burp.rawRequest('p:1'); return [t.encoding, t.len, t.text];`);
  const [encoding, len, text] = r.result as [string, number, string];
  assert.equal(encoding, 'utf8');
  assert.equal(len, original.length);
  assert.ok(Buffer.from(text, 'utf8').equals(original));
  // Bytes that are not valid UTF-8 come back as base64, never as lossy text.
  const { run: run2 } = await setup(t, { proxy: [wire('p:1', 1, 'proxy', true, 'app.example.com', 'POST / HTTP/1.1\r\n\r\n\xff\xfe', 'latin1')] });
  const b = await run2(`const t = burp.rawRequest('p:1'); return [t.encoding, t.text];`);
  assert.deepEqual(b.result, ['base64', Buffer.from('POST / HTTP/1.1\r\n\r\n\xff\xfe', 'latin1').toString('base64')]);
});

test('scope and approval refusals throw their code and store nothing', async (t) => {
  for (const code of ['OUT_OF_SCOPE', 'DENIED', 'APPROVAL_TIMEOUT', 'NO_UI']) {
    const { run } = await setup(t, { sendDecision: code });
    const r = await run(`burp.send({ from: 'p:1' })`);
    assert.equal(r.ok, false);
    assert.equal(r.error?.code, code);
    const q = await run(`return burp.query({ source: ['bwrp'] }).total`);
    assert.equal(q.result, 0);
  }
});

test('time waiting for approval does not count against the script budget', async (t) => {
  const { run } = await setup(t, { approvalDelayMs: 1_500 });
  const r = await run(`const i = burp.send({ from: 'p:1' }); let n = 0; for (let k = 0; k < 1e5; k++) n += k; return i.status;`, { ...OPTS, timeoutMs: 800 });
  assert.equal(r.ok, true, JSON.stringify(r.error));
  assert.equal(r.result, 200);
});

test('repeater opens a named tab and sends nothing', async (t) => {
  const { fake, run } = await setup(t);
  const r = await run(`return burp.repeater({ from: 'p:1', name: 'idor-check' });`);
  assert.deepEqual(r.result, { ok: true, name: 'idor-check' });
  assert.equal((await fake.get<Sent[]>('repeaterTabs'))[0].query.name, 'idor-check');
  assert.equal((await fake.get<Sent[]>('sent')).length, 0);
});

test('issues come with evidence ids that get() and send({ from }) accept; evidence stays out of history queries', async (t) => {
  const evidence = wire('i:k1.0', 0, 'issue', true, 'app.example.com', 'GET /search?q=%3Cscript%3E HTTP/1.1\r\nHost: app.example.com\r\n\r\n');
  const { fake, run } = await setup(t, {
    issueList: [
      { key: 'k1', name: 'Cross-site scripting (reflected)', severity: 'high', confidence: 'firm', base_url: 'https://app.example.com/search', host: 'app.example.com', port: 443, secure: true, detail: 'The value of q is copied into the HTML.', remediation: null, background: null, type_index: 2097920, evidence: [{ id: 'i:k1.0', req_len: 60, resp_len: 20 }], collaborator_interactions: 0 },
      { key: 'k2', name: 'Cookie without HttpOnly flag set', severity: 'low', confidence: 'certain', base_url: 'https://app.example.com/', host: 'app.example.com', port: 443, secure: true, detail: null, remediation: null, background: null, type_index: 5244416, evidence: [], collaborator_interactions: 0 },
    ],
    evidence: [['i:k1.0', evidence]],
  });
  const r = await run(`
    const high = burp.issues({ severity: ['high'] });
    const ev = burp.get(high[0].evidence[0]);
    return { n: burp.issues().length, names: high.map(i => i.name), path: ev.path, source: ev.source,
             inHistory: burp.query({}).items.some(i => i.id === 'i:k1.0'),
             asIssue: burp.query({ source: ['issue'] }).items.map(i => i.id),
             replay: burp.send({ from: 'i:k1.0' }).path };`);
  assert.equal(r.ok, true, JSON.stringify(r.error));
  assert.deepEqual(r.result, { n: 2, names: ['Cross-site scripting (reflected)'], path: '/search?q=%3Cscript%3E', source: 'issue', inHistory: false, asIssue: ['i:k1.0'], replay: '/search?q=%3Cscript%3E' });
  assert.equal((await fake.get<Sent[]>('sent')).length, 1);
});

test('websocket messages sync, filter and match; deferred payloads are skipped unless deep', async (t) => {
  const big = 'x'.repeat(2_000) + 'SECRET' + 'y'.repeat(100);
  const { run } = await setup(t, {
    wsMessages: [wsWire(1, '{"op":"hello"}'), wsWire(2, '{"op":"token","v":"SECRET"}', 1 << 20, 'server_to_client'), wsWire(3, big, 1_000)],
    wsPayloads: [['w:3', Buffer.from(big).toString('base64')]],
  });
  const r = await run(`
    const all = burp.ws();
    const shallow = burp.ws({ match: { re: 'SECRET' } });
    const deep = burp.ws({ match: { re: 'SECRET' } }, { deep: true });
    const tail = burp.wsGet('w:3', { offset: 2000, length: 6 });
    return { total: all.total, fromServer: burp.ws({ direction: 'server_to_client' }).messages.map(m => m.id),
             shallow: [shallow.messages.map(m => m.id), shallow.skippedIds], deep: [deep.messages.map(m => m.id), deep.skipped],
             tail: [tail.payload.text, tail.payload.len, tail.payload.deferred] };`);
  assert.equal(r.ok, true, JSON.stringify(r.error));
  assert.deepEqual(r.result, {
    total: 3,
    fromServer: ['w:2'],
    shallow: [['w:2'], ['w:3']],
    deep: [['w:2', 'w:3'], 0],
    tail: ['SECRET', 2106, true],
  });
});

test('collaborator interactions are stored, so a second poll still returns them', async (t) => {
  const { fake, run } = await setup(t);
  const p = await run(`return burp.collaborator.payload('probe1');`);
  assert.deepEqual(p.result, { payload: 'abc123.oastify.com', id: 'abc123', server: 'oastify.com', custom_data: 'probe1' });
  const bad = await run(`burp.collaborator.payload('probe-1')`);
  assert.equal(bad.error?.code, 'BAD_ARGUMENT');
  await fake.set({ interactionQueue: [
    { id: 'abc123', type: 'dns', time: '2026-12-15T10:00:01Z', client_ip: '198.51.100.7', client_port: 53, custom_data: 'probe-1', dns: { query_type: 'A', query_b64: Buffer.from('abc123.oastify.com').toString('base64') }, http: null, smtp: null },
    { id: 'abc123', type: 'http', time: '2026-12-15T10:00:02Z', client_ip: '198.51.100.7', client_port: 40000, custom_data: 'probe-1', dns: null, http: { protocol: 'HTTPS', request_b64: Buffer.from('GET /x HTTP/1.1\r\n\r\n').toString('base64'), response_b64: null }, smtp: null },
  ] });
  const first = await run(`return burp.collaborator.interactions('abc123').map(i => i.type + ':' + (i.dns ? i.dns.query.text : i.http.request.text.split(' ')[1]));`);
  assert.deepEqual(first.result, ['dns:abc123.oastify.com', 'http:/x']);
  const second = await run(`return burp.collaborator.interactions('abc123').length;`);
  assert.equal(second.result, 2); // Burp handed them out once; the store kept them
});

test('an empty interaction list is refused when Burp cannot reach the polling server', async (t) => {
  const { fake, run } = await setup(t, { pollingResolves: false });
  const r = await run(`return burp.collaborator.interactions('abc123');`);
  assert.equal(r.error?.code, 'COLLABORATOR_UNREACHABLE');
  assert.match(r.error!.message, /polling\.oastify\.com/);
  const h = await run(`return burp.collaborator.health().polling_resolves;`);
  assert.equal(h.result, false);
  // Interactions that did arrive are still returned: they are real evidence.
  await fake.set({ interactionQueue: [{ id: 'abc123', type: 'dns', time: '2026-12-15T10:00:01Z', client_ip: '198.51.100.7', client_port: 53, custom_data: null, dns: { query_type: 'A', query_b64: Buffer.from('abc123.oastify.com').toString('base64') }, http: null, smtp: null }] });
  const ok = await run(`return burp.collaborator.interactions('abc123').length;`);
  assert.equal(ok.result, 1);
  // When polling works, an empty list is an honest empty list.
  await fake.set({ pollingResolves: true });
  const empty = await run(`return burp.collaborator.interactions('zzz999');`);
  assert.deepEqual(empty.result, []);
});

test('the fixture bridge refuses actions with NOT_AVAILABLE', async () => {
  const fixture = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures', 'history.ndjson');
  const bridge = new FixtureBridge(fixture);
  const store = new Store();
  await store.sync(bridge);
  const host = new HostApi(store, () => bridge);
  for (const code of [`burp.send({ from: 'p:23' })`, `burp.collaborator.payload()`]) {
    const r = await runScript(code, host, OPTS);
    assert.equal(r.error?.code, 'NOT_AVAILABLE', code);
  }
});
