// Generates fixtures/history.ndjson: a synthetic Burp history that reproduces the
// failures observed with PortSwigger's mcp-server (see the design doc, section
// "Problems with PortSwigger mcp-server"). All hosts are example.com / .test names;
// no real engagement data is used.
//
// Run: node fixtures/generate.ts

import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const CANARY = 'bwrp-canary-7f3a';

// Deterministic PRNG so the fixture is identical on every run.
let seed = 0x5eed;
const rand = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff);
const pick = <T>(xs: T[]): T => xs[Math.floor(rand() * xs.length)];
const filler = (n: number) => {
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[Math.floor(rand() * alphabet.length)];
  return s;
};

interface WireItem {
  id: string;
  cursor: number;
  source: 'proxy' | 'repeater';
  time: string;
  host: string;
  port: number;
  secure: boolean;
  method: string;
  path: string;
  status: number | null;
  mime: string | null;
  edited: boolean;
  complete: boolean;
  req_b64: string;
  resp_b64: string | null;
  notes: string | null;
}

const items: WireItem[] = [];
let clock = Date.parse('2026-12-10T14:49:00.000Z');
let proxyId = 0;
let extId = 0;

function add(o: {
  source?: 'proxy' | 'repeater';
  host: string;
  method: string;
  path: string;
  reqHeaders: [string, string][];
  reqBody?: string;
  status?: number | null;
  respHead?: string; // raw head, so tests can control CRLF vs LF; {DATE} = response time
  respBody?: string;
  mime?: string | null;
  stepMs?: number;
}) {
  clock += o.stepMs ?? 700 + Math.floor(rand() * 2500);
  const source = o.source ?? 'proxy';
  const cursor = source === 'proxy' ? ++proxyId : ++extId;
  const id = source === 'proxy' ? `p:${cursor}` : `x:${cursor}`;
  const reqBody = o.reqBody ?? '';
  const reqHead = [`${o.method} ${o.path} HTTP/1.1`, `Host: ${o.host}`, ...o.reqHeaders.map(([k, v]) => `${k}: ${v}`)]
    .concat(reqBody ? [`Content-Length: ${Buffer.byteLength(reqBody)}`] : [])
    .join('\r\n');
  const req = `${reqHead}\r\n\r\n${reqBody}`;
  const status = o.status === undefined ? 200 : o.status;
  let resp: string | null = null;
  if (status !== null) {
    const respBody = o.respBody ?? '';
    const head =
      o.respHead ??
      [`HTTP/1.1 ${status} OK`, `Date: ${new Date(clock + 120).toUTCString()}`, `Content-Type: ${o.mime ?? 'text/html'}`, `Content-Length: ${Buffer.byteLength(respBody)}`].join('\r\n');
    const finalHead = head.replace('{DATE}', new Date(clock + 180).toUTCString());
    const sep = finalHead.includes('\r\n') ? '\r\n\r\n' : '\n\n';
    resp = `${finalHead}${sep}${respBody}`;
  }
  items.push({
    id,
    cursor,
    source,
    time: new Date(clock).toISOString(),
    host: o.host,
    port: 443,
    secure: true,
    method: o.method,
    path: o.path,
    status,
    mime: o.mime ?? null,
    edited: false,
    complete: true,
    req_b64: Buffer.from(req).toString('base64'),
    resp_b64: resp === null ? null : Buffer.from(resp).toString('base64'),
    notes: null,
  });
}

const ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const bigCookie = () =>
  Array.from({ length: 14 }, (_, i) => `c${i}=${filler(280)}`).join('; '); // ~4 KB, like the real session cookie

// Background noise: telemetry and CDN traffic.
function noise(n: number) {
  for (let i = 0; i < n; i++) {
    const host = pick(['cdn.example.com', 'telemetry.example.net', 'img.example.com', 'fonts.example.org']);
    const isTelemetry = host.startsWith('telemetry');
    add({
      host,
      method: isTelemetry ? 'POST' : 'GET',
      path: isTelemetry ? `/v1/collect?s=${filler(8)}` : `/static/${filler(10)}.${pick(['png', 'css', 'woff2'])}`,
      reqHeaders: [['User-Agent', ua], ['Accept', '*/*']],
      reqBody: isTelemetry ? JSON.stringify({ ev: filler(12), t: clock, data: filler(400) }) : '',
      status: isTelemetry ? 204 : 200,
      respBody: isTelemetry ? '' : filler(800 + Math.floor(rand() * 3000)),
      mime: isTelemetry ? null : 'application/octet-stream',
      stepMs: 150,
    });
  }
}

noise(12);

// B2: a large JS bundle that merely *mentions* GetCredentialType.
add({
  host: 'teams.example.com',
  method: 'GET',
  path: '/app/main.bundle.js',
  reqHeaders: [['User-Agent', ua], ['Accept', '*/*']],
  respBody: `/*bundle*/var a="${filler(9000)}";function c(){return fetch("https://login.example.com/common/GetCredentialType",{method:"POST"})}var b="${filler(20000)}";`,
  mime: 'application/javascript',
});

// E3: a Teams request whose URL mentions login.example.com inside scope=.
add({
  host: 'teams.example.com',
  method: 'GET',
  path: '/v1/auth/start?scope=https%3A%2F%2Flogin.example.com%2F.default&state=' + filler(16),
  reqHeaders: [['User-Agent', ua], ['Cookie', `t=${filler(64)}`]],
  status: 302,
  respHead: ['HTTP/1.1 302 Found', 'Date: {DATE}', 'Location: https://login.example.com/oauth2/authorize'].join('\r\n'),
});

// E3 also: a look-alike host that must not match hostSuffix "login.example.com".
add({
  host: 'login.example.com.evil.test',
  method: 'GET',
  path: '/',
  reqHeaders: [['User-Agent', ua]],
  respBody: '<html>phish</html>',
});

// The real auth request.
add({
  host: 'login.example.com',
  method: 'POST',
  path: '/common/GetCredentialType',
  reqHeaders: [['User-Agent', ua], ['Content-Type', 'application/json'], ['Cookie', bigCookie()]],
  reqBody: JSON.stringify({ username: 'tester@example.com', isOtherIdpSupported: true }),
  respBody: JSON.stringify({ IfExistsResult: 0, Credentials: { PrefCredential: 1 } }),
  mime: 'application/json',
});

noise(6);

// A2/E2: state-changing requests with a ~4 KB Cookie; the canary sits AFTER the cookie,
// in a later header and in the body. B6: the response head uses bare LF.
for (const action of ['DisableTfa', 'DeleteProof']) {
  for (let i = 0; i < 3; i++) {
    add({
      host: 'account.example.com',
      method: 'POST',
      path: `/proofs/${action}`,
      reqHeaders: [
        ['User-Agent', ua],
        ['Content-Type', 'application/json'],
        ['Cookie', bigCookie()],
        ['X-Request-Canary', CANARY],
        ['Origin', 'https://account.example.com'],
      ],
      reqBody: JSON.stringify({ proofId: filler(24), canary: CANARY, apiCanary: filler(180) }),
      respHead: [`HTTP/2 200`, 'date: {DATE}', 'content-type: application/json'].join('\n'),
      respBody: JSON.stringify({ ok: true, trace: filler(600) }),
      mime: 'application/json',
    });
  }
}

// B8: the same call replayed from Repeater (not in proxy history).
add({
  source: 'repeater',
  host: 'account.example.com',
  method: 'POST',
  path: '/proofs/DisableTfa',
  reqHeaders: [['Content-Type', 'application/json'], ['Cookie', bigCookie()], ['X-Request-Canary', CANARY]],
  reqBody: JSON.stringify({ proofId: 'replayed', canary: CANARY }),
  status: 403,
  respBody: JSON.stringify({ error: 'proof_required' }),
  mime: 'application/json',
});

noise(8);

const out = join(here, 'history.ndjson');
writeFileSync(out, items.map((i) => JSON.stringify(i)).join('\n') + '\n');
console.log(`wrote ${items.length} items to ${out}`);
