# bwrp-mcp M0 demo: same history, two servers

Fixture: `fixtures/history.ndjson`, 37 items (36 proxy, 1 Repeater), all synthetic. Regenerate with `node fixtures/generate.ts`.

## 1. Did the canary reach DisableTfa / DeleteProof?

The tester sent `bwrp-canary-7f3a` in a header after a ~4 KB `Cookie` and in the JSON body.

**PortSwigger mcp-server** `get_proxy_http_history_regex(regex="DisableTfa|DeleteProof", count=20, offset=0)`

- Returned 6 items, 29.3 KB into the context.
- 6 of 6 items were cut to fit 5,000 chars; the marker `... (truncated)` sits inside the request string.
- Items whose returned text contains the canary: **0 of 6**. An agent concluding from this would report "canary absent".
- The Repeater replay is not in the result at all.

What the agent actually saw for the first item (request field, last 160 chars):
```
m3uIkStOUWRm2pnnI5KsCElfqfc9YXuuPOzAytDdG1mF8R64dq2Y4SayInheiFc6WLDcRTerKkDmF8Dxult8Kba9SLzymEteVcKwklcVarVIBf5V7oqzYraLmZmcURJ1D4dxCTax1nj
X-Re... (truncated)
```

**bwrp-mcp** `execute`:
```javascript
const r = burp.assertAbsent('bwrp-canary-7f3a',
  { hostSuffix: 'account.example.com', method: ['POST'], path: '^/proofs/(DisableTfa|DeleteProof)$' },
  { in: ['req.headers', 'req.body'] });
```
Reply, 365 bytes:
```
{
  "absent": false,
  "hitCount": 14,
  "firstHit": {
    "id": "p:23",
    "in": "req.headers",
    "offset": 4237,
    "byteOffset": 4237
  },
  "scannedItems": 7,
  "skipped": 0,
  "bySource": {
    "proxy": 6,
    "repeater": 1
  }
}

{"ok":true,"run_id":1,"result":null,"stats":{"items_scanned":14,"bytes_scanned":31662,"host_calls":2,"ms":9},"overflow":null}
```

## 2. Which requests call GetCredentialType?

**PortSwigger mcp-server** `get_proxy_http_history_regex(regex="GetCredentialType")` returned 2 items (9.3 KB):
- `teams.example.com/app/main.bundle.js` (a JS bundle that only mentions the name, B2)
- `login.example.com/common/GetCredentialType`

**bwrp-mcp**, filter on the parsed host and path (`hostSuffix` also rejects `login.example.com.evil.test`, E3). Reply, 172 bytes:
```
{"ok":true,"run_id":2,"result":["p:16 POST login.example.com/common/GetCredentialType"],"stats":{"items_scanned":1,"bytes_scanned":0,"host_calls":1,"ms":1},"overflow":null}
```

## 3. When did each proof call get its response?

**PortSwigger mcp-server**: items carry no timestamp (B5). The regex `\r\nDate:` finds 0 of 6: these responses use bare LF and a lowercase `date:` (B6).

**bwrp-mcp**: Burp's own request time on every row, headers parsed whatever the line ending. Reply, 794 bytes:
```
{"ok":true,"run_id":3,"result":["p:23  proxy  2026-12-10T14:49:11.826Z  /proofs/DisableTfa  200  Thu, 10 Dec 2026 14:49:12 GMT","p:24  proxy  2026-12-10T14:49:13.646Z  /proofs/DisableTfa  200  Thu, 10 Dec 2026 14:49:13 GMT","p:25  proxy  2026-12-10T14:49:16.001Z  /proofs/DisableTfa  200  Thu, 10 Dec 2026 14:49:16 GMT","p:26  proxy  2026-12-10T14:49:18.517Z  /proofs/DeleteProof  200  Thu, 10 Dec 2026 14:49:18 GMT","p:27  proxy  2026-12-10T14:49:21.040Z  /proofs/DeleteProof  200  Thu, 10 Dec 2026 14:49:21 GMT","p:28  proxy  2026-12-10T14:49:21.891Z  /proofs/DeleteProof  200  Thu, 10 Dec 2026 14:49:22 GMT","x:1  repeater  2026-12-10T14:49:24.293Z  /proofs/DisableTfa  403  Thu, 10 Dec 2026 14:49:24 GMT"],"stats":{"items_scanned":7,"bytes_scanned":0,"host_calls":8,"ms":3},"overflow":null}
```

## 4. A mistake in the call

**PortSwigger mcp-server**: a missing `offset` comes back as a result whose text starts with `Error:`; a helper that ignores `isError` reads it as "0 items" (B1, E1).

**bwrp-mcp**: a typo in a filter key throws; the tool result has `isError: true`:
```
{"ok":false,"run_id":4,"error":{"code":"BAD_FILTER","message":"unknown filter key \"hostname\"; allowed: source, host, hostSuffix, method, path, status, agent, since, until, afterId, match, inScope","line":1},"result":null,"stats":{"items_scanned":0,"bytes_scanned":0,"host_calls":1,"ms":1},"overflow":null}
```

## 5. Printing too much

Printing a 28.4 KB JS bundle returns the first 12.0 KB and an overflow handle instead of a silent cut:
```json
{
  "ok": true,
  "run_id": 5,
  "result": null,
  "stats": {
    "items_scanned": 0,
    "bytes_scanned": 0,
    "host_calls": 1,
    "ms": 2
  },
  "overflow": {
    "handle": "out_ff871a303388",
    "totalBytes": 29125,
    "returnedBytes": 12288,
    "sha256": "bef6bd8d3d30a45c9596463109be8404951beb6f4fe3ca9264a3d75e81dd9c50",
    "hint": "Output exceeded 12288 bytes. stdout holds bytes 0-12288 of stdout + return value. Call read_output({handle: \"out_ff871a303388\", offset: 12288}) for the rest, or print less."
  }
}
```
`read_output` continues byte-exact from that offset:
```json
{"slice":{"offset":12288,"length":200},"totalBytes":29125,"done":false}
```

## Context cost for scenarios 1 and 2

| Server | Bytes into context | Correct answer |
| --- | --- | --- |
| PortSwigger mcp-server | 39,558 | No: canary "absent", bundle counted as auth call, Repeater replay missing |
| bwrp-mcp | 537 | Yes, with coverage (assertAbsent scanned 7 items, 0 skipped) |
