# End-to-end measurements

`npm run e2e -- --measure 1000,10000,100000` on 2026-12-17: Burp Suite Community Edition
2026.12.3 headless (`-Xmx4096m`, temporary project), macOS on Apple Silicon. Items are small
JSON responses (about 1 KB) from a local target, plus one 3 MiB body. Times are through the
bridge's HTTP API, so they include Montoya, JSON encoding and loopback HTTP.

| Items | `/v1/meta` | Item by id, median / p95 | History page (1000) | 64 KiB slice of 3 MiB body | MCP first sync | MCP reopen + sync | Scan all bodies | Burp RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1,000 | 1 ms | 1 ms / 2 ms | 18 ms | 1 ms | 167 ms | 132 ms | 20 ms | 580 MB |
| 10,000 | 1 ms | 1 ms / 5 ms | 22 ms | 0 ms | 514 ms | 206 ms | 44 ms | 471 MB |
| 100,000 | 14 ms | 9 ms / 16 ms | 47 ms | 1 ms | 7.04 s | 617 ms | 293 ms | 1054 MB |

- **Item by id** runs `history(filter)` over the whole list: 9 ms median at 100,000 items, so
  reading by id needs no index or proxy-handler stream.
- **MCP first sync** pulls and stores the whole history once per project; later sessions
  reopen the store and fetch only new items.
- **Slice** is a 64 KiB range of the deferred 3 MiB body; the median of three reads includes
  the extension's hot-message cache.
- **Proxy throughput** in this run was about 275 requests/s with 32 connections. Burp drops
  some keep-alive connections under that load; the harness resends them.
