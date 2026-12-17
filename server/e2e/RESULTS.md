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

## History paging: id window (branch `perf/history-window`)

`proxyAfter` used to keep every item after the cursor, sort them and take one page. It now
keeps only a window of ids just past the cursor, widening it when items were deleted. Same
machine and command, one run each, 2026-12-17; both runs passed 9/9 checks.

Before (keep the whole tail):

| Items | `/v1/meta` | Item by id, median / p95 | First page (500) | Last page (1000) | 64 KiB slice of 3 MiB body | MCP first sync | MCP reopen + sync | Scan all bodies | Burp RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1,000 | 1 ms | 1 ms / 1 ms | 10 ms | 15 ms | 0 ms | 167 ms | 144 ms | 25 ms | 693 MB |
| 10,000 | 1 ms | 1 ms / 2 ms | 8 ms | 12 ms | 0 ms | 381 ms | 185 ms | 46 ms | 438 MB |
| 100,000 | 10 ms | 9 ms / 11 ms | 31 ms | 18 ms | 1 ms | 6.72 s | 539 ms | 271 ms | 1142 MB |

After (id window):

| Items | `/v1/meta` | Item by id, median / p95 | First page (500) | Last page (1000) | 64 KiB slice of 3 MiB body | MCP first sync | MCP reopen + sync | Scan all bodies | Burp RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1,000 | 1 ms | 1 ms / 4 ms | 10 ms | 17 ms | 1 ms | 181 ms | 166 ms | 19 ms | 532 MB |
| 10,000 | 1 ms | 1 ms / 1 ms | 8 ms | 12 ms | 1 ms | 500 ms | 198 ms | 47 ms | 478 MB |
| 100,000 | 12 ms | 7 ms / 13 ms | 13 ms | 18 ms | 1 ms | 5.00 s | 507 ms | 379 ms | 1031 MB |

- The first page at 100,000 items drops from 31 ms to 13 ms: it no longer keeps 100,000
  entries to return 500.
- A first MCP sync of 100,000 items drops from 6.7 s to 5.0 s. What remains is about 13 ms per
  page for Montoya's full pass over the history (200 pages of 500) plus the server's parsing
  and SQLite writes.
- At 1,000 and 10,000 items the differences are within run-to-run noise.
