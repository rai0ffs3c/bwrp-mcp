# bwrp-mcp

A Code Mode MCP server for Burp Suite. The agent writes a short script that runs next to
the Burp history; only what the script prints comes back into the context. History is
never truncated at the source, and absence claims come with coverage numbers.

Status: **M0 demo**. The MCP server, sandbox and `burp.*` API are real; Burp itself is
replaced by a recorded fixture (`fixtures/history.ndjson`, synthetic `example.com` data).
The Kotlin bridge extension is M1.

## Layout

| Path | What |
| --- | --- |
| `server/src/main.ts` | MCP server over stdio: `burp_api`, `execute`, `read_output` |
| `server/src/sandbox.ts` | QuickJS/WASM sandbox; no fs, net or process |
| `server/src/api.ts` | Host side of `burp.*`: query, get, grep, assertAbsent, timeline |
| `server/src/burp-api.d.ts` | The API as the agent sees it (returned by `burp_api`) |
| `server/src/store.ts` | Evidence store (in memory in M0, SQLite in M2) |
| `server/src/bridge.ts` | Bridge interface + fixture bridge |
| `server/src/output.ts` | 12 KB output ceiling with overflow handles |
| `server/demo/compare.ts` | Side-by-side demo against a port of PortSwigger's serialiser |
| `fixtures/generate.ts` | Builds the synthetic history |

## Run

Requires Node 24+ (TypeScript runs natively through type stripping).

```bash
cd server && npm install
```

```bash
npm test
```

```bash
node demo/compare.ts
```

The demo writes `server/demo/RESULTS.md`.

Register the server with Claude Code (fixture data):

```bash
claude mcp add bwrp -- node /absolute/path/to/bwrp-mcp/server/src/main.ts
```

Set `BWRP_FIXTURE` to use another fixture file.

## Design

See the design doc: architecture, API, truncation rules, security model and milestones.
