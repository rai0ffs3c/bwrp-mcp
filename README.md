# bwrp-mcp

A Code Mode MCP server for Burp Suite. The agent writes a short script that runs next to
the Burp history; only what the script prints comes back into the context. History is
never truncated at the source, and absence claims come with coverage numbers.

Status: **M4** (hardening, large projects, packaging). Script execution runs in a worker
thread under a watchdog, so host-side work that never ends (a catastrophic regex) costs one
TIMEOUT, not the server. On a synthetic 100,000-item project (1.1 GB of messages) a new
session opens in 0.35 s and an exhaustive absence check over all bodies takes about 4 s. The Burp
extension, Bwrp MCP (Kotlin), serves byte-exact proxy history and records Repeater/Intruder/Scanner
traffic; messages over 1 MiB are deferred (head + true length; body read by range). The
MCP server mirrors it into a SQLite evidence store per Burp project
(`~/.bwrp/projects/<key>/evidence.db`), runs agent scripts in a sandbox, and logs every
run so findings can cite a `run_id`. Agent requests leave Burp only through `burp.send`:
the target must be in Burp's target scope, and a human approves each request in a Burp
dialog (once, for a host, or for all requests this session). Agents read the target scope
(`burp.scope`, the `inScope` filter) and Burp's settings (`burp.config`, secrets redacted).
Changing either needs "Enable tools that can edit your config" in the **Bwrp MCP** tab and is
approved the same way; settings that load extensions or Bambdas are always refused.

The **Bwrp MCP** suite tab, laid out like Burp's own MCP tab, holds everything: an Enabled
switch (off: the agent gets `BRIDGE_DOWN`), whether requests and config changes need approval,
auto-approved targets (`example.com`, `localhost:8080`, `*.api.com`; still scope-checked),
this session's approvals with a Revoke button, the agent listener ports, the bridge status, and
a log of the agent's requests and changes. Settings are saved with the Burp project; every
request or change let through without a dialog is also logged in the extension's output. A synthetic fixture (`fixtures/history.ndjson`) still drives the demo
and tests without Burp.

## Layout

| Path | What |
| --- | --- |
| `extension/` | Bwrp MCP Burp extension: localhost bridge API, traffic log, token file |
| `server/src/main.ts` | MCP server over stdio: `burp_api`, `execute`, `read_output` |
| `server/src/sandbox.ts` | QuickJS/WASM sandbox; no fs, net or process |
| `server/src/api.ts` | Host side of `burp.*`: query, get, grep, assertAbsent, timeline |
| `server/src/burp-api.d.ts` | The API as the agent sees it (returned by `burp_api`) |
| `server/src/store.ts` | SQLite evidence store: items, raw heads and bodies, cursors, run log |
| `server/src/bridge.ts` | Bridge interface, HTTP bridge to the extension, fixture bridge |
| `server/src/output.ts` | 12 KB output ceiling with overflow handles |
| `server/src/runtime.ts`, `worker.ts`, `isolated.ts` | Execution runtime, its worker thread, and the watchdog around it |
| `server/bench/bench.ts` | Large-project benchmark (`npm run bench -- 100000`) |
| `server/e2e/` | End-to-end test against a headless Burp (`npm run e2e`); measurements in `RESULTS.md` |
| `skills/bwrp-mcp/SKILL.md` | Skill: how an agent should use Bwrp MCP, with tested recipes |
| `server/demo/compare.ts` | Side-by-side demo against a port of PortSwigger's serialiser |
| `server/demo/live-check.ts` | End-to-end check against a running Burp (aggregates only) |
| `server/demo/actions-check.ts` | M3 check: issues, WebSocket, Collaborator, refused send; `--send <id>` replays with approval |
| `fixtures/generate.ts` | Builds the synthetic history |

## Run

Requires Node 24+ (TypeScript runs natively through type stripping) and, for the
extension, JDK 21+ and Burp Suite 2026.7+.

### Burp extension

```bash
cd extension && ./gradlew build
```

Load `extension/build/libs/bwrp-mcp.jar` in Burp: Extensions > Installed > Add >
Java. The extension listens on a random loopback port and writes
`~/.bwrp/bridge.json` (mode 0600) with the URL and a per-start token. Set
`BWRP_BRIDGE_PORT` in Burp's environment for a fixed port.

#### Labelling the agent's traffic

Requests the agent sends through Burp's proxy (its browser, curl) are labelled in Proxy
history: the note `agent`, a highlight, and an **Agent (Bwrp MCP)** custom column. Burp
recognises them by the proxy listener they arrive on, so nothing is added to the requests:

1. In Burp, add a second proxy listener that only the agent uses (for example
   `127.0.0.1:8081`).
2. List its port under Agent Traffic in the **Bwrp MCP** tab and click Apply (saved with the
   project; the column is refreshed at once).
3. Point the agent's browser or HTTP client at that listener.

The extension puts the column's Bambda in Burp's Bambda library; to show it, open Table
layout > Add custom column in HTTP history and load **Agent (Bwrp MCP)** from the library (or
show the built-in Listener port column). History recorded on that port before the extension
loaded is labelled too. In scripts,
`{ agent: true }` or `{ agent: false }` in a filter selects the agent's traffic or everyone
else's; `burp.send` traffic is always the agent's.

### MCP server

```bash
cd server && npm install
```

```bash
npm test
```

```bash
npm run typecheck
```

```bash
node demo/compare.ts
```

The demo writes `server/demo/RESULTS.md`.

With Burp running and the extension loaded:

```bash
node demo/live-check.ts
```

Register the server with Claude Code, from source:

```bash
claude mcp add bwrp -- node /absolute/path/to/bwrp-mcp/server/src/main.ts
```

Or build the npm package (Node does not run TypeScript from `node_modules`, so the package
ships compiled JavaScript) and install it:

```bash
cd server && npm pack
```

```bash
npm install -g ./bwrp-mcp-0.5.0.tgz && claude mcp add bwrp -- bwrp-mcp
```

The extension's `BappManifest.bmf` and `BappDescription.html` are ready for a BApp Store
submission.

| Variable | Effect |
| --- | --- |
| `BWRP_BRIDGE_FILE` | Read the bridge URL and token from another file |
| `BWRP_BRIDGE_URL`, `BWRP_BRIDGE_TOKEN` | Use an explicit bridge |
| `BWRP_FIXTURE` | Serve a recorded fixture instead of Burp (in-memory store) |
| `BWRP_HOME` | Where evidence databases and `bridge.json` live (default `~/.bwrp`); the extension writes `bridge.json` there too |

### End-to-end test

`npm run e2e` (in `server/`) runs the whole chain against a real Burp: it starts a local
HTTP target, launches Burp headless with a temporary data dir and the extension on the
classpath, sends about 1,000 requests through a human and an agent proxy listener, and
checks the results through the MCP server over stdio (counts, byte-exact bodies, a deferred
3 MiB body, assertAbsent coverage, byteOffset, agent labels, an out-of-scope send). The
Burp in use, its settings and `~/.bwrp/bridge.json` are not touched: the test Burp gets its
own `BWRP_HOME`. Without a licence in that data dir Burp starts as Community Edition, which
is enough for proxy history.

```bash
cd extension && ./gradlew build && cd ../server && npm run e2e
```

`npm run e2e -- --measure 1000,10000,100000` also times Montoya through the bridge at each
history size. `BURP_JAR` and `BURP_JAVA` point at another Burp install. The extension reads
`BWRP_AGENT_PORTS` to seed the agent listener ports of a project that has none, for headless
runs like this one.

### Agent guidance

The MCP server sends about ten core rules in its `instructions` field at initialize, so any
MCP client hands them to the agent with nothing to install; `burp_api` returns the full API.
For agents that load skills, `skills/bwrp-mcp/SKILL.md` adds the workflow and tested recipes
(a test runs each one against the fixture). Install it for Claude Code with:

```bash
mkdir -p ~/.claude/skills && cp -r skills/bwrp-mcp ~/.claude/skills/
```

## Design

See the design doc: architecture, API, truncation rules, security model and milestones.
