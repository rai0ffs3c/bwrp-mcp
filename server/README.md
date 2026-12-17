# bwrp-mcp

MCP server for Burp Suite in Code Mode: the agent writes a short script that runs next to
the Burp history, and only what the script prints comes back into its context. History is
never truncated at the source; absence claims come with coverage numbers.

It needs the **Bwrp MCP** Burp extension (`extension/` in the
[repository](https://github.com/rai0ffs3c/bwrp-mcp)), which writes `~/.bwrp/bridge.json`.

```bash
claude mcp add bwrp -- bwrp-mcp
```

Tools: `burp_api` (the `burp.*` API as TypeScript declarations), `execute` (run a script in
a QuickJS sandbox), `read_output` (read past the 12 KB reply ceiling).

The core usage rules arrive in the server's `instructions` at initialize. A longer skill with
recipes is `skills/bwrp-mcp/SKILL.md` in the repository.

Route the agent's browser or HTTP client through a Burp proxy listener listed under Agent
Traffic in Burp's Bwrp MCP tab: Burp labels that traffic in Proxy history, nothing is added to
the requests, and `{ agent: true | false }` filters by it.

| Variable | Effect |
| --- | --- |
| `BWRP_BRIDGE_FILE` | Read the bridge URL and token from another file |
| `BWRP_BRIDGE_URL`, `BWRP_BRIDGE_TOKEN` | Use an explicit bridge |
| `BWRP_FIXTURE` | Serve a recorded NDJSON fixture instead of Burp (in-memory store) |
| `BWRP_HOME` | Where evidence databases and `bridge.json` live (default `~/.bwrp`); the extension writes `bridge.json` there too |

Requires Node.js 24 or later.
