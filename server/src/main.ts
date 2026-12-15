#!/usr/bin/env node
// bwrp-mcp MCP server (stdio). Three tools: burp_api, execute, read_output.
//
// Data source:
//   default          the bwrp bridge extension in Burp, found through ~/.bwrp/bridge.json
//   BWRP_BRIDGE_FILE another bridge.json path
//   BWRP_BRIDGE_URL + BWRP_BRIDGE_TOKEN  an explicit bridge
//   BWRP_FIXTURE     a recorded NDJSON fixture instead of Burp (demo, tests; in-memory store)
//   BWRP_HOME        where evidence databases live (default ~/.bwrp)

import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { HostApi } from './api.ts';
import { BridgeError, FixtureBridge, HttpBridge } from './bridge.ts';
import type { Bridge } from './bridge.ts';
import { OutputStore } from './output.ts';
import { runScript } from './sandbox.ts';
import { Store } from './store.ts';

const here = dirname(fileURLToPath(import.meta.url));
const API_TEXT = readFileSync(join(here, 'burp-api.d.ts'), 'utf8');
const DEFAULT_TIMEOUT_MS = 30_000;
const MEMORY_BYTES = 64 * 1024 * 1024;

type Content = { type: 'text'; text: string }[];

export function createServer(bridgeFactory: () => Bridge, opts: { root?: string | null } = {}) {
  const store = new Store({ root: opts.root ?? null });
  let bridge: Bridge | null = null;
  const host = new HostApi(store, () => bridge);
  const outputs = new OutputStore();

  async function sync(): Promise<void> {
    try {
      bridge ??= bridgeFactory();
      await store.sync(bridge);
    } catch (e) {
      bridge = null; // retry the connection on the next call
      if (e instanceof BridgeError) throw e;
      throw new BridgeError('BRIDGE_DOWN', (e as Error).message);
    }
  }

  const fail = (code: string, message: string) => ({
    isError: true,
    content: [{ type: 'text', text: JSON.stringify({ ok: false, error: { code, message } }) }] as Content,
  });

  const server = new McpServer({ name: 'bwrp-mcp', version: '0.0.1' });

  server.registerTool(
    'burp_api',
    {
      description:
        'Returns the TypeScript declaration of the `burp` object available to `execute` scripts, plus usage rules. Call once before writing scripts.',
      inputSchema: {},
    },
    async () => {
      let status = '';
      try {
        await sync();
        const dropped = store.logDropped ? `; WARNING: Burp dropped ${store.logDropped} traffic-log entries before sync` : '';
        status = `// bridge: ${(await bridge!.meta()).description}; ${store.size} items in ${store.dbPath}${dropped}\n\n`;
      } catch (e) {
        status = `// bridge: ${(e as BridgeError).code ?? 'BRIDGE_DOWN'} - ${(e as Error).message}\n\n`;
      }
      return { content: [{ type: 'text', text: status + API_TEXT }] };
    },
  );

  server.registerTool(
    'execute',
    {
      description:
        'Runs JavaScript in a sandbox next to the Burp history and returns only what the script prints and returns. ' +
        'The global `burp` (see burp_api) queries the full, untruncated history. Use `return` for a value. ' +
        'Output above 12 KB comes back with an overflow handle for read_output.',
      inputSchema: {
        code: z.string().min(1).describe('JavaScript (ES2023). Top-level `return` is allowed.'),
        timeout_ms: z.number().int().min(100).max(120_000).optional().describe('Default 30000.'),
      },
    },
    async ({ code, timeout_ms }) => {
      try {
        await sync();
      } catch (e) {
        return fail((e as BridgeError).code ?? 'BRIDGE_DOWN', (e as Error).message);
      }
      const run = await runScript(code, host, { timeoutMs: timeout_ms ?? DEFAULT_TIMEOUT_MS, memoryBytes: MEMORY_BYTES });
      const fitted = outputs.fit(run.stdout, run.result);
      const stats = { items_scanned: host.stats.itemsScanned, bytes_scanned: host.stats.bytesScanned, host_calls: host.stats.hostCalls, ms: run.ms };
      // Every run is kept (full output, not the fitted reply) so a finding can cite it by run_id.
      const runId = store.recordRun({ code, ok: run.ok, stdout: run.stdout, result: run.result, error: run.error, stats });
      const meta = {
        ok: run.ok,
        run_id: runId,
        ...(run.error ? { error: run.error } : {}),
        result: fitted.result,
        stats,
        overflow: fitted.overflow,
      };
      const content: Content = [];
      if (fitted.stdout !== '') content.push({ type: 'text', text: fitted.stdout });
      content.push({ type: 'text', text: JSON.stringify(meta) });
      return { isError: !run.ok, content };
    },
  );

  server.registerTool(
    'read_output',
    {
      description: 'Reads more of an execute() output that exceeded the ceiling, by byte offset.',
      inputSchema: {
        handle: z.string(),
        offset: z.number().int().min(0),
        length: z.number().int().min(1).optional(),
      },
    },
    async ({ handle, offset, length }) => {
      try {
        const r = outputs.read(handle, offset, length);
        return { content: [{ type: 'text', text: r.text }, { type: 'text', text: JSON.stringify({ slice: r.slice, totalBytes: r.totalBytes, done: r.done }) }] };
      } catch (e) {
        return fail((e as { code?: string }).code ?? 'ERROR', (e as Error).message);
      }
    },
  );

  return server;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const env = process.env;
  const server = createServer(
    () =>
      env.BWRP_FIXTURE
        ? new FixtureBridge(env.BWRP_FIXTURE)
        : new HttpBridge({ file: env.BWRP_BRIDGE_FILE, url: env.BWRP_BRIDGE_URL, token: env.BWRP_BRIDGE_TOKEN }),
    { root: env.BWRP_FIXTURE ? null : (env.BWRP_HOME ?? join(homedir(), '.bwrp')) },
  );
  await server.connect(new StdioServerTransport());
}
