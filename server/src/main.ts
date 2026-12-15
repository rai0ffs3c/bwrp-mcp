#!/usr/bin/env node
// bwrp-mcp MCP server (stdio). Three tools: burp_api, execute, read_output.
//
// M0: data comes from a fixture bridge (BWRP_FIXTURE, default ../../fixtures/history.ndjson).
// M1 replaces it with the Burp extension's localhost bridge; nothing above bridge.ts changes.

import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { HostApi } from './api.ts';
import { BridgeError, FixtureBridge } from './bridge.ts';
import type { Bridge } from './bridge.ts';
import { OutputStore } from './output.ts';
import { runScript } from './sandbox.ts';
import { Store } from './store.ts';

const here = dirname(fileURLToPath(import.meta.url));
const API_TEXT = readFileSync(join(here, 'burp-api.d.ts'), 'utf8');
const DEFAULT_TIMEOUT_MS = 30_000;
const MEMORY_BYTES = 64 * 1024 * 1024;

type Content = { type: 'text'; text: string }[];

export function createServer(bridgeFactory: () => Bridge) {
  const store = new Store();
  const host = new HostApi(store);
  const outputs = new OutputStore();
  let bridge: Bridge | null = null;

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
        status = `// bridge: ${(await bridge!.meta()).description}; ${store.size} items in the store\n\n`;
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
      const meta = {
        ok: run.ok,
        ...(run.error ? { error: run.error } : {}),
        result: fitted.result,
        stats: { items_scanned: host.stats.itemsScanned, bytes_scanned: host.stats.bytesScanned, host_calls: host.stats.hostCalls, ms: run.ms },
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
  const fixture = process.env.BWRP_FIXTURE ?? join(here, '..', '..', 'fixtures', 'history.ndjson');
  const server = createServer(() => new FixtureBridge(fixture));
  await server.connect(new StdioServerTransport());
}
