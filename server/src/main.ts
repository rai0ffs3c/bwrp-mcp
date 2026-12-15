#!/usr/bin/env node
// bwrp-mcp MCP server (stdio). Three tools: burp_api, execute, read_output.
//
// Data source:
//   default          the bwrp bridge extension in Burp, found through ~/.bwrp/bridge.json
//   BWRP_BRIDGE_FILE another bridge.json path
//   BWRP_BRIDGE_URL + BWRP_BRIDGE_TOKEN  an explicit bridge
//   BWRP_FIXTURE     a recorded NDJSON fixture instead of Burp (demo, tests; in-memory store)
//   BWRP_HOME        where evidence databases live (default ~/.bwrp)

import { readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import type { Bridge } from './bridge.ts';
import { IsolatedRuntime } from './isolated.ts';
import type { IsolationOptions } from './isolated.ts';
import { OutputStore } from './output.ts';
import { Runtime } from './runtime.ts';
import type { BridgeConfig, RuntimeLike } from './runtime.ts';

const here = dirname(fileURLToPath(import.meta.url));
const API_TEXT = readFileSync(join(here, 'burp-api.d.ts'), 'utf8');
const DEFAULT_TIMEOUT_MS = 30_000;

type Content = { type: 'text'; text: string }[];

export interface ServerOptions {
  /** Bridge config (runs in the isolated execution worker) or a factory (runs in-process; tests). */
  bridge: BridgeConfig | (() => Bridge);
  root?: string | null;
  isolation?: IsolationOptions;
}

export function createServer(opts: ServerOptions) {
  const root = opts.root ?? null;
  const runtime: RuntimeLike =
    typeof opts.bridge === 'function' ? new Runtime(opts.bridge, root) : new IsolatedRuntime({ bridge: opts.bridge, root }, opts.isolation);
  const outputs = new OutputStore();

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
    async () => ({ content: [{ type: 'text', text: `${await runtime.status()}\n\n${API_TEXT}` }] }),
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
      const run = await runtime.execute(code, timeout_ms ?? DEFAULT_TIMEOUT_MS);
      const fitted = outputs.fit(run.stdout, run.result);
      const meta = {
        ok: run.ok,
        run_id: run.runId,
        ...(run.error ? { error: run.error } : {}),
        result: fitted.result,
        stats: run.stats,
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

  return Object.assign(server, { runtime });
}

// Started directly (node main.ts / main.js, or through an npm bin symlink), not imported by a test.
const isEntry = (() => {
  try {
    return !!process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isEntry) {
  const env = process.env;
  const server = createServer({
    bridge: env.BWRP_FIXTURE
      ? { kind: 'fixture', path: env.BWRP_FIXTURE }
      : { kind: 'http', file: env.BWRP_BRIDGE_FILE, url: env.BWRP_BRIDGE_URL, token: env.BWRP_BRIDGE_TOKEN },
    root: env.BWRP_FIXTURE ? null : (env.BWRP_HOME ?? join(homedir(), '.bwrp')),
  });
  await server.connect(new StdioServerTransport());
}
