// Pieces of the end-to-end test: a local target, a headless Burp with the Bwrp MCP
// extension, traffic through Burp's proxy, and clients for the bridge and the MCP server.
// Burp runs with a temporary data dir and BWRP_HOME, so the Burp in use, its settings and
// ~/.bwrp/bridge.json are never touched.

import { spawn, execFileSync } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { Agent, createServer, request } from 'node:http';
import type { Server } from 'node:http';
import { createServer as netServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const here = dirname(fileURLToPath(import.meta.url));
export const REPO = join(here, '..', '..');
const MAC_APP = '/Applications/Burp Suite.app/Contents';
const MAC_PRO_APP = '/Applications/Burp Suite Professional.app/Contents';

export const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- target

export const CANARY_TAIL = 'bwrp-e2e-canary-tail';
export const BIG_LEN = 3 * 1024 * 1024; // over the 1 MiB inline limit: deferred
export const VI_TEXT = 'Đăng nhập thành công cho bệnh nhân Nguyễn Văn Ánh; mã phiên: token=e2e-7f3a; hết.';

/** The body the target serves for a path; the test recomputes it to check bytes. */
export function bodyFor(path: string): Buffer {
  const item = /^\/item\/(\d+)$/.exec(path);
  if (item) {
    const n = Number(item[1]);
    return Buffer.from(JSON.stringify({ n, msg: `Xin chào — mục số ${n}`, pad: 'x'.repeat(n % 700) }));
  }
  if (path === '/vi') return Buffer.from(VI_TEXT);
  if (path === '/big') {
    const b = Buffer.alloc(BIG_LEN, 0x41);
    b.write(CANARY_TAIL, BIG_LEN - 100);
    return b;
  }
  return Buffer.from('not found');
}

export async function startTarget(): Promise<{ port: number; close: () => Promise<void> }> {
  const server: Server = createServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0];
    const body = bodyFor(path);
    const ok = body.toString() !== 'not found';
    res.writeHead(ok ? 200 : 404, { 'Content-Type': path === '/big' ? 'text/plain' : 'application/json; charset=utf-8', 'Content-Length': body.length });
    res.end(body);
  });
  server.keepAliveTimeout = 30_000;
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as { port: number }).port;
  return {
    port,
    close: () =>
      new Promise((r) => {
        server.closeAllConnections();
        server.close(() => r());
      }),
  };
}

export async function freePort(): Promise<number> {
  const s = netServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const port = (s.address() as { port: number }).port;
  await new Promise((r) => s.close(r));
  return port;
}

// ---------------------------------------------------------------- traffic

const agents = new Map<number, Agent>();

/** GET http://127.0.0.1:<targetPort><path> through the proxy listener on proxyPort. */
export function viaProxy(proxyPort: number, targetPort: number, path: string): Promise<{ status: number; body: Buffer }> {
  let agent = agents.get(proxyPort);
  if (!agent) agents.set(proxyPort, (agent = new Agent({ keepAlive: true, maxSockets: 32 })));
  return new Promise((resolve, reject) => {
    const req = request(
      { host: '127.0.0.1', port: proxyPort, method: 'GET', path: `http://127.0.0.1:${targetPort}${path}`, headers: { Host: `127.0.0.1:${targetPort}` }, agent },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) }));
        res.on('error', reject);
      },
    );
    req.setTimeout(60_000, () => req.destroy(new Error(`proxy request ${path} timed out`)));
    req.on('error', reject);
    req.end();
  });
}

/** Sends paths through the proxy, `concurrency` at a time; fails on any non-200. */
export async function drive(proxyPort: number, targetPort: number, paths: string[], concurrency = 32): Promise<number> {
  const started = Date.now();
  let next = 0;
  const worker = async () => {
    while (next < paths.length) {
      const p = paths[next++];
      const r = await withRetry(() => viaProxy(proxyPort, targetPort, p));
      if (r.status !== 200) throw new Error(`${p} through the proxy -> HTTP ${r.status}`);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, paths.length) }, worker));
  return Date.now() - started;
}

/** Burp closes idle keep-alive connections; a request that meets a closed socket is resent. */
async function withRetry<T>(f: () => Promise<T>, attempts = 8): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return await f();
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (i >= attempts || !['ECONNRESET', 'EPIPE', 'ECONNREFUSED'].includes(code ?? '')) throw e;
      await sleep(100 * i * i); // back off: under load Burp drops connections in bursts
    }
  }
}

export function closeAgents() {
  for (const a of agents.values()) a.destroy();
  agents.clear();
}

// ---------------------------------------------------------------- Burp

export interface BurpPaths {
  java: string;
  jar: string;
  extension: string;
}

/** Where Burp and the extension are; null with a reason when the test cannot run. */
export function findBurp(env = process.env): { paths: BurpPaths } | { missing: string } {
  const app = [MAC_APP, MAC_PRO_APP].find((a) => existsSync(join(a, 'Resources', 'app', 'burpsuite.jar')));
  const jar = env.BURP_JAR ?? (app ? join(app, 'Resources', 'app', 'burpsuite.jar') : undefined);
  const java = env.BURP_JAVA ?? (app ? join(app, 'Resources', 'jre.bundle', 'Contents', 'Home', 'bin', 'java') : undefined);
  // BWRP_EXTENSION_JAR compares builds, such as a baseline jar against the working tree's.
  const extension = env.BWRP_EXTENSION_JAR ?? join(REPO, 'extension', 'build', 'libs', 'bwrp-mcp.jar');
  if (!jar || !existsSync(jar)) return { missing: 'Burp Suite not found: set BURP_JAR (burpsuite.jar) and BURP_JAVA' };
  if (!java || !existsSync(java)) return { missing: `no Java at ${java}: set BURP_JAVA` };
  if (!existsSync(extension)) return { missing: `${extension} is missing: run ./gradlew build in extension/` };
  return { paths: { java, jar, extension } };
}

export interface BurpRun {
  dir: string;
  home: string;
  proxyPort: number;
  agentPort: number;
  pid: number;
  bridge: BridgeClient;
  log: string;
  stop: () => Promise<void>;
}

/**
 * Starts Burp headless with a fresh data dir, two proxy listeners (the human's and the
 * agent's) and the extension loaded from the classpath. Without a licence in that data dir
 * Burp starts as Community Edition, which is enough for proxy history.
 */
export async function startBurp(paths: BurpPaths, opts: { heapMb?: number } = {}): Promise<BurpRun> {
  const dir = mkdtempSync(join(tmpdir(), 'bwrp-e2e-'));
  const home = join(dir, 'home');
  mkdirSync(home, { mode: 0o700 });
  const [proxyPort, agentPort] = [await freePort(), await freePort()];
  const listener = (port: number) => ({ certificate_mode: 'per_host', listen_mode: 'loopback_only', listener_port: port, running: true });
  writeFileSync(join(dir, 'project.json'), JSON.stringify({ proxy: { request_listeners: [listener(proxyPort), listener(agentPort)] } }));
  const log = join(dir, 'burp.log');
  const out = openSync(log, 'a');
  const args = [
    '-Djava.awt.headless=true',
    ...(opts.heapMb ? [`-Xmx${opts.heapMb}m`] : []),
    '-cp',
    `${paths.jar}:${paths.extension}`,
    'burp.StartBurp',
    `--data-dir=${join(dir, 'data')}`,
    `--config-file=${join(dir, 'project.json')}`,
    '--developer-extension-class-name=bwrp.bridge.BwrpBridgeExtension',
    '--disable-auto-update',
  ];
  // stdin is empty: Burp's licence prompt reads EOF and starts Community Edition.
  const child: ChildProcess = spawn(paths.java, args, {
    env: { ...process.env, BWRP_HOME: home, BWRP_AGENT_PORTS: String(agentPort) },
    stdio: ['ignore', out, out],
  });
  let exited = false;
  child.on('exit', () => (exited = true));
  const stop = async () => {
    if (!exited) {
      child.kill('SIGTERM');
      for (let i = 0; i < 40 && !exited; i++) await sleep(250);
      if (!exited) child.kill('SIGKILL');
    }
    rmSync(dir, { recursive: true, force: true });
  };
  const deadline = Date.now() + 180_000;
  const file = join(home, 'bridge.json');
  while (!existsSync(file)) {
    if (exited) {
      const tail = readFileSync(log, 'utf8').split('\n').slice(-20).join('\n');
      await stop();
      throw new Error(`Burp exited before the bridge started:\n${tail}`);
    }
    if (Date.now() > deadline) {
      await stop();
      throw new Error('the bridge did not start within 180 s');
    }
    await sleep(500);
  }
  const bridge = new BridgeClient(file);
  // The listeners start with the project; wait until both accept a proxied request.
  for (const port of [proxyPort, agentPort]) {
    for (;;) {
      try {
        await viaProxy(port, 1, '/');
        break;
      } catch {
        if (Date.now() > deadline) {
          await stop();
          throw new Error(`proxy listener ${port} did not start`);
        }
        await sleep(500);
      }
    }
  }
  // Those two probes are history items too; callers count from proxyMaxId.
  return { dir, home, proxyPort, agentPort, pid: child.pid!, bridge, log, stop };
}

/** Resident memory of a process in MB (ps), or null. */
export function rssMb(pid: number): number | null {
  try {
    return Math.round(Number(execFileSync('ps', ['-o', 'rss=', '-p', String(pid)]).toString().trim()) / 1024);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- clients

/** Direct bridge calls, for timing Montoya through the extension. */
export class BridgeClient {
  readonly url: string;
  private readonly token: string;
  constructor(file: string) {
    const b = JSON.parse(readFileSync(file, 'utf8')) as { url: string; token: string };
    this.url = b.url;
    this.token = b.token;
  }
  async get(path: string): Promise<{ ms: number; status: number; bytes: number; text: string }> {
    const t = performance.now();
    const res = await fetch(this.url + path, { headers: { authorization: `Bearer ${this.token}` } });
    const text = await res.text();
    return { ms: performance.now() - t, status: res.status, bytes: Buffer.byteLength(text), text };
  }
  async meta(): Promise<{ proxy_max_id: number; agent_ports: number[]; burp_version: string }> {
    return JSON.parse((await this.get('/v1/meta')).text);
  }
  /** Waits until Burp's proxy history holds at least `n` items with responses. */
  async waitForItems(n: number, timeoutMs = 300_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while ((await this.meta()).proxy_max_id < n) {
      if (Date.now() > deadline) throw new Error(`proxy history did not reach ${n} items`);
      await sleep(250);
    }
  }
}

export interface McpRun {
  call: (name: string, args: Record<string, unknown>) => Promise<{ text: string[]; isError: boolean; ms: number }>;
  exec: (code: string, timeoutMs?: number) => Promise<{ ok: boolean; result: any; error?: any; runId: number; ms: number }>;
  close: () => Promise<void>;
}

/** The real MCP server over stdio, reading this Burp's bridge.json and its own store root. */
export async function startMcp(bridgeFile: string, storeRoot: string): Promise<McpRun> {
  const env = { ...process.env, BWRP_BRIDGE_FILE: bridgeFile, BWRP_HOME: storeRoot } as Record<string, string>;
  delete env.BWRP_FIXTURE;
  delete env.BWRP_BRIDGE_URL;
  delete env.BWRP_BRIDGE_TOKEN;
  const client = new Client({ name: 'bwrp-e2e', version: '0' });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [join(REPO, 'server', 'src', 'main.ts')], env, stderr: 'ignore' }));
  const call = async (name: string, args: Record<string, unknown>) => {
    const t = performance.now();
    const r = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
    return { text: r.content.map((c) => c.text), isError: r.isError === true, ms: performance.now() - t };
  };
  const exec = async (code: string, timeoutMs = 120_000) => {
    const r = await call('execute', { code, timeout_ms: timeoutMs });
    const meta = JSON.parse(r.text.at(-1)!);
    return { ok: meta.ok, result: meta.result, error: meta.error, runId: meta.run_id, ms: r.ms };
  };
  return { call, exec, close: () => client.close() };
}
