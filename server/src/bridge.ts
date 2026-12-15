// The bridge is how the MCP server reads Burp: the Kotlin extension's localhost HTTP API
// (HttpBridge), or a recorded NDJSON fixture with the same wire format (FixtureBridge).

import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { SyncHttp } from './synchttp.ts';

export type Stream = 'proxy' | 'log';
export type Part = 'req' | 'resp';

/** Messages above this many bytes arrive deferred: head + length, body read by range. */
export const DEFAULT_INLINE_MAX = 1 << 20;

/** One history item exactly as the bridge sends it (GET /v1/history, one per line). */
export interface WireItem {
  id: string; // "p:<burp proxy id>" or "x:<instance>.<seq>"
  cursor: number; // position within its stream
  source: string; // proxy, repeater, intruder, scanner, extension, ...
  time: string; // ISO-8601, Burp's own request time
  host: string;
  port: number;
  secure: boolean;
  method: string;
  path: string;
  status: number | null;
  mime: string | null;
  edited: boolean;
  complete: boolean; // false while Burp still waits for the response
  req_len: number;
  req_body_offset: number;
  req_deferred: boolean;
  req_b64: string | null; // whole message, when not deferred
  req_head_b64: string | null; // head only, when deferred
  resp_len: number | null;
  resp_body_offset: number | null;
  resp_deferred: boolean;
  resp_b64: string | null;
  resp_head_b64: string | null;
  notes: string | null;
}

/** End of the head: after the first CRLFCRLF or LFLF, or the whole message if none. */
export function bodyOffset(b: Buffer): number {
  for (let i = 0; i < b.length - 1; i++) {
    if (b[i] === 0x0a) {
      if (b[i + 1] === 0x0a) return i + 2;
      if (i + 2 < b.length && b[i + 1] === 0x0d && b[i + 2] === 0x0a) return i + 3;
    }
  }
  return b.length;
}

export interface BridgeMeta {
  kind: 'fixture' | 'burp';
  instanceId: string;
  projectId: string;
  description: string;
  proxyMaxId: number;
  logMaxSeq: number;
  logDropped: number;
}

export interface Bridge {
  meta(): Promise<BridgeMeta>;
  history(stream: Stream, after: number, limit: number): Promise<WireItem[]>;
  item(id: string): Promise<WireItem | null>;
  /** Raw bytes [offset, offset+length) of one message. Synchronous: called from sandbox host functions. */
  raw(id: string, part: Part, offset: number, length: number): Buffer;
}

export class BridgeError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

const streamOf = (w: { source: string }): Stream => (w.source === 'proxy' ? 'proxy' : 'log');

/** Fixture file line: the wire item with whole messages (req_b64/resp_b64 always full). */
interface FixtureLine {
  id: string;
  cursor: number;
  source: string;
  time: string;
  host: string;
  port: number;
  secure: boolean;
  method: string;
  path: string;
  status: number | null;
  mime: string | null;
  edited: boolean;
  complete: boolean;
  req_b64: string;
  resp_b64: string | null;
  notes: string | null;
}

function wireMessage(prefix: Part, b64: string | null, inlineMax: number): Record<string, unknown> {
  if (b64 === null) return { [`${prefix}_len`]: null, [`${prefix}_body_offset`]: null, [`${prefix}_deferred`]: false, [`${prefix}_b64`]: null, [`${prefix}_head_b64`]: null };
  const buf = Buffer.from(b64, 'base64');
  const off = bodyOffset(buf);
  const deferred = buf.length > inlineMax;
  return {
    [`${prefix}_len`]: buf.length,
    [`${prefix}_body_offset`]: off,
    [`${prefix}_deferred`]: deferred,
    [`${prefix}_b64`]: deferred ? null : b64,
    [`${prefix}_head_b64`]: deferred ? buf.subarray(0, off).toString('base64') : null,
  };
}

/** Serves a recorded fixture with the same wire behaviour as the extension, deferral included. */
export class FixtureBridge implements Bridge {
  private readonly lines: FixtureLine[];
  private readonly path: string;
  private readonly inlineMax: number;

  constructor(path: string, opts: { inlineMax?: number } = {}) {
    this.path = path;
    this.inlineMax = opts.inlineMax ?? DEFAULT_INLINE_MAX;
    try {
      this.lines = readFileSync(path, 'utf8')
        .split('\n')
        .filter((l) => l.trim() !== '')
        .map((l) => JSON.parse(l) as FixtureLine);
    } catch (e) {
      throw new BridgeError('BRIDGE_DOWN', `cannot read fixture ${path}: ${(e as Error).message}`);
    }
  }

  private wire(l: FixtureLine): WireItem {
    const { req_b64, resp_b64, ...rest } = l;
    return { ...rest, ...wireMessage('req', req_b64, this.inlineMax), ...wireMessage('resp', resp_b64, this.inlineMax) } as unknown as WireItem;
  }

  async meta(): Promise<BridgeMeta> {
    const max = (s: Stream) => Math.max(0, ...this.lines.filter((i) => streamOf(i) === s).map((i) => i.cursor));
    return { kind: 'fixture', instanceId: 'fixture', projectId: 'fixture', description: `fixture ${this.path}`, proxyMaxId: max('proxy'), logMaxSeq: max('log'), logDropped: 0 };
  }

  async history(stream: Stream, after: number, limit: number): Promise<WireItem[]> {
    return this.lines
      .filter((i) => streamOf(i) === stream && i.cursor > after)
      .sort((a, b) => a.cursor - b.cursor)
      .slice(0, limit)
      .map((l) => this.wire(l));
  }

  async item(id: string): Promise<WireItem | null> {
    const l = this.lines.find((i) => i.id === id);
    return l ? this.wire(l) : null;
  }

  raw(id: string, part: Part, offset: number, length: number): Buffer {
    const l = this.lines.find((i) => i.id === id);
    const b64 = l ? (part === 'req' ? l.req_b64 : l.resp_b64) : null;
    if (b64 === null) throw new BridgeError('NOT_FOUND', `no ${part} for ${id}`);
    return Buffer.from(b64, 'base64').subarray(offset, offset + length);
  }
}

interface Connection {
  url: string;
  token: string;
}

/**
 * Talks to the bwrp bridge extension. By default it reads ~/.bwrp/bridge.json, which the
 * extension rewrites on every Burp start (new port, new token); the file is re-read after
 * any connection failure, so a Burp restart needs no MCP restart.
 */
export class HttpBridge implements Bridge {
  private readonly file: string;
  private readonly fixed: Connection | null;
  private conn: Connection | null = null;
  private readonly timeoutMs: number;
  private readonly inlineMax: number;
  private readonly sync = new SyncHttp();

  constructor(opts: { file?: string; url?: string; token?: string; timeoutMs?: number; inlineMax?: number } = {}) {
    this.file = opts.file ?? join(homedir(), '.bwrp', 'bridge.json');
    this.fixed = opts.url && opts.token ? { url: opts.url.replace(/\/$/, ''), token: opts.token } : null;
    this.timeoutMs = opts.timeoutMs ?? 60_000;
    this.inlineMax = opts.inlineMax ?? DEFAULT_INLINE_MAX;
  }

  private connection(): Connection {
    if (this.fixed) return this.fixed;
    if (this.conn) return this.conn;
    let raw: string;
    try {
      raw = readFileSync(this.file, 'utf8');
    } catch {
      throw new BridgeError('BRIDGE_DOWN', `no ${this.file}: is Burp running with the bwrp bridge extension loaded?`);
    }
    const j = JSON.parse(raw) as { url?: string; token?: string };
    if (!j.url || !j.token) throw new BridgeError('BRIDGE_DOWN', `${this.file} has no url/token`);
    this.conn = { url: j.url.replace(/\/$/, ''), token: j.token };
    return this.conn;
  }

  private async get(path: string, allow404 = false): Promise<string | null> {
    const c = this.connection();
    let res: Response;
    try {
      res = await fetch(c.url + path, { headers: { Authorization: `Bearer ${c.token}` }, signal: AbortSignal.timeout(this.timeoutMs) });
    } catch (e) {
      this.conn = null; // Burp may have restarted on a new port: re-read the file next time
      throw new BridgeError('BRIDGE_DOWN', `bridge at ${c.url} unreachable: ${(e as Error).cause ?? (e as Error).message}`);
    }
    const body = await res.text();
    if (res.status === 404 && allow404) return null;
    if (res.status === 401) {
      this.conn = null;
      throw new BridgeError('BRIDGE_AUTH', 'bridge rejected the token (stale bridge.json?)');
    }
    if (!res.ok) throw new BridgeError('BRIDGE_ERROR', `bridge ${path} -> HTTP ${res.status}: ${body.slice(0, 300)}`);
    return body;
  }

  async meta(): Promise<BridgeMeta> {
    const m = JSON.parse((await this.get('/v1/meta'))!);
    return {
      kind: 'burp',
      instanceId: m.instance_id,
      projectId: m.project_id,
      description: `${m.burp_version}, project "${m.project_name}" at ${this.connection().url}`,
      proxyMaxId: m.proxy_max_id,
      logMaxSeq: m.log_max_seq,
      logDropped: m.log_dropped,
    };
  }

  async history(stream: Stream, after: number, limit: number): Promise<WireItem[]> {
    const body = (await this.get(`/v1/history?stream=${stream}&after=${after}&limit=${limit}&inline_max=${this.inlineMax}&max_bytes=${32 << 20}`))!;
    return body
      .split('\n')
      .filter((l) => l !== '')
      .map((l) => JSON.parse(l) as WireItem);
  }

  async item(id: string): Promise<WireItem | null> {
    const body = await this.get(`/v1/items/${encodeURIComponent(id)}?inline_max=${this.inlineMax}`, true);
    return body === null ? null : (JSON.parse(body) as WireItem);
  }

  raw(id: string, part: Part, offset: number, length: number): Buffer {
    const c = this.connection();
    const url = `${c.url}/v1/items/${encodeURIComponent(id)}/raw?part=${part}&offset=${offset}&length=${length}`;
    let res;
    try {
      res = this.sync.get(url, { Authorization: `Bearer ${c.token}` }, this.timeoutMs);
    } catch (e) {
      this.conn = null;
      throw new BridgeError('BRIDGE_DOWN', (e as Error).message);
    }
    if (res.status === 404) throw new BridgeError('NOT_FOUND', `${id} ${part} is no longer in Burp`);
    if (res.status === 401) {
      this.conn = null;
      throw new BridgeError('BRIDGE_AUTH', 'bridge rejected the token (stale bridge.json?)');
    }
    if (res.status !== 200) throw new BridgeError('BRIDGE_ERROR', `raw ${id} -> HTTP ${res.status}`);
    return res.body;
  }
}
