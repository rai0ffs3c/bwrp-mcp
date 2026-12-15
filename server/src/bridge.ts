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
  /** "agent" when the AI agent sent it, else null (absent from older bridges). */
  agent?: string | null;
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
  /** Proxy listener ports whose traffic Burp labels as the agent's. */
  agentPorts: number[];
}

/** A request for Burp to send (or open in Repeater), byte-exact. */
export interface SendInput {
  raw: Buffer;
  host: string;
  port: number;
  secure: boolean;
  /** undefined = Burp negotiates; true = HTTP/2; false = HTTP/1.1 */
  http2?: boolean;
}

export interface IssueWire {
  key: string;
  name: string;
  severity: string;
  confidence: string;
  base_url: string;
  host: string | null;
  port: number | null;
  secure: boolean;
  detail: string | null;
  remediation: string | null;
  background: string | null;
  type_index: number;
  evidence: { id: string; req_len: number | null; resp_len: number | null }[];
  collaborator_interactions: number;
}

export interface WsWire {
  id: string; // "w:<burp id>"
  cursor: number;
  time: string;
  ws_id: number;
  direction: 'client_to_server' | 'server_to_client';
  host: string;
  port: number;
  secure: boolean;
  path: string;
  listener_port: number;
  edited: boolean;
  payload_len: number;
  payload_deferred: boolean;
  payload_b64: string | null;
}

export interface InteractionWire {
  id: string; // the payload's interaction id
  type: string;
  time: string;
  client_ip: string;
  client_port: number;
  custom_data: string | null;
  dns: { query_type: string; query_b64: string } | null;
  http: { protocol: string; request_b64: string | null; response_b64: string | null } | null;
  smtp: { protocol: string; conversation: string } | null;
}

export interface CollaboratorPayload {
  payload: string;
  id: string;
  server: string;
  custom_data: string | null;
}

export interface CollaboratorHealth {
  server: string;
  polling_host: string | null;
  /** null when it cannot be checked (literal-IP server). */
  polling_resolves: boolean | null;
  detail: string | null;
}

export interface Bridge {
  meta(): Promise<BridgeMeta>;
  history(stream: Stream, after: number, limit: number): Promise<WireItem[]>;
  item(id: string): Promise<WireItem | null>;
  ws(after: number, limit: number): Promise<WsWire[]>;
  // Synchronous calls below run inside sandbox host functions.
  /** Raw bytes [offset, offset+length) of one message. */
  raw(id: string, part: Part, offset: number, length: number): Buffer;
  itemSync(id: string): WireItem | null;
  wsRaw(id: string, offset: number, length: number): Buffer;
  /** Sends through Burp's scope check and approval dialog; may block until a human answers. */
  send(req: SendInput): WireItem;
  repeater(req: SendInput, name: string): void;
  issues(): IssueWire[];
  collaboratorPayload(customData?: string): CollaboratorPayload;
  collaboratorInteractions(payloadId?: string): InteractionWire[];
  collaboratorHealth(): CollaboratorHealth;
  /** Burp's settings as Burp exports them (JSON text): all, or only the dot-separated paths. */
  config(kind: SettingsKind, paths: string[]): string;
  /** Applies a JSON fragment to Burp's settings, after approval in Burp; may block until a human answers. */
  configSet(kind: SettingsKind, json: string): void;
  /** Burp's own isInScope() for each URL, in order. */
  scopeCheck(urls: string[]): boolean[];
  /** Adds a URL to the target scope or excludes it, after approval; returns isInScope(url) afterwards. */
  scopeChange(op: 'include' | 'exclude', url: string): boolean;
}

export type SettingsKind = 'project' | 'user';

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
    return { kind: 'fixture', instanceId: 'fixture', projectId: 'fixture', description: `fixture ${this.path}`, proxyMaxId: max('proxy'), logMaxSeq: max('log'), logDropped: 0, agentPorts: [] };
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

  itemSync(id: string): WireItem | null {
    const l = this.lines.find((i) => i.id === id);
    return l ? this.wire(l) : null;
  }

  async ws(): Promise<WsWire[]> {
    return [];
  }

  wsRaw(id: string): Buffer {
    throw new BridgeError('NOT_FOUND', `no ws message ${id} in the fixture`);
  }

  private readOnly(): never {
    throw new BridgeError('NOT_AVAILABLE', 'the fixture bridge is read-only: connect Burp to send, use Repeater, Collaborator, scope or settings');
  }

  send(): WireItem {
    return this.readOnly();
  }

  repeater(): void {
    this.readOnly();
  }

  issues(): IssueWire[] {
    return [];
  }

  collaboratorPayload(): CollaboratorPayload {
    return this.readOnly();
  }

  collaboratorInteractions(): InteractionWire[] {
    return this.readOnly();
  }

  collaboratorHealth(): CollaboratorHealth {
    return this.readOnly();
  }

  config(): string {
    return this.readOnly();
  }

  configSet(): void {
    this.readOnly();
  }

  scopeCheck(): boolean[] {
    return this.readOnly();
  }

  scopeChange(): boolean {
    return this.readOnly();
  }
}

interface Connection {
  url: string;
  token: string;
}

/**
 * Talks to the Bwrp MCP extension. By default it reads ~/.bwrp/bridge.json, which the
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
      throw new BridgeError('BRIDGE_DOWN', `no ${this.file}: is Burp running with the Bwrp MCP extension loaded?`);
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
    if (res.status === 503) {
      // Turned off in Burp's Bwrp MCP tab: the extension answers, but serves nothing.
      let message = 'Bwrp MCP is turned off in Burp';
      try {
        message = (JSON.parse(body) as { message?: string }).message ?? message;
      } catch {
        /* not JSON */
      }
      throw new BridgeError('BRIDGE_DOWN', message);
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
      agentPorts: Array.isArray(m.agent_ports) ? m.agent_ports : [],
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

  /** Synchronous request; non-2xx replies become a BridgeError carrying the bridge's own code. */
  private call(method: 'GET' | 'POST', path: string, body?: Buffer, timeoutMs = this.timeoutMs): Buffer | null {
    const c = this.connection();
    let res;
    try {
      res = this.sync.request(method, c.url + path, { Authorization: `Bearer ${c.token}` }, body, timeoutMs);
    } catch (e) {
      this.conn = null;
      throw new BridgeError('BRIDGE_DOWN', (e as Error).message);
    }
    if (res.status === 401) {
      this.conn = null;
      throw new BridgeError('BRIDGE_AUTH', 'bridge rejected the token (stale bridge.json?)');
    }
    if (res.status === 404 && method === 'GET' && /^\/v1\/(items|ws)\//.test(path)) return null;
    if (res.status === 404 && /^\/v1\/(config|scope)/.test(path) && res.body.toString('utf8').includes('unknown endpoint')) {
      throw new BridgeError('NOT_AVAILABLE', 'the Bwrp MCP extension loaded in Burp is too old for scope and settings: load the current bwrp-mcp.jar in Burp (Extensions > Installed)');
    }
    if (res.status < 200 || res.status > 299) {
      let code = 'BRIDGE_ERROR';
      let message = `${method} ${path.split('?')[0]} -> HTTP ${res.status}`;
      try {
        const j = JSON.parse(res.body.toString('utf8')) as { code?: string; message?: string };
        if (j.code) code = j.code;
        if (j.message) message = j.message;
      } catch {
        /* not JSON */
      }
      throw new BridgeError(code, message);
    }
    return res.body;
  }

  private ndjson<T>(body: Buffer | null): T[] {
    return (body ?? Buffer.alloc(0))
      .toString('utf8')
      .split('\n')
      .filter((l) => l !== '')
      .map((l) => JSON.parse(l) as T);
  }

  raw(id: string, part: Part, offset: number, length: number): Buffer {
    const b = this.call('GET', `/v1/items/${encodeURIComponent(id)}/raw?part=${part}&offset=${offset}&length=${length}`);
    if (b === null) throw new BridgeError('NOT_FOUND', `${id} ${part} is no longer in Burp`);
    return b;
  }

  itemSync(id: string): WireItem | null {
    const b = this.call('GET', `/v1/items/${encodeURIComponent(id)}?inline_max=${this.inlineMax}`);
    return b === null ? null : (JSON.parse(b.toString('utf8')) as WireItem);
  }

  async ws(after: number, limit: number): Promise<WsWire[]> {
    return this.ndjson<WsWire>(Buffer.from((await this.get(`/v1/ws?after=${after}&limit=${limit}&inline_max=${this.inlineMax}`))!, 'utf8'));
  }

  wsRaw(id: string, offset: number, length: number): Buffer {
    const n = id.replace(/^w:/, '');
    const b = this.call('GET', `/v1/ws/${encodeURIComponent(n)}/raw?offset=${offset}&length=${length}`);
    if (b === null) throw new BridgeError('NOT_FOUND', `ws message ${id} is no longer in Burp`);
    return b;
  }

  private target(req: SendInput): string {
    const mode = req.http2 === undefined ? 'auto' : req.http2 ? 'h2' : 'h1';
    return `host=${encodeURIComponent(req.host)}&port=${req.port}&secure=${req.secure}&mode=${mode}`;
  }

  send(req: SendInput): WireItem {
    // Long timeout: the bridge waits for a human to approve in Burp (dialog times out at 120 s).
    const b = this.call('POST', `/v1/send?${this.target(req)}&inline_max=${this.inlineMax}`, req.raw, 180_000);
    return JSON.parse(b!.toString('utf8')) as WireItem;
  }

  repeater(req: SendInput, name: string): void {
    this.call('POST', `/v1/repeater?${this.target(req)}&name=${encodeURIComponent(name)}`, req.raw);
  }

  issues(): IssueWire[] {
    return this.ndjson<IssueWire>(this.call('GET', '/v1/issues'));
  }

  collaboratorPayload(customData?: string): CollaboratorPayload {
    const q = customData ? `?custom_data=${encodeURIComponent(customData)}` : '';
    return JSON.parse(this.call('POST', `/v1/collaborator/payload${q}`)!.toString('utf8')) as CollaboratorPayload;
  }

  collaboratorInteractions(payloadId?: string): InteractionWire[] {
    const q = payloadId ? `?payload_id=${encodeURIComponent(payloadId)}` : '';
    return this.ndjson<InteractionWire>(this.call('GET', `/v1/collaborator/interactions${q}`));
  }

  collaboratorHealth(): CollaboratorHealth {
    return JSON.parse(this.call('GET', '/v1/collaborator/health')!.toString('utf8')) as CollaboratorHealth;
  }

  config(kind: SettingsKind, paths: string[]): string {
    const q = paths.length ? `&paths=${encodeURIComponent(paths.join(','))}` : '';
    return this.call('GET', `/v1/config?kind=${kind}${q}`)!.toString('utf8');
  }

  configSet(kind: SettingsKind, json: string): void {
    // Long timeout: the bridge waits for a human to approve in Burp, as for send.
    this.call('POST', `/v1/config?kind=${kind}`, Buffer.from(json, 'utf8'), 180_000);
  }

  scopeCheck(urls: string[]): boolean[] {
    if (urls.length === 0) return [];
    return JSON.parse(this.call('POST', '/v1/scope/check', Buffer.from(urls.join('\n'), 'utf8'))!.toString('utf8')) as boolean[];
  }

  scopeChange(op: 'include' | 'exclude', url: string): boolean {
    const b = this.call('POST', `/v1/scope/${op}?url=${encodeURIComponent(url)}`, undefined, 180_000);
    return (JSON.parse(b!.toString('utf8')) as { in_scope: boolean }).in_scope;
  }
}
