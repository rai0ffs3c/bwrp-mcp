// A fake Bwrp MCP extension speaking the extension's wire protocol
// (extension/src/main/kotlin/bwrp/bridge/BridgeServer.kt), for HttpBridge and action tests.

import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { InteractionWire, IssueWire, WireItem, WsWire } from '../src/bridge.ts';

export function wire(id: string, cursor: number, source: string, complete = true, host = 'app.example.com', raw?: string, encoding: BufferEncoding = 'utf8'): WireItem {
  const req = Buffer.from(raw ?? `GET /${id} HTTP/1.1\r\nHost: ${host}\r\n\r\n`, encoding);
  const resp = Buffer.from('HTTP/1.1 200 OK\r\n\r\nok');
  const off = req.indexOf('\r\n\r\n') + 4;
  return {
    id,
    cursor,
    source,
    time: new Date().toISOString(),
    host,
    port: 443,
    secure: true,
    method: req.toString('latin1').split(' ')[0],
    path: req.toString('latin1').split(' ')[1] ?? '/',
    status: complete ? 200 : null,
    mime: complete ? 'HTML' : null,
    edited: false,
    complete,
    req_len: req.length,
    req_body_offset: off,
    req_deferred: false,
    req_b64: req.toString('base64'),
    req_head_b64: null,
    resp_len: complete ? resp.length : null,
    resp_body_offset: complete ? 19 : null,
    resp_deferred: false,
    resp_b64: complete ? resp.toString('base64') : null,
    resp_head_b64: null,
    notes: null,
    agent: null,
  };
}

export function wsWire(n: number, payload: string, inlineMax = 1 << 20, direction: WsWire['direction'] = 'client_to_server'): WsWire {
  const p = Buffer.from(payload);
  return {
    id: `w:${n}`,
    cursor: n,
    time: new Date(Date.UTC(2026, 11, 15, 10, 0, n)).toISOString(),
    ws_id: 1,
    direction,
    host: 'chat.example.com',
    port: 443,
    secure: true,
    path: '/socket',
    listener_port: 8080,
    edited: false,
    payload_len: p.length,
    payload_deferred: p.length > inlineMax,
    payload_b64: p.length > inlineMax ? null : p.toString('base64'),
  };
}

const body = (req: IncomingMessage) =>
  new Promise<Buffer>((resolve) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });

/** Burp-style import: objects merge key by key, anything else (arrays included) is replaced. */
function merge(into: Record<string, unknown>, from: Record<string, unknown>) {
  for (const [k, v] of Object.entries(from)) {
    const cur = into[k];
    if (v && typeof v === 'object' && !Array.isArray(v) && cur && typeof cur === 'object' && !Array.isArray(cur)) merge(cur as Record<string, unknown>, v as Record<string, unknown>);
    else into[k] = v;
  }
}

export class FakeBridge {
  token = 'secret-token';
  instance = 'aaaa0001';
  proxy: WireItem[] = [];
  log: WireItem[] = [];
  wsMessages: WsWire[] = [];
  wsPayloads = new Map<string, Buffer>();
  issueList: IssueWire[] = [];
  evidence = new Map<string, WireItem>();
  /** Interactions handed out on the next poll only, like a Collaborator client that drains. */
  interactionQueue: InteractionWire[] = [];
  /** What /v1/send answers: "allow", or an error code (OUT_OF_SCOPE, DENIED, ...). */
  sendDecision = 'allow';
  /** Simulated time a human takes to approve. */
  approvalDelayMs = 0;
  /** What /v1/collaborator/health reports. */
  pollingResolves: boolean | null = true;
  /** Simple-mode scope prefixes, as Burp's isInScope() would apply them. */
  scopeInclude: string[] = ['https://app.example.com/'];
  scopeExclude: string[] = [];
  /** Project and user settings as Burp would export them. */
  settings: Record<'project' | 'user', Record<string, unknown>> = {
    project: { proxy: { request_listeners: [{ listen_mode: 'loopback_only', listener_port: 8080, running: true }] } },
    user: { proxy: { upstream: { servers: [{ enabled: true, destination_host: '*', proxy_host: 'up.example', auth_type: 'basic', password: 'hunter2', username: 'me' }] } } },
  };
  /** What settings and scope changes answer: "allow", or an error code (DENIED, FORBIDDEN_SETTING, ...). */
  changeDecision = 'allow';
  /** The Bwrp MCP tab's Enabled switch: off answers every call with 503 BRIDGE_DOWN. */
  enabled = true;
  changes: { kind: string; body: string }[] = [];
  sent: { query: URLSearchParams; raw: Buffer }[] = [];
  repeaterTabs: { query: URLSearchParams; raw: Buffer }[] = [];
  requests: string[] = [];
  private server: Server | null = null;
  port = 0;

  async start(port = 0) {
    this.server = createServer((req, res) => void this.route(req, res));
    await new Promise<void>((r) => this.server!.listen(port, '127.0.0.1', r));
    this.port = (this.server!.address() as { port: number }).port;
    return this;
  }

  private async route(req: IncomingMessage, res: ServerResponse) {
    this.requests.push(req.url ?? '');
    if (req.headers.authorization !== `Bearer ${this.token}`) {
      res.writeHead(401).end('{"ok":false,"code":"UNAUTHORIZED"}');
      return;
    }
    if (!this.enabled) {
      res.writeHead(503).end('{"ok":false,"code":"BRIDGE_DOWN","message":"Bwrp MCP is turned off in Burp (Bwrp MCP tab > Enabled)"}');
      return;
    }
    const u = new URL(req.url ?? '/', 'http://x');
    const p = u.pathname;
    const nd = (xs: unknown[]) => {
      res.setHeader('Content-Type', 'application/x-ndjson');
      res.end(xs.map((x) => JSON.stringify(x) + '\n').join(''));
    };
    const err = (status: number, code: string, message = code) => res.writeHead(status).end(JSON.stringify({ ok: false, code, message }));
    if (req.method === 'POST') {
      const raw = await body(req);
      if (p === '/v1/send') {
        await new Promise((r) => setTimeout(r, this.approvalDelayMs));
        if (this.sendDecision !== 'allow') return err(403, this.sendDecision, `refused: ${this.sendDecision}`);
        this.sent.push({ query: u.searchParams, raw });
        const host = u.searchParams.get('host')!;
        const item = wire(`x:${this.instance}.${this.log.length + 1}`, this.log.length + 1, 'bwrp', true, host, raw.toString('latin1'), 'latin1');
        this.log.push(item);
        return res.end(JSON.stringify(item));
      }
      if (p === '/v1/repeater') {
        this.repeaterTabs.push({ query: u.searchParams, raw });
        return res.end('{"ok":true}');
      }
      if (p === '/v1/scope/check') {
        const urls = raw.toString('utf8').split('\n').filter((x) => x !== '');
        return res.end(JSON.stringify(urls.map((x) => this.inScope(x))));
      }
      if (p === '/v1/scope/include' || p === '/v1/scope/exclude') {
        await new Promise((r) => setTimeout(r, this.approvalDelayMs));
        if (this.changeDecision !== 'allow') return err(403, this.changeDecision, `refused: ${this.changeDecision}`);
        const target = u.searchParams.get('url')!;
        (p.endsWith('include') ? this.scopeInclude : this.scopeExclude).push(target);
        this.changes.push({ kind: p, body: target });
        return res.end(JSON.stringify({ ok: true, in_scope: this.inScope(target) }));
      }
      if (p === '/v1/config') {
        await new Promise((r) => setTimeout(r, this.approvalDelayMs));
        if (this.changeDecision !== 'allow') return err(403, this.changeDecision, `refused: ${this.changeDecision}`);
        const kind = u.searchParams.get('kind') === 'user' ? 'user' : 'project';
        this.changes.push({ kind, body: raw.toString('utf8') });
        merge(this.settings[kind], JSON.parse(raw.toString('utf8')) as Record<string, unknown>);
        return res.end('{"ok":true}');
      }
      if (p === '/v1/collaborator/payload') {
        return res.end(JSON.stringify({ payload: 'abc123.oastify.com', id: 'abc123', server: 'oastify.com', custom_data: u.searchParams.get('custom_data') }));
      }
      return err(404, 'NOT_FOUND');
    }
    if (p === '/v1/meta') {
      return res.end(JSON.stringify({ kind: 'burp', instance_id: this.instance, project_id: 'proj', project_name: 'test', burp_version: 'fake', proxy_max_id: this.proxy.length, log_max_seq: this.log.length, log_dropped: 0 }));
    }
    if (p === '/v1/history') {
      const after = Number(u.searchParams.get('after'));
      const limit = Number(u.searchParams.get('limit'));
      const src = u.searchParams.get('stream') === 'proxy' ? this.proxy : this.log;
      return nd(src.filter((i) => i.cursor > after).slice(0, limit));
    }
    if (p === '/v1/ws') {
      const after = Number(u.searchParams.get('after'));
      return nd(this.wsMessages.filter((m) => m.cursor > after));
    }
    if (p.startsWith('/v1/ws/') && p.endsWith('/raw')) {
      const id = 'w:' + p.slice('/v1/ws/'.length, -'/raw'.length);
      const b = this.wsPayloads.get(id);
      if (!b) return err(404, 'NOT_FOUND');
      const off = Number(u.searchParams.get('offset') ?? 0);
      return res.end(b.subarray(off, off + Number(u.searchParams.get('length') ?? b.length)));
    }
    if (p === '/v1/issues') return nd(this.issueList);
    if (p === '/v1/config') {
      const kind = u.searchParams.get('kind') === 'user' ? 'user' : 'project';
      const all: Record<string, unknown> = kind === 'project'
        ? { ...this.settings.project, target: { scope: { advanced_mode: false, include: this.scopeInclude.map((prefix) => ({ enabled: true, prefix })), exclude: this.scopeExclude.map((prefix) => ({ enabled: true, prefix })) } } }
        : this.settings.user;
      const paths = (u.searchParams.get('paths') ?? '').split(',').filter((x) => x !== '');
      if (!paths.length) return res.end(JSON.stringify(all));
      const out: Record<string, unknown> = {};
      for (const path of paths) {
        const keys = path.split('.');
        let v: unknown = all;
        for (const k of keys) v = (v as Record<string, unknown> | undefined)?.[k];
        if (v === undefined) continue;
        let o = out;
        keys.slice(0, -1).forEach((k) => (o = (o[k] ??= {}) as Record<string, unknown>));
        o[keys[keys.length - 1]] = v;
      }
      return res.end(JSON.stringify(out));
    }
    if (p === '/v1/collaborator/health') {
      return res.end(JSON.stringify({ server: 'oastify.com', polling_host: 'polling.oastify.com', polling_resolves: this.pollingResolves, detail: this.pollingResolves === false ? 'java.net.UnknownHostException: polling.oastify.com' : null }));
    }
    if (p === '/v1/collaborator/interactions') {
      const id = u.searchParams.get('payload_id');
      const out = this.interactionQueue.filter((i) => !id || i.id === id);
      this.interactionQueue = this.interactionQueue.filter((i) => !out.includes(i));
      return nd(out);
    }
    if (p.startsWith('/v1/items/')) {
      const rest = decodeURIComponent(p.slice('/v1/items/'.length));
      const id = rest.endsWith('/raw') ? rest.slice(0, -4) : rest;
      const item = [...this.proxy, ...this.log].find((i) => i.id === id) ?? this.evidence.get(id);
      if (!item) return err(404, 'NOT_FOUND');
      if (!rest.endsWith('/raw')) return res.end(JSON.stringify(item));
      const part = u.searchParams.get('part') === 'resp' ? item.resp_b64 : item.req_b64;
      const b = Buffer.from(part ?? '', 'base64');
      const off = Number(u.searchParams.get('offset') ?? 0);
      return res.end(b.subarray(off, off + Number(u.searchParams.get('length') ?? b.length)));
    }
    return err(404, 'NOT_FOUND');
  }

  get url() {
    return `http://127.0.0.1:${this.port}`;
  }

  private inScope(x: string): boolean {
    return this.scopeInclude.some((pre) => x.startsWith(pre)) && !this.scopeExclude.some((pre) => x.startsWith(pre));
  }

  async stop() {
    this.server?.closeAllConnections();
    await new Promise((r) => (this.server?.listening ? this.server.close(r) : r(undefined)));
  }
}

/** A FakeBridge in a child process (see fake-bridge-proc.ts), driven over IPC. */
export class RemoteFake {
  url = '';
  token = '';
  private child: import('node:child_process').ChildProcess | null = null;
  private seq = 0;
  private waiting = new Map<number, (m: { value?: unknown }) => void>();

  static async start(): Promise<RemoteFake> {
    const { fork } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const r = new RemoteFake();
    const child = fork(fileURLToPath(new URL('./fake-bridge-proc.ts', import.meta.url)), [], { execArgv: [], stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
    r.child = child;
    await new Promise<void>((resolve) => {
      child.on('message', (m: { id: number; ready?: boolean; url?: string; token?: string; value?: unknown }) => {
        if (m.ready) {
          r.url = m.url!;
          r.token = m.token!;
          resolve();
        } else r.waiting.get(m.id)?.(m);
      });
    });
    return r;
  }

  private call(msg: object): Promise<{ value?: unknown }> {
    const id = ++this.seq;
    return new Promise((resolve) => {
      this.waiting.set(id, resolve);
      this.child!.send({ id, ...msg });
    });
  }

  async set(patch: Record<string, unknown>): Promise<void> {
    await this.call({ op: 'set', patch });
  }

  async get<T>(key: string): Promise<T> {
    return (await this.call({ op: 'get', key })).value as T;
  }

  async stop(): Promise<void> {
    if (!this.child || this.child.exitCode !== null) return;
    await this.call({ op: 'stop' });
  }
}
