// Evidence store: one SQLite file per Burp project, ~/.bwrp/projects/<key>/evidence.db
// (WAL mode, 0600). Bytes are kept exactly as the bridge sent them. Item metadata and
// heads are loaded into memory on open; bodies stay on disk and are read on access, so a
// multi-GB history costs little RAM. A store without a root uses an in-memory database
// (tests, fixture demo) through the same code path.

import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { StatementSync } from 'node:sqlite';
import { bodyOffset } from './bridge.ts';
import type { Bridge, InteractionWire, IssueWire, Stream, WireItem, WsWire } from './bridge.ts';

export interface Message {
  /** True size in bytes of the whole message. */
  len: number;
  /** Index of the first body byte. */
  bodyOffset: number;
  /** Start line, e.g. "POST /x HTTP/1.1" or "HTTP/2 200". */
  line: string;
  /** Headers as sent, in order. Parsed from CRLF or bare-LF heads alike. */
  headers: [string, string][];
  /** Raw head bytes (start line, headers, blank line), original line endings kept. */
  head: Buffer;
  /** Body bytes, or null when the bridge deferred a large message (read by range on demand). */
  body: Buffer | null;
  deferred: boolean;
}

export interface StoredItem {
  /** Local insertion order across both streams; used for afterId. */
  seq: number;
  id: string;
  source: string;
  time: string;
  timeMs: number;
  host: string;
  port: number;
  secure: boolean;
  method: string;
  path: string;
  status: number | null;
  mime: string | null;
  edited: boolean;
  notes: string | null;
  /** "agent" when the AI agent sent it (Burp's agent listener port, or burp.send), else null. */
  agent: string | null;
  /** False while Burp still waits for the response; sync re-fetches it. */
  complete: boolean;
  req: Message;
  resp: Message | null;
}

export interface WsItem {
  seq: number;
  id: string;
  time: string;
  timeMs: number;
  wsId: number;
  direction: 'client_to_server' | 'server_to_client';
  host: string;
  port: number;
  secure: boolean;
  path: string;
  edited: boolean;
  len: number;
  deferred: boolean;
  /** Payload bytes, read from the database on access; null when deferred (over 1 MiB). */
  payload: Buffer | null;
}

export function sha256(b: Buffer): string {
  return createHash('sha256').update(b).digest('hex');
}

/** Start line and headers of a raw head (CRLF or bare LF). */
export function headInfo(head: Buffer): { line: string; headers: [string, string][] } {
  const lines = head.toString('latin1').split(/\r?\n/);
  const headers: [string, string][] = [];
  for (const l of lines.slice(1)) {
    const c = l.indexOf(':');
    if (c > 0) headers.push([l.slice(0, c), l.slice(c + 1).trim()]);
  }
  return { line: lines[0] ?? '', headers };
}

/** Splits a whole raw HTTP message into head and body without changing a byte. */
export function parseMessage(raw: Buffer): Message {
  const off = bodyOffset(raw);
  const head = raw.subarray(0, off);
  return { len: raw.length, bodyOffset: off, ...headInfo(head), head, body: raw.subarray(off), deferred: false };
}

/** A deferred message: only its head is here; the body stays in Burp until read. */
export function deferredMessage(head: Buffer, len: number, off: number): Message {
  return { len, bodyOffset: off, ...headInfo(head), head, body: null, deferred: true };
}

/** How long sync keeps re-fetching an item that has no response yet. */
const PENDING_GIVE_UP_MS = 5 * 60_000;
const PENDING_REFETCH_PER_SYNC = 50;
const SCHEMA_VERSION = 4;
/**
 * Items asked of the bridge per sync request: its maximum. Each proxy page costs one pass of
 * Montoya over the whole history, so fewer, larger pages make a first sync faster.
 */
const SYNC_PAGE = 1000;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS items (
  seq INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL,
  time TEXT NOT NULL,
  time_ms INTEGER NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  secure INTEGER NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER,
  mime TEXT,
  edited INTEGER NOT NULL,
  complete INTEGER NOT NULL,
  notes TEXT,
  agent TEXT,
  req_len INTEGER NOT NULL,
  req_body_offset INTEGER NOT NULL,
  req_deferred INTEGER NOT NULL,
  resp_len INTEGER,
  resp_body_offset INTEGER,
  resp_deferred INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS items_host ON items (host);
CREATE INDEX IF NOT EXISTS items_time ON items (time_ms);
-- One row per message, keyed seq*2 (request) / seq*2+1 (response): an integer rowid lookup.
-- head comes first, so reading it never touches the overflow pages of a large body.
CREATE TABLE IF NOT EXISTS msgs (
  key INTEGER PRIMARY KEY,
  head BLOB NOT NULL,
  body BLOB
);
CREATE TABLE IF NOT EXISTS ws (
  seq INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  time TEXT NOT NULL,
  time_ms INTEGER NOT NULL,
  ws_id INTEGER NOT NULL,
  direction TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  secure INTEGER NOT NULL,
  path TEXT NOT NULL,
  edited INTEGER NOT NULL,
  payload_len INTEGER NOT NULL,
  payload_deferred INTEGER NOT NULL,
  payload BLOB
);
CREATE TABLE IF NOT EXISTS issues (
  key TEXT PRIMARY KEY,
  first_seen TEXT NOT NULL,
  json TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS interactions (
  key TEXT PRIMARY KEY,
  payload_id TEXT NOT NULL,
  time TEXT NOT NULL,
  json TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS runs (
  run_id INTEGER PRIMARY KEY,
  time TEXT NOT NULL,
  code TEXT NOT NULL,
  ok INTEGER NOT NULL,
  stdout TEXT NOT NULL,
  result TEXT,
  error TEXT,
  stats TEXT NOT NULL
);
`;

/** v1/v2 kept messages in a WITHOUT ROWID table keyed by (item_id, part), slow for large blobs. */
function migrateToV3(db: DatabaseSync): void {
  const has = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'blobs'").get();
  if (!has) return;
  db.exec('BEGIN');
  try {
    db.exec(`INSERT OR REPLACE INTO msgs (key, head, body)
      SELECT i.seq * 2 + (b.part = 'resp'), b.head, b.body FROM blobs b JOIN items i ON i.id = b.item_id`);
    db.exec('DROP TABLE blobs');
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
  db.exec('VACUUM');
}

/** v4 adds the agent label. Rows synced before it carry none, except the agent's own sends. */
function migrateToV4(db: DatabaseSync): void {
  const cols = db.prepare('PRAGMA table_info(items)').all() as Row[];
  if (cols.some((c) => c.name === 'agent')) return;
  db.exec('ALTER TABLE items ADD COLUMN agent TEXT');
  db.exec("UPDATE items SET agent = 'agent' WHERE source = 'bwrp'");
}

export interface RunRecord {
  code: string;
  ok: boolean;
  stdout: string;
  result: unknown;
  error?: unknown;
  stats: unknown;
}

/** File-safe, collision-resistant directory name for a Burp project id. */
export function projectKey(projectId: string): string {
  const clean = (projectId || 'default').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 48);
  return `${clean}-${createHash('sha256').update(projectId).digest('hex').slice(0, 8)}`;
}

interface Split {
  head: Buffer;
  body: Buffer | null;
  len: number;
  off: number;
  deferred: boolean;
}

function split(w: WireItem, part: 'req' | 'resp'): Split | null {
  const p = part === 'req'
    ? { len: w.req_len, off: w.req_body_offset, deferred: w.req_deferred, b64: w.req_b64, head: w.req_head_b64 }
    : { len: w.resp_len, off: w.resp_body_offset, deferred: w.resp_deferred, b64: w.resp_b64, head: w.resp_head_b64 };
  if (p.deferred) return { head: Buffer.from(p.head ?? '', 'base64'), body: null, len: p.len ?? 0, off: p.off ?? 0, deferred: true };
  if (p.b64 === null) return null;
  const raw = Buffer.from(p.b64, 'base64');
  const off = bodyOffset(raw);
  return { head: raw.subarray(0, off), body: raw.subarray(off), len: raw.length, off, deferred: false };
}

const buf = (u: Uint8Array) => Buffer.from(u.buffer, u.byteOffset, u.byteLength);

type Row = Record<string, string | number | null | Uint8Array>;

export class Store {
  private readonly root: string | null;
  private db: DatabaseSync | null = null;
  private stmts: Record<string, StatementSync> = {};
  private byId = new Map<string, StoredItem>();
  private ordered: StoredItem[] = [];
  private cursors: Record<Stream | 'ws', number> = { proxy: 0, log: 0, ws: 0 };
  private wsList: WsItem[] = [];
  private projectId: string | null = null;
  private instanceId: string | null = null;
  private pending = new Set<string>();
  /** Path of the open database file, or ":memory:". */
  dbPath: string | null = null;
  /** Log entries Burp dropped before we synced them (reported by the bridge). */
  logDropped = 0;

  /** root: directory holding projects/<key>/evidence.db; omit for an in-memory database. */
  constructor(opts: { root?: string | null } = {}) {
    this.root = opts.root ?? null;
  }

  get size(): number {
    return this.ordered.length;
  }

  all(): readonly StoredItem[] {
    return this.ordered;
  }

  get(id: string): StoredItem | undefined {
    return this.byId.get(id);
  }

  close(): void {
    this.db?.close();
    this.db = null;
  }

  private open(projectId: string): void {
    this.close();
    this.byId = new Map();
    this.ordered = [];
    this.pending = new Set();
    this.wsList = [];
    let path = ':memory:';
    if (this.root) {
      const dir = join(this.root, 'projects', projectKey(projectId));
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      path = join(dir, 'evidence.db');
    }
    const fresh = path === ':memory:' || !existsSync(path);
    const db = new DatabaseSync(path);
    if (path !== ':memory:') {
      chmodSync(path, 0o600);
      db.exec('PRAGMA journal_mode = WAL');
    }
    // Reads of large bodies go through the OS page cache instead of copies into SQLite's own.
    db.exec('PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL; PRAGMA cache_size = -65536; PRAGMA mmap_size = 8589934592; PRAGMA temp_store = MEMORY;');
    db.exec(SCHEMA);
    const version = (db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as Row | undefined)?.value;
    if (version !== undefined && Number(version) > SCHEMA_VERSION) throw new Error(`${path} has schema ${version}; this build reads up to ${SCHEMA_VERSION}`);
    if (version !== undefined && Number(version) < 3) {
      // Keep a consistent copy of the old file before changing its layout (runs are not re-syncable).
      if (path !== ':memory:') {
        const backup = `${path}.v${version}.bak`;
        if (!existsSync(backup)) {
          db.exec(`VACUUM INTO '${backup.replace(/'/g, "''")}'`);
          chmodSync(backup, 0o600);
        }
      }
      migrateToV3(db);
    }
    if (version !== undefined && Number(version) < 4) migrateToV4(db);
    db.prepare("INSERT OR REPLACE INTO meta VALUES ('schema_version', ?)").run(String(SCHEMA_VERSION));
    if (fresh) db.prepare("INSERT OR REPLACE INTO meta VALUES ('project_id', ?)").run(projectId);
    this.db = db;
    this.dbPath = path;
    this.projectId = projectId;
    this.stmts = {
      upsertItem: db.prepare(`INSERT INTO items (id, source, time, time_ms, host, port, secure, method, path, status, mime, edited, complete, notes, agent,
          req_len, req_body_offset, req_deferred, resp_len, resp_body_offset, resp_deferred)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET source = excluded.source, time = excluded.time, time_ms = excluded.time_ms, host = excluded.host,
          port = excluded.port, secure = excluded.secure, method = excluded.method, path = excluded.path, status = excluded.status,
          mime = excluded.mime, edited = excluded.edited, complete = excluded.complete, notes = excluded.notes, agent = excluded.agent,
          req_len = excluded.req_len, req_body_offset = excluded.req_body_offset, req_deferred = excluded.req_deferred,
          resp_len = excluded.resp_len, resp_body_offset = excluded.resp_body_offset, resp_deferred = excluded.resp_deferred
        RETURNING seq`),
      putMsg: db.prepare('INSERT OR REPLACE INTO msgs (key, head, body) VALUES (?, ?, ?)'),
      dropMsg: db.prepare('DELETE FROM msgs WHERE key = ?'),
      head: db.prepare('SELECT head FROM msgs WHERE key = ?'),
      body: db.prepare('SELECT body FROM msgs WHERE key = ?'),
      setMeta: db.prepare('INSERT OR REPLACE INTO meta VALUES (?, ?)'),
      run: db.prepare('INSERT INTO runs (time, code, ok, stdout, result, error, stats) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING run_id'),
      upsertWs: db.prepare(`INSERT INTO ws (id, time, time_ms, ws_id, direction, host, port, secure, path, edited, payload_len, payload_deferred, payload)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET edited = excluded.edited RETURNING seq`),
      wsPayload: db.prepare('SELECT payload FROM ws WHERE id = ?'),
      putIssue: db.prepare(`INSERT INTO issues (key, first_seen, json) VALUES (?, ?, ?) ON CONFLICT (key) DO UPDATE SET json = excluded.json`),
      issues: db.prepare('SELECT key, first_seen, json FROM issues ORDER BY first_seen, key'),
      putInteraction: db.prepare('INSERT OR IGNORE INTO interactions (key, payload_id, time, json) VALUES (?, ?, ?, ?)'),
      interactions: db.prepare('SELECT json FROM interactions ORDER BY time, key'),
    };
    this.load();
  }

  private load(): void {
    const db = this.db!;
    const meta = new Map((db.prepare('SELECT key, value FROM meta').all() as Row[]).map((r) => [String(r.key), String(r.value)]));
    this.cursors = { proxy: Number(meta.get('cursor_proxy') ?? 0), log: Number(meta.get('cursor_log') ?? 0), ws: Number(meta.get('cursor_ws') ?? 0) };
    for (const r of db.prepare('SELECT seq, id, time, time_ms, ws_id, direction, host, port, secure, path, edited, payload_len, payload_deferred FROM ws ORDER BY seq').iterate() as Iterable<Row>) {
      this.wsList.push(this.wsItem(r));
    }
    this.instanceId = meta.get('instance_id') ?? null;
    // Metadata only: heads and bodies stay on disk until something reads them.
    for (const r of db.prepare('SELECT * FROM items ORDER BY seq').iterate() as Iterable<Row>) {
      const id = String(r.id);
      const seq = Number(r.seq);
      const msg = (part: 'req' | 'resp'): Message | null => {
        if (r[`${part}_len`] === null) return null;
        return this.message(seq, part, Number(r[`${part}_len`]), Number(r[`${part}_body_offset`]), r[`${part}_deferred`] === 1);
      };
      const item: StoredItem = {
        seq,
        id,
        source: String(r.source),
        time: String(r.time),
        timeMs: Number(r.time_ms),
        host: String(r.host),
        port: Number(r.port),
        secure: r.secure === 1,
        method: String(r.method),
        path: String(r.path),
        status: r.status === null ? null : Number(r.status),
        mime: r.mime === null ? null : String(r.mime),
        edited: r.edited === 1,
        notes: r.notes === null ? null : String(r.notes),
        agent: r.agent === null || r.agent === undefined ? null : String(r.agent),
        complete: r.complete === 1,
        req: msg('req')!,
        resp: msg('resp'),
      };
      this.byId.set(id, item);
      this.ordered.push(item);
      if (!item.complete) this.pending.add(id);
    }
  }

  /** A message whose head and body are read from the database on each access (never held in memory). */
  private message(seq: number, part: 'req' | 'resp', len: number, off: number, deferred: boolean): Message {
    const stmts = () => this.stmts;
    const key = seq * 2 + (part === 'resp' ? 1 : 0);
    const head = (): Buffer => {
      const row = stmts().head.get(key) as Row | undefined;
      return row ? buf(row.head as Uint8Array) : Buffer.alloc(0);
    };
    return {
      len,
      bodyOffset: off,
      deferred,
      get head(): Buffer {
        return head();
      },
      get line(): string {
        return headInfo(head()).line;
      },
      get headers(): [string, string][] {
        return headInfo(head()).headers;
      },
      get body(): Buffer | null {
        if (deferred) return null;
        const row = stmts().body.get(key) as Row | undefined;
        return row?.body ? buf(row.body as Uint8Array) : Buffer.alloc(0);
      },
    };
  }

  private upsert(w: WireItem): { item: StoredItem; isNew: boolean } {
    const req = split(w, 'req')!;
    const resp = split(w, 'resp');
    const row = this.stmts.upsertItem.get(
      w.id, w.source, w.time, Date.parse(w.time), w.host.toLowerCase(), w.port, w.secure ? 1 : 0, w.method.toUpperCase(), w.path,
      w.status, w.mime, w.edited ? 1 : 0, w.complete ? 1 : 0, w.notes, w.agent ?? null,
      req.len, req.off, req.deferred ? 1 : 0, resp?.len ?? null, resp?.off ?? null, resp?.deferred ? 1 : 0,
    ) as Row;
    const seq = Number(row.seq);
    this.stmts.putMsg.run(seq * 2, req.head, req.body);
    if (resp) this.stmts.putMsg.run(seq * 2 + 1, resp.head, resp.body);
    else this.stmts.dropMsg.run(seq * 2 + 1);
    const item: StoredItem = {
      seq,
      id: w.id,
      source: w.source,
      time: w.time,
      timeMs: Date.parse(w.time),
      host: w.host.toLowerCase(),
      port: w.port,
      secure: w.secure,
      method: w.method.toUpperCase(),
      path: w.path,
      status: w.status,
      mime: w.mime,
      edited: w.edited,
      notes: w.notes,
      agent: w.agent ?? null,
      complete: w.complete,
      req: this.message(seq, 'req', req.len, req.off, req.deferred),
      resp: resp ? this.message(seq, 'resp', resp.len, resp.off, resp.deferred) : null,
    };
    const old = this.byId.get(w.id);
    this.byId.set(w.id, item);
    if (old) this.ordered[this.ordered.indexOf(old)] = item;
    else this.ordered.push(item);
    if (w.complete) this.pending.delete(w.id);
    else this.pending.add(w.id);
    return { item, isNew: !old };
  }

  private wsItem(r: Row): WsItem {
    const stmts = () => this.stmts;
    const id = String(r.id);
    const deferred = r.payload_deferred === 1;
    return {
      seq: Number(r.seq),
      id,
      time: String(r.time),
      timeMs: Number(r.time_ms),
      wsId: Number(r.ws_id),
      direction: String(r.direction) as WsItem['direction'],
      host: String(r.host),
      port: Number(r.port),
      secure: r.secure === 1,
      path: String(r.path),
      edited: r.edited === 1,
      len: Number(r.payload_len),
      deferred,
      get payload(): Buffer | null {
        if (deferred) return null;
        const row = stmts().wsPayload.get(id) as Row | undefined;
        return row?.payload ? buf(row.payload as Uint8Array) : Buffer.alloc(0);
      },
    };
  }

  private upsertWs(w: WsWire): void {
    const payload = w.payload_b64 === null ? null : Buffer.from(w.payload_b64, 'base64');
    const host = w.host.toLowerCase();
    const row = this.stmts.upsertWs.get(w.id, w.time, Date.parse(w.time), w.ws_id, w.direction, host, w.port, w.secure ? 1 : 0, w.path, w.edited ? 1 : 0, w.payload_len, w.payload_deferred ? 1 : 0, payload) as Row;
    if (!this.wsList.some((m) => m.id === w.id)) {
      this.wsList.push(this.wsItem({ seq: row.seq, id: w.id, time: w.time, time_ms: Date.parse(w.time), ws_id: w.ws_id, direction: w.direction, host, port: w.port, secure: w.secure ? 1 : 0, path: w.path, edited: w.edited ? 1 : 0, payload_len: w.payload_len, payload_deferred: w.payload_deferred ? 1 : 0 }));
    }
  }

  wsMessages(): readonly WsItem[] {
    return this.wsList;
  }

  /** Stores one item fetched outside sync (a bwrp send, Scanner evidence). */
  put(w: WireItem): StoredItem {
    this.requireOpen();
    return this.transaction(() => this.upsert(w).item);
  }

  /** Stores the current Scanner issues; returns them with first-seen times. */
  putIssues(list: IssueWire[]): (IssueWire & { first_seen: string })[] {
    this.requireOpen();
    const now = new Date().toISOString();
    this.transaction(() => {
      for (const i of list) this.stmts.putIssue.run(i.key, now, JSON.stringify(i));
    });
    return (this.stmts.issues.all() as Row[]).map((r) => ({ ...(JSON.parse(String(r.json)) as IssueWire), first_seen: String(r.first_seen) }));
  }

  /** Stores Collaborator interactions (Burp may hand each one out only once); returns all stored ones. */
  putInteractions(list: InteractionWire[]): InteractionWire[] {
    this.requireOpen();
    this.transaction(() => {
      for (const i of list) {
        const key = createHash('sha256').update(JSON.stringify([i.id, i.type, i.time, i.client_ip, i.client_port])).digest('hex').slice(0, 24);
        this.stmts.putInteraction.run(key, i.id, i.time, JSON.stringify(i));
      }
    });
    return (this.stmts.interactions.all() as Row[]).map((r) => JSON.parse(String(r.json)) as InteractionWire);
  }

  private requireOpen(): void {
    if (!this.db) throw Object.assign(new Error('no Burp project is open yet'), { code: 'BRIDGE_DOWN' });
  }

  private transaction<T>(fn: () => T): T {
    this.db!.exec('BEGIN');
    try {
      const r = fn();
      this.db!.exec('COMMIT');
      return r;
    } catch (e) {
      this.db!.exec('ROLLBACK');
      throw e;
    }
  }

  /** Pulls everything new from the bridge, then re-fetches items still waiting for a response. */
  async sync(bridge: Bridge): Promise<number> {
    const meta = await bridge.meta();
    if (this.db === null || meta.projectId !== this.projectId) this.open(meta.projectId);
    if (this.instanceId !== null && meta.instanceId !== this.instanceId) {
      // Extension reloaded: its traffic log restarts at 1; ids carry the instance, so old rows stay valid.
      this.cursors.log = 0;
    }
    this.instanceId = meta.instanceId;
    this.logDropped = meta.logDropped;

    let added = 0;
    let unordered = false;
    const lastSeq = () => this.ordered.at(-1)?.seq ?? 0;
    for (const stream of ['proxy', 'log'] as const) {
      for (;;) {
        const batch = await bridge.history(stream, this.cursors[stream], SYNC_PAGE);
        if (batch.length === 0) break;
        this.transaction(() => {
          for (const w of batch) {
            const before = lastSeq();
            const { item, isNew } = this.upsert(w);
            if (isNew) {
              added++;
              if (item.seq < before) unordered = true; // another bwrp process inserted it first
            }
            this.cursors[stream] = Math.max(this.cursors[stream], w.cursor);
          }
          this.stmts.setMeta.run(`cursor_${stream}`, String(this.cursors[stream]));
          this.stmts.setMeta.run('instance_id', meta.instanceId);
        });
      }
    }
    this.stmts.setMeta.run('instance_id', meta.instanceId);

    for (;;) {
      const batch = await bridge.ws(this.cursors.ws, SYNC_PAGE);
      if (batch.length === 0) break;
      this.transaction(() => {
        for (const w of batch) {
          this.upsertWs(w);
          this.cursors.ws = Math.max(this.cursors.ws, w.cursor);
        }
        this.stmts.setMeta.run('cursor_ws', String(this.cursors.ws));
      });
    }

    const now = Date.now();
    let refetched = 0;
    for (const id of [...this.pending]) {
      if (refetched >= PENDING_REFETCH_PER_SYNC) break;
      const cur = this.byId.get(id);
      if (!cur || now - cur.timeMs > PENDING_GIVE_UP_MS) {
        this.pending.delete(id); // stays incomplete: no response ever arrived
        continue;
      }
      refetched++;
      const w = await bridge.item(id);
      if (w) this.transaction(() => this.upsert(w));
    }
    if (unordered) this.ordered.sort((a, b) => a.seq - b.seq);
    return added;
  }

  /** Records one execute() run; returns its id, or null when no project is open yet. */
  recordRun(r: RunRecord): number | null {
    if (!this.db) return null;
    const row = this.stmts.run.get(
      new Date().toISOString(), r.code, r.ok ? 1 : 0, r.stdout,
      r.result === undefined || r.result === null ? null : JSON.stringify(r.result),
      r.error === undefined ? null : JSON.stringify(r.error), JSON.stringify(r.stats),
    ) as Row;
    return Number(row.run_id);
  }

  /** One recorded run, for citing the exact script behind a finding. */
  run(runId: number): Record<string, unknown> | null {
    if (!this.db) return null;
    const r = this.db.prepare('SELECT * FROM runs WHERE run_id = ?').get(runId) as Row | undefined;
    if (!r) return null;
    return { run_id: r.run_id, time: r.time, ok: r.ok === 1, code: r.code, stdout: r.stdout, result: r.result === null ? null : JSON.parse(String(r.result)), error: r.error === null ? null : JSON.parse(String(r.error)), stats: JSON.parse(String(r.stats)) };
  }
}
