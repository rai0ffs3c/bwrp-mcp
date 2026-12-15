// Evidence store. M0 keeps it in memory; M2 moves the same shape into SQLite
// (~/.bwrp/projects/<key>/evidence.db). Bytes are kept exactly as the bridge sent them.

import { createHash } from 'node:crypto';
import { bodyOffset } from './bridge.ts';
import type { Bridge, Stream, WireItem } from './bridge.ts';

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
  /** False while Burp still waits for the response; sync re-fetches it. */
  complete: boolean;
  req: Message;
  resp: Message | null;
}

export function sha256(b: Buffer): string {
  return createHash('sha256').update(b).digest('hex');
}

function headInfo(head: Buffer): { line: string; headers: [string, string][] } {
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

function wireMessage(w: WireItem, part: 'req' | 'resp'): Message | null {
  const p = part === 'req'
    ? { len: w.req_len, off: w.req_body_offset, deferred: w.req_deferred, b64: w.req_b64, head: w.req_head_b64 }
    : { len: w.resp_len, off: w.resp_body_offset, deferred: w.resp_deferred, b64: w.resp_b64, head: w.resp_head_b64 };
  if (p.deferred) return deferredMessage(Buffer.from(p.head ?? '', 'base64'), p.len ?? 0, p.off ?? 0);
  return p.b64 === null ? null : parseMessage(Buffer.from(p.b64, 'base64'));
}

/** How long sync keeps re-fetching an item that has no response yet. */
const PENDING_GIVE_UP_MS = 5 * 60_000;
const PENDING_REFETCH_PER_SYNC = 50;

function toStored(w: WireItem, seq: number): StoredItem {
  return {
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
    complete: w.complete,
    req: wireMessage(w, 'req')!,
    resp: wireMessage(w, 'resp'),
  };
}

export class Store {
  private readonly byId = new Map<string, StoredItem>();
  private ordered: StoredItem[] = [];
  private cursors: Record<Stream, number> = { proxy: 0, log: 0 };
  private instanceId: string | null = null;
  private projectId: string | null = null;
  private readonly pending = new Set<string>();
  private nextSeq = 0;
  /** Log entries Burp dropped before we synced them (reported by the bridge). */
  logDropped = 0;

  get size(): number {
    return this.ordered.length;
  }

  all(): readonly StoredItem[] {
    return this.ordered;
  }

  get(id: string): StoredItem | undefined {
    return this.byId.get(id);
  }

  private upsert(w: WireItem): void {
    const old = this.byId.get(w.id);
    if (old) {
      const updated = toStored(w, old.seq);
      this.byId.set(w.id, updated);
      this.ordered[this.ordered.indexOf(old)] = updated;
    } else {
      const item = toStored(w, ++this.nextSeq);
      this.byId.set(w.id, item);
      this.ordered.push(item);
    }
    if (w.complete) this.pending.delete(w.id);
    else this.pending.add(w.id);
  }

  /** Pulls everything new from the bridge, then re-fetches items still waiting for a response. */
  async sync(bridge: Bridge): Promise<number> {
    const meta = await bridge.meta();
    if (this.projectId !== null && meta.projectId !== this.projectId) {
      // Another Burp project: its proxy ids mean different requests. Start over.
      this.byId.clear();
      this.ordered = [];
      this.pending.clear();
      this.cursors = { proxy: 0, log: 0 };
    } else if (this.instanceId !== null && meta.instanceId !== this.instanceId) {
      // Extension reloaded: its traffic log restarts at 1; ids carry the instance, so keep old rows.
      this.cursors.log = 0;
    }
    this.projectId = meta.projectId;
    this.instanceId = meta.instanceId;
    this.logDropped = meta.logDropped;

    let added = 0;
    for (const stream of ['proxy', 'log'] as const) {
      for (;;) {
        const batch = await bridge.history(stream, this.cursors[stream], 500);
        if (batch.length === 0) break;
        for (const w of batch) {
          if (!this.byId.has(w.id)) added++;
          this.upsert(w);
          this.cursors[stream] = Math.max(this.cursors[stream], w.cursor);
        }
      }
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
      if (w) this.upsert(w);
    }
    return added;
  }
}
