// Evidence store. M0 keeps it in memory; M2 moves the same shape into SQLite
// (~/.bwrp/projects/<key>/evidence.db). Bytes are kept exactly as the bridge sent them.

import { createHash } from 'node:crypto';
import type { Bridge, WireItem } from './bridge.ts';

export interface Message {
  /** Raw bytes of the whole message. */
  raw: Buffer;
  /** Start line, e.g. "POST /x HTTP/1.1" or "HTTP/2 200". */
  line: string;
  /** Headers as sent, in order. Parsed from CRLF or bare-LF heads alike. */
  headers: [string, string][];
  /** Raw head bytes (start line + headers), original line endings kept. */
  head: Buffer;
  body: Buffer;
}

export interface StoredItem {
  seq: number;
  id: string;
  source: WireItem['source'];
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
  req: Message;
  resp: Message | null;
}

export function sha256(b: Buffer): string {
  return createHash('sha256').update(b).digest('hex');
}

/** Splits a raw HTTP message into head and body without changing a byte. */
export function parseMessage(raw: Buffer): Message {
  const crlf = raw.indexOf('\r\n\r\n');
  const lf = raw.indexOf('\n\n');
  let headEnd: number;
  let bodyStart: number;
  if (crlf >= 0 && (lf < 0 || crlf <= lf)) {
    headEnd = crlf;
    bodyStart = crlf + 4;
  } else if (lf >= 0) {
    headEnd = lf;
    bodyStart = lf + 2;
  } else {
    headEnd = raw.length;
    bodyStart = raw.length;
  }
  const head = raw.subarray(0, headEnd);
  const lines = head.toString('latin1').split(/\r?\n/);
  const headers: [string, string][] = [];
  for (const l of lines.slice(1)) {
    const c = l.indexOf(':');
    if (c > 0) headers.push([l.slice(0, c), l.slice(c + 1).trim()]);
  }
  return { raw, line: lines[0] ?? '', headers, head, body: raw.subarray(bodyStart) };
}

export class Store {
  private readonly byId = new Map<string, StoredItem>();
  private readonly ordered: StoredItem[] = [];
  private lastSeq = 0;

  get size(): number {
    return this.ordered.length;
  }

  all(): readonly StoredItem[] {
    return this.ordered;
  }

  get(id: string): StoredItem | undefined {
    return this.byId.get(id);
  }

  /** Pulls every item the bridge has after the last one seen. */
  async sync(bridge: Bridge): Promise<number> {
    let added = 0;
    for (;;) {
      const batch = await bridge.history(this.lastSeq, 500);
      if (batch.length === 0) return added;
      for (const w of batch) {
        const item: StoredItem = {
          seq: w.seq,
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
          req: parseMessage(Buffer.from(w.req_b64, 'base64')),
          resp: w.resp_b64 === null ? null : parseMessage(Buffer.from(w.resp_b64, 'base64')),
        };
        this.byId.set(item.id, item);
        this.ordered.push(item);
        this.lastSeq = Math.max(this.lastSeq, w.seq);
        added++;
      }
    }
  }
}
