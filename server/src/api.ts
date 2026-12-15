// Host side of the burp.* API. Every function here runs in Node against the full
// store; the sandbox only sees JSON results. Rules (design doc, "Truncation rules"):
//   - nothing returned here is ever a string with a truncation marker;
//   - a partial value is an object carrying its true length and the slice it shows;
//   - every scan reports coverage, and absence is only claimed with skipped === 0;
//   - bad input throws an ApiError with a code, never an empty result.

import type { Bridge, InteractionWire, Part, SendInput } from './bridge.ts';
import type { Message, StoredItem, Store, WsItem } from './store.ts';
import { sha256 } from './store.ts';

/** Deferred bodies above this size are never pulled for a deep scan; they stay "skipped". */
export const DEEP_MAX_BYTES = 256 << 20;
const RAW_CHUNK = 32 << 20;
/** Default and maximum bytes get() returns for a deferred body. */
const DEFERRED_SLICE_DEFAULT = 64 << 10;
const DEFERRED_SLICE_MAX = 8 << 20;

export class ApiError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export type Where = 'url' | 'req.headers' | 'req.body' | 'resp.headers' | 'resp.body';
const WHERE: readonly Where[] = ['url', 'req.headers', 'req.body', 'resp.headers', 'resp.body'];

export interface Filter {
  source?: string[];
  host?: string;
  hostSuffix?: string;
  method?: string[];
  path?: string;
  status?: number[];
  since?: string;
  until?: string;
  afterId?: string;
  match?: { in: Where[]; re: string; flags?: string }[];
}

export interface Coverage {
  /** Items whose requested parts were all read. */
  scannedItems: number;
  scannedBytes: number;
  /** Items with a requested part that was not read (deferred body without deep, too large, timeout). */
  skipped: number;
  /** Up to 20 of the skipped ids, so a script can follow up on them. */
  skippedIds: string[];
}

export interface Body {
  text: string;
  encoding: 'utf8' | 'base64';
  len: number;
  /** sha256 of the whole body; null when only a slice of a deferred body was read. */
  sha256: string | null;
  slice?: { offset: number; length: number };
  deferred?: true;
}

export interface ScanOptions {
  /** Read deferred (large) bodies from Burp to scan them. Up to 256 MiB each. */
  deep?: boolean;
}

/** Counters for the current execute() run, reported in its stats. */
export interface RunStats {
  itemsScanned: number;
  bytesScanned: number;
  hostCalls: number;
}

const FILTER_KEYS = new Set(['source', 'host', 'hostSuffix', 'method', 'path', 'status', 'since', 'until', 'afterId', 'match']);
const FLAGS_OK = /^[imsu]*$/;

function compile(re: unknown, flags: unknown, extra = ''): RegExp {
  if (typeof re !== 'string' || re === '') throw new ApiError('BAD_REGEX', 'regex must be a non-empty string');
  const f = flags === undefined ? '' : flags;
  if (typeof f !== 'string' || !FLAGS_OK.test(f)) throw new ApiError('BAD_REGEX', `flags must use only i, m, s, u (got ${JSON.stringify(f)})`);
  try {
    return new RegExp(re, f + extra);
  } catch (e) {
    throw new ApiError('BAD_REGEX', (e as Error).message);
  }
}

function checkWhere(xs: unknown, ctx: string): Where[] {
  if (!Array.isArray(xs) || xs.length === 0) throw new ApiError('BAD_FILTER', `${ctx}.in must be a non-empty array of ${WHERE.join(', ')}`);
  for (const x of xs) if (!WHERE.includes(x as Where)) throw new ApiError('BAD_FILTER', `${ctx}.in has unknown part ${JSON.stringify(x)}; use ${WHERE.join(', ')}`);
  return xs as Where[];
}

interface CompiledFilter {
  test(item: StoredItem): boolean;
  match: { in: Where[]; re: RegExp }[];
}

function compileFilter(f: unknown): CompiledFilter {
  if (f === undefined || f === null) f = {};
  if (typeof f !== 'object' || Array.isArray(f)) throw new ApiError('BAD_FILTER', 'filter must be an object');
  const flt = f as Filter;
  for (const k of Object.keys(flt)) if (!FILTER_KEYS.has(k)) throw new ApiError('BAD_FILTER', `unknown filter key ${JSON.stringify(k)}; allowed: ${[...FILTER_KEYS].join(', ')}`);
  const arr = <T>(v: T[] | undefined, name: string): T[] | undefined => {
    if (v === undefined) return undefined;
    if (!Array.isArray(v)) throw new ApiError('BAD_FILTER', `${name} must be an array`);
    return v;
  };
  const sources = arr(flt.source, 'source');
  const methods = arr(flt.method, 'method')?.map((m) => String(m).toUpperCase());
  const statuses = arr(flt.status, 'status');
  const host = flt.host?.toLowerCase();
  const suffix = flt.hostSuffix?.toLowerCase().replace(/^\./, '');
  const path = flt.path === undefined ? undefined : compile(flt.path, undefined);
  const since = flt.since === undefined ? undefined : Date.parse(flt.since);
  const until = flt.until === undefined ? undefined : Date.parse(flt.until);
  if (Number.isNaN(since) || Number.isNaN(until)) throw new ApiError('BAD_FILTER', 'since/until must be ISO-8601 times');
  const match = (arr(flt.match, 'match') ?? []).map((m, i) => ({ in: checkWhere(m?.in, `match[${i}]`), re: compile(m?.re, m?.flags) }));
  return {
    match,
    test(item) {
      if (sources ? !sources.includes(item.source) : item.source === 'issue') return false; // Scanner evidence only on request
      if (host !== undefined && item.host !== host) return false;
      if (suffix !== undefined && item.host !== suffix && !item.host.endsWith('.' + suffix)) return false;
      if (methods && !methods.includes(item.method)) return false;
      if (statuses && !statuses.includes(item.status as number)) return false;
      if (path && !path.test(item.path.split('?')[0])) return false;
      if (since !== undefined && item.timeMs < since) return false;
      if (until !== undefined && item.timeMs > until) return false;
      return true;
    },
  };
}

function url(item: StoredItem): string {
  const scheme = item.secure ? 'https' : 'http';
  const port = (item.secure && item.port === 443) || (!item.secure && item.port === 80) ? '' : `:${item.port}`;
  return `${scheme}://${item.host}${port}${item.path}`;
}

function decode(shown: Buffer): { text: string; encoding: Body['encoding'] } {
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(shown), encoding: 'utf8' };
  } catch {
    return { text: shown.toString('base64'), encoding: 'base64' };
  }
}

function body(b: Buffer, slice?: { offset?: number; length?: number }): Body {
  const len = b.length;
  const offset = Math.max(0, Math.min(len, slice?.offset ?? 0));
  const length = Math.max(0, Math.min(len - offset, slice?.length ?? len));
  const out: Body = { ...decode(b.subarray(offset, offset + length)), len, sha256: sha256(b) };
  if (offset !== 0 || length !== len) out.slice = { offset, length };
  return out;
}

function meta(item: StoredItem) {
  return {
    id: item.id,
    source: item.source,
    time: item.time,
    method: item.method,
    host: item.host,
    port: item.port,
    secure: item.secure,
    path: item.path,
    status: item.status,
    mime: item.mime,
    edited: item.edited,
    complete: item.complete,
    deferred: item.req.deferred || (item.resp?.deferred ?? false),
    reqLen: item.req.len,
    respLen: item.resp?.len ?? 0,
  };
}

const newCoverage = (): Coverage => ({ scannedItems: 0, scannedBytes: 0, skipped: 0, skippedIds: [] });
const skip = (cov: Coverage, id: string) => {
  cov.skipped++;
  if (cov.skippedIds.length < 20) cov.skippedIds.push(id);
};

export class HostApi {
  private readonly store: Store;
  private readonly bridge: () => Bridge | null;
  /** Small cache of deferred bodies pulled for deep scans, so grep after query does not refetch. */
  private readonly bodyCache = new Map<string, Buffer>();
  private bodyCacheBytes = 0;
  stats: RunStats = { itemsScanned: 0, bytesScanned: 0, hostCalls: 0 };
  /** Wall-clock deadline for scans; items past it are reported as skipped. */
  deadline = Number.POSITIVE_INFINITY;

  constructor(store: Store, bridge: () => Bridge | null = () => null) {
    this.store = store;
    this.bridge = bridge;
  }

  resetRun(deadline: number) {
    this.stats = { itemsScanned: 0, bytesScanned: 0, hostCalls: 0 };
    this.deadline = deadline;
  }

  /** Dispatch from the sandbox. `args` is the decoded JSON argument array. */
  call(name: string, args: unknown[]): unknown {
    this.stats.hostCalls++;
    const opt = <T>(v: unknown) => (v ?? undefined) as T | undefined;
    switch (name) {
      case 'query':
        return this.query(args[0], opt<{ limit?: number; order?: 'asc' | 'desc' } & ScanOptions>(args[1]));
      case 'get':
        return this.get(args[0], opt<{ body?: { offset?: number; length?: number } }>(args[1]));
      case 'grep':
        return this.grep(args[0], args[1], args[2] as { in: Where[]; flags?: string; context?: number; max?: number } & ScanOptions);
      case 'assertAbsent':
        return this.assertAbsent(args[0], args[1], args[2] as { in: Where[] } & ScanOptions);
      case 'timeline':
        return this.timeline(args[0]);
      case 'b64decode':
        return Buffer.from(String(args[0]), 'base64').toString('utf8');
      case 'b64encode':
        return Buffer.from(String(args[0]), 'utf8').toString('base64');
      case 'urlDecode':
        return decodeURIComponent(String(args[0]).replace(/\+/g, ' '));
      case 'jwtDecode':
        return this.jwt(String(args[0]));
      case 'send':
        return this.send(args[0]);
      case 'repeater':
        return this.repeater(args[0]);
      case 'rawRequest':
        return this.rawRequest(args[0]);
      case 'issues':
        return this.issues(args[0]);
      case 'ws':
        return this.ws(args[0], opt<{ limit?: number; order?: 'asc' | 'desc' } & ScanOptions>(args[1]));
      case 'wsGet':
        return this.wsGet(args[0], opt<{ offset?: number; length?: number }>(args[1]));
      case 'collabPayload': {
        const data = args[0] === null || args[0] === undefined || args[0] === '' ? undefined : String(args[0]);
        if (data !== undefined && !/^[A-Za-z0-9]{1,16}$/.test(data)) throw new ApiError('BAD_ARGUMENT', 'Collaborator custom data must be 1-16 letters or digits');
        return this.bridged((b) => b.collaboratorPayload(data));
      }
      case 'collabInteractions':
        return this.interactions(args[0]);
      case 'collabHealth':
        return this.bridged((b) => b.collaboratorHealth());
      case 'run': {
        const r = this.store.run(Number(args[0]));
        if (!r) throw new ApiError('NOT_FOUND', `no run ${String(args[0])} in this project's store`);
        return r;
      }
      default:
        throw new ApiError('UNKNOWN_FUNCTION', `burp.${name} does not exist; call burp_api for the list`);
    }
  }

  /** Reads part of a message from Burp. Offsets are relative to the whole message. */
  private raw(id: string, part: Part, offset: number, length: number): Buffer {
    const b = this.bridge();
    if (!b) throw new ApiError('BRIDGE_DOWN', 'no bridge to read the deferred body from');
    try {
      return b.raw(id, part, offset, length);
    } catch (e) {
      throw new ApiError((e as { code?: string }).code ?? 'BRIDGE_DOWN', (e as Error).message);
    }
  }

  private deferredBody(item: StoredItem, part: Part, m: Message): Buffer | null {
    const key = `${item.id}/${part}`;
    const cached = this.bodyCache.get(key);
    if (cached) return cached;
    const total = m.len - m.bodyOffset;
    if (total > DEEP_MAX_BYTES) return null;
    const chunks: Buffer[] = [];
    for (let off = 0; off < total; off += RAW_CHUNK) {
      if (Date.now() > this.deadline) return null;
      chunks.push(this.raw(item.id, part, m.bodyOffset + off, Math.min(RAW_CHUNK, total - off)));
    }
    const buf = Buffer.concat(chunks);
    this.bodyCache.set(key, buf);
    this.bodyCacheBytes += buf.length;
    for (const [k, v] of this.bodyCache) {
      if (this.bodyCacheBytes <= 512 << 20) break;
      this.bodyCache.delete(k);
      this.bodyCacheBytes -= v.length;
    }
    return buf;
  }

  /** Text of one part as regexes see it, or null when it was not read (deferred, too large, timeout). */
  private part(item: StoredItem, where: Where, deep: boolean): { text: string; bytes: number } | null {
    if (where === 'url') {
      const u = url(item);
      return { text: u, bytes: Buffer.byteLength(u) };
    }
    const [p, which] = where.split('.') as [Part, 'headers' | 'body'];
    const m = p === 'req' ? item.req : item.resp;
    if (!m) return { text: '', bytes: 0 };
    if (which === 'headers') return { text: m.head.toString('latin1'), bytes: m.head.length };
    let b = m.body;
    if (b === null) {
      if (!deep) return null;
      b = this.deferredBody(item, p, m);
      if (b === null) return null;
    }
    return { text: b.toString('utf8'), bytes: b.length };
  }

  /** Items passing metadata filters, in history order, honouring afterId. */
  private candidates(f: unknown): { cf: CompiledFilter; items: StoredItem[] } {
    const cf = compileFilter(f);
    let items = this.store.all().filter((i) => cf.test(i));
    const afterId = (f as Filter | undefined)?.afterId;
    if (afterId !== undefined) {
      const anchor = this.store.get(afterId);
      if (!anchor) throw new ApiError('NOT_FOUND', `afterId ${afterId} is not in the history`);
      items = items.filter((i) => i.seq > anchor.seq);
    }
    return { cf, items };
  }

  /**
   * Applies the filter's content matches. An item is excluded when a match entry is
   * definitely false; it is "skipped" when the answer depends on a part that was not read.
   */
  private scan(f: unknown, deep: boolean): { matched: StoredItem[]; cov: Coverage } {
    const { cf, items } = this.candidates(f);
    const cov = newCoverage();
    const matched: StoredItem[] = [];
    for (const item of items) {
      if (cf.match.length === 0) {
        cov.scannedItems++;
        matched.push(item);
        continue;
      }
      if (Date.now() > this.deadline) {
        skip(cov, item.id);
        continue;
      }
      let excluded = false;
      let unknown = false;
      for (const m of cf.match) {
        let hit = false;
        let unread = false;
        for (const w of m.in) {
          const p = this.part(item, w, deep);
          if (p === null) {
            unread = true;
            continue;
          }
          cov.scannedBytes += p.bytes;
          if (m.re.test(p.text)) {
            hit = true;
            break;
          }
        }
        if (!hit && unread) unknown = true;
        if (!hit && !unread) excluded = true;
      }
      if (excluded) cov.scannedItems++;
      else if (unknown) skip(cov, item.id);
      else {
        cov.scannedItems++;
        matched.push(item);
      }
    }
    this.stats.itemsScanned += cov.scannedItems;
    this.stats.bytesScanned += cov.scannedBytes;
    return { matched, cov };
  }

  query(f: unknown, o?: { limit?: number; order?: 'asc' | 'desc' } & ScanOptions) {
    const limit = Math.max(1, Math.min(1000, o?.limit ?? 50));
    const { matched, cov } = this.scan(f, o?.deep === true);
    const ordered = o?.order === 'desc' ? [...matched].reverse() : matched;
    const page = ordered.slice(0, limit);
    return {
      items: page.map(meta),
      total: matched.length,
      returned: page.length,
      cursor: page.length < ordered.length ? page[page.length - 1].id : null,
      ...cov,
    };
  }

  get(id: unknown, o?: { body?: { offset?: number; length?: number } }) {
    if (typeof id !== 'string') throw new ApiError('BAD_ARGUMENT', 'get(id): id must be a string such as "p:12"');
    const item = this.store.get(id) ?? this.fetchEvidence(id);
    if (!item) throw new ApiError('NOT_FOUND', `no item ${id}`);
    const msg = (m: Message, p: Part) => ({ line: m.line, headers: m.headers, body: this.bodyOf(item, p, m, o?.body) });
    return { ...meta(item), notes: item.notes, req: msg(item.req, 'req'), resp: item.resp ? msg(item.resp, 'resp') : null };
  }

  private bodyOf(item: StoredItem, p: Part, m: Message, slice?: { offset?: number; length?: number }): Body {
    if (m.body !== null) return body(m.body, slice);
    const len = m.len - m.bodyOffset;
    const offset = Math.max(0, Math.min(len, slice?.offset ?? 0));
    const length = Math.max(0, Math.min(len - offset, DEFERRED_SLICE_MAX, slice?.length ?? DEFERRED_SLICE_DEFAULT));
    const bytes = length === 0 ? Buffer.alloc(0) : this.raw(item.id, p, m.bodyOffset + offset, length);
    return { ...decode(bytes), len, sha256: null, slice: { offset, length: bytes.length }, deferred: true };
  }

  grep(f: unknown, re: unknown, o: { in: Where[]; flags?: string; context?: number; max?: number } & ScanOptions) {
    const where = checkWhere(o?.in, 'grep options');
    const rx = compile(re, o?.flags, 'g');
    const ctx = Math.max(0, Math.min(400, o?.context ?? 60));
    const max = Math.max(1, Math.min(500, o?.max ?? 50));
    const deep = o?.deep === true;
    const { matched, cov } = this.scan(f, deep);
    const hits: { id: string; in: Where; offset: number; snippet: Body }[] = [];
    let total = 0;
    for (const item of matched) {
      let unread = false;
      for (const w of where) {
        const p = this.part(item, w, deep);
        if (p === null) {
          unread = true;
          continue;
        }
        cov.scannedBytes += p.bytes;
        this.stats.bytesScanned += p.bytes;
        rx.lastIndex = 0;
        for (let m = rx.exec(p.text); m; m = rx.exec(p.text)) {
          total++;
          if (hits.length < max) {
            const start = Math.max(0, m.index - ctx);
            const end = Math.min(p.text.length, m.index + m[0].length + ctx);
            hits.push({ id: item.id, in: w, offset: m.index, snippet: { text: p.text.slice(start, end), encoding: 'utf8', len: p.text.length, sha256: null, slice: { offset: start, length: end - start } } });
          }
          if (m[0] === '') rx.lastIndex++;
        }
      }
      if (unread) {
        cov.scannedItems--;
        skip(cov, item.id);
      }
    }
    return { hits, totalHits: total, more: total - hits.length, ...cov };
  }

  assertAbsent(needle: unknown, f: unknown, o: { in: Where[] } & ScanOptions) {
    const where = checkWhere(o?.in, 'assertAbsent options');
    let rx: RegExp;
    if (typeof needle === 'string') rx = compile(needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), undefined, 'g');
    else if (needle && typeof needle === 'object' && 're' in needle) rx = compile((needle as { re: string }).re, (needle as { flags?: string }).flags, 'g');
    else throw new ApiError('BAD_ARGUMENT', 'needle must be a string or { re, flags? }');
    const deep = o?.deep === true;
    const { items } = this.candidates(f);
    const cov = newCoverage();
    const firstHits: { id: string; in: Where; offset: number }[] = [];
    let hitCount = 0;
    for (const item of items) {
      if (Date.now() > this.deadline) {
        skip(cov, item.id);
        continue;
      }
      let unread = false;
      for (const w of where) {
        const p = this.part(item, w, deep);
        if (p === null) {
          unread = true;
          continue;
        }
        cov.scannedBytes += p.bytes;
        rx.lastIndex = 0;
        for (let m = rx.exec(p.text); m; m = rx.exec(p.text)) {
          hitCount++;
          if (firstHits.length < 5) firstHits.push({ id: item.id, in: w, offset: m.index });
          if (m[0] === '') rx.lastIndex++;
        }
      }
      if (unread) skip(cov, item.id);
      else cov.scannedItems++;
    }
    this.stats.itemsScanned += cov.scannedItems;
    this.stats.bytesScanned += cov.scannedBytes;
    // Absence is only claimed when every candidate was read in full.
    const absent = hitCount > 0 ? false : cov.skipped > 0 ? null : true;
    return { absent, hitCount, firstHits, ...cov };
  }

  private requireBridge(): Bridge {
    const b = this.bridge();
    if (!b) throw new ApiError('BRIDGE_DOWN', 'no bridge: is Burp running with the bwrp bridge extension loaded?');
    return b;
  }

  /** Runs a bridge call, turning bridge errors into API errors with the same code. */
  private bridged<T>(fn: (b: Bridge) => T): T {
    const b = this.requireBridge();
    try {
      return fn(b);
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw new ApiError((e as { code?: string }).code ?? 'BRIDGE_ERROR', (e as Error).message);
    }
  }

  /** Scanner evidence ("i:<issue>.<n>") is fetched from Burp the first time it is read. */
  private fetchEvidence(id: string): StoredItem | undefined {
    if (!id.startsWith('i:')) return undefined;
    const w = this.bridged((b) => b.itemSync(id));
    return w ? this.store.put(w) : undefined;
  }

  /** The exact bytes of an item's request (deferred bodies included), for editing and re-sending. */
  private requestBytes(item: StoredItem): Buffer {
    const m = item.req;
    if (m.body !== null) return Buffer.concat([m.head, m.body]);
    return Buffer.concat([m.head, this.raw(item.id, 'req', m.bodyOffset, m.len - m.bodyOffset)]);
  }

  rawRequest(id: unknown) {
    if (typeof id !== 'string') throw new ApiError('BAD_ARGUMENT', 'rawRequest(id): id must be a string');
    const item = this.store.get(id) ?? this.fetchEvidence(id);
    if (!item) throw new ApiError('NOT_FOUND', `no item ${id}`);
    const bytes = this.requestBytes(item);
    if (bytes.length > DEFERRED_SLICE_MAX) throw new ApiError('TOO_LARGE', `request is ${bytes.length} bytes; send it with { from: '${id}' } instead of editing it as text`);
    return { ...decode(bytes), len: bytes.length, sha256: sha256(bytes) };
  }

  private sendInput(arg: unknown): SendInput {
    if (!arg || typeof arg !== 'object') throw new ApiError('BAD_ARGUMENT', 'expected { raw | rawB64 | from, host?, port?, secure?, http2? }');
    const a = arg as { raw?: unknown; rawB64?: unknown; from?: unknown; host?: unknown; port?: unknown; secure?: unknown; http2?: unknown };
    const known = new Set(['raw', 'rawB64', 'from', 'host', 'port', 'secure', 'http2']);
    for (const k of Object.keys(a)) if (!known.has(k)) throw new ApiError('BAD_ARGUMENT', `unknown key ${JSON.stringify(k)}; allowed: ${[...known].join(', ')}`);
    let base: StoredItem | undefined;
    if (a.from !== undefined) {
      base = this.store.get(String(a.from)) ?? this.fetchEvidence(String(a.from));
      if (!base) throw new ApiError('NOT_FOUND', `no item ${String(a.from)}`);
    }
    let raw: Buffer;
    if (typeof a.raw === 'string') raw = Buffer.from(a.raw, 'utf8');
    else if (typeof a.rawB64 === 'string') raw = Buffer.from(a.rawB64, 'base64');
    else if (base) raw = this.requestBytes(base);
    else throw new ApiError('BAD_ARGUMENT', 'give raw (text), rawB64, or from (an item id to replay)');
    const secure = typeof a.secure === 'boolean' ? a.secure : (base?.secure ?? true);
    const host = typeof a.host === 'string' ? a.host : base?.host;
    const port = typeof a.port === 'number' ? a.port : (base?.port ?? (secure ? 443 : 80));
    if (!host) throw new ApiError('BAD_ARGUMENT', 'host is required (or from: an item id)');
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new ApiError('BAD_ARGUMENT', 'port must be 1-65535');
    return { raw, host, port, secure, http2: typeof a.http2 === 'boolean' ? a.http2 : undefined };
  }

  send(arg: unknown) {
    const input = this.sendInput(arg);
    const started = Date.now();
    try {
      const w = this.bridged((b) => b.send(input));
      return this.get(this.store.put(w).id);
    } finally {
      // Time spent waiting for a human in Burp does not count against the script's budget.
      this.deadline += Date.now() - started;
    }
  }

  repeater(arg: unknown) {
    const a = (arg ?? {}) as { name?: unknown };
    const name = typeof a.name === 'string' && a.name !== '' ? a.name : 'bwrp';
    const rest = { ...(arg as object) } as Record<string, unknown>;
    delete rest.name;
    const input = this.sendInput(rest);
    this.bridged((b) => b.repeater(input, name));
    return { ok: true, name };
  }

  issues(f: unknown) {
    const flt = (f ?? {}) as { severity?: string[]; confidence?: string[]; host?: string; name?: string };
    const known = new Set(['severity', 'confidence', 'host', 'name']);
    for (const k of Object.keys(flt)) if (!known.has(k)) throw new ApiError('BAD_FILTER', `unknown issue filter key ${JSON.stringify(k)}; allowed: ${[...known].join(', ')}`);
    const nameRe = flt.name === undefined ? undefined : compile(flt.name, 'i');
    const all = this.store.putIssues(this.bridged((b) => b.issues()));
    return all
      .filter((i) => !flt.severity || flt.severity.map((x) => x.toLowerCase()).includes(i.severity))
      .filter((i) => !flt.confidence || flt.confidence.map((x) => x.toLowerCase()).includes(i.confidence))
      .filter((i) => flt.host === undefined || i.host?.toLowerCase() === flt.host.toLowerCase())
      .filter((i) => !nameRe || nameRe.test(i.name))
      .map((i) => ({
        key: i.key,
        name: i.name,
        severity: i.severity,
        confidence: i.confidence,
        baseUrl: i.base_url,
        host: i.host,
        firstSeen: i.first_seen,
        detail: i.detail,
        remediation: i.remediation,
        background: i.background,
        typeIndex: i.type_index,
        evidence: i.evidence.map((e) => e.id),
        collaboratorInteractions: i.collaborator_interactions,
      }));
  }

  private wsPayload(m: WsItem, slice?: { offset?: number; length?: number }): Body {
    if (m.payload !== null) return body(m.payload, slice ?? { offset: 0, length: Math.min(m.len, DEFERRED_SLICE_DEFAULT) });
    const offset = Math.max(0, Math.min(m.len, slice?.offset ?? 0));
    const length = Math.max(0, Math.min(m.len - offset, DEFERRED_SLICE_MAX, slice?.length ?? DEFERRED_SLICE_DEFAULT));
    const bytes = length === 0 ? Buffer.alloc(0) : this.bridged((b) => b.wsRaw(m.id, offset, length));
    return { ...decode(bytes), len: m.len, sha256: null, slice: { offset, length: bytes.length }, deferred: true };
  }

  ws(f: unknown, o?: { limit?: number; order?: 'asc' | 'desc' } & ScanOptions) {
    const flt = (f ?? {}) as { host?: string; hostSuffix?: string; direction?: string; wsId?: number; path?: string; since?: string; until?: string; match?: { re: string; flags?: string } };
    const known = new Set(['host', 'hostSuffix', 'direction', 'wsId', 'path', 'since', 'until', 'match']);
    for (const k of Object.keys(flt)) if (!known.has(k)) throw new ApiError('BAD_FILTER', `unknown ws filter key ${JSON.stringify(k)}; allowed: ${[...known].join(', ')}`);
    const host = flt.host?.toLowerCase();
    const suffix = flt.hostSuffix?.toLowerCase().replace(/^\./, '');
    const pathRe = flt.path === undefined ? undefined : compile(flt.path, undefined);
    const re = flt.match === undefined ? undefined : compile(flt.match.re, flt.match.flags);
    const since = flt.since === undefined ? undefined : Date.parse(flt.since);
    const until = flt.until === undefined ? undefined : Date.parse(flt.until);
    const limit = Math.max(1, Math.min(1000, o?.limit ?? 100));
    const cov = newCoverage();
    const matched: WsItem[] = [];
    for (const m of this.store.wsMessages()) {
      if (host !== undefined && m.host !== host) continue;
      if (suffix !== undefined && m.host !== suffix && !m.host.endsWith('.' + suffix)) continue;
      if (flt.direction !== undefined && m.direction !== flt.direction) continue;
      if (flt.wsId !== undefined && m.wsId !== flt.wsId) continue;
      if (pathRe && !pathRe.test(m.path.split('?')[0])) continue;
      if (since !== undefined && m.timeMs < since) continue;
      if (until !== undefined && m.timeMs > until) continue;
      if (re) {
        let p = m.payload;
        if (p === null && o?.deep === true && m.len <= DEEP_MAX_BYTES) p = this.bridged((b) => b.wsRaw(m.id, 0, m.len));
        if (p === null) {
          skip(cov, m.id);
          continue;
        }
        cov.scannedBytes += p.length;
        if (!re.test(p.toString('utf8'))) {
          cov.scannedItems++;
          continue;
        }
      }
      cov.scannedItems++;
      matched.push(m);
    }
    const ordered = o?.order === 'desc' ? [...matched].reverse() : matched;
    const page = ordered.slice(0, limit);
    return {
      messages: page.map((m) => ({ id: m.id, time: m.time, wsId: m.wsId, direction: m.direction, host: m.host, port: m.port, secure: m.secure, path: m.path, edited: m.edited, len: m.len, deferred: m.deferred, payload: this.wsPayload(m) })),
      total: matched.length,
      returned: page.length,
      cursor: page.length < ordered.length ? page[page.length - 1].id : null,
      ...cov,
    };
  }

  wsGet(id: unknown, slice?: { offset?: number; length?: number }) {
    const m = this.store.wsMessages().find((x) => x.id === id);
    if (!m) throw new ApiError('NOT_FOUND', `no ws message ${String(id)}`);
    return { id: m.id, time: m.time, wsId: m.wsId, direction: m.direction, host: m.host, path: m.path, len: m.len, deferred: m.deferred, payload: this.wsPayload(m, slice) };
  }

  interactions(payloadId: unknown) {
    const id = payloadId === null || payloadId === undefined ? undefined : String(payloadId);
    const fresh = this.bridged((b) => b.collaboratorInteractions(id));
    const all = this.store.putInteractions(fresh);
    const view = (i: InteractionWire) => ({
      id: i.id,
      type: i.type,
      time: i.time,
      clientIp: i.client_ip,
      clientPort: i.client_port,
      customData: i.custom_data,
      dns: i.dns && { queryType: i.dns.query_type, query: decode(Buffer.from(i.dns.query_b64, 'base64')) },
      http: i.http && {
        protocol: i.http.protocol,
        request: i.http.request_b64 === null ? null : body(Buffer.from(i.http.request_b64, 'base64')),
        response: i.http.response_b64 === null ? null : body(Buffer.from(i.http.response_b64, 'base64')),
      },
      smtp: i.smtp,
    });
    const out = all.filter((i) => id === undefined || i.id === id);
    if (out.length === 0) {
      // Burp answers "no interactions" both when there are none and when it cannot poll the
      // Collaborator server at all. Only the first is evidence, so refuse the ambiguous case.
      const health = this.bridged((b) => b.collaboratorHealth());
      if (health.polling_resolves === false) {
        throw new ApiError('COLLABORATOR_UNREACHABLE', `Burp cannot resolve ${health.polling_host} (${health.detail ?? 'DNS failure'}), so it cannot poll for interactions and an empty result proves nothing. Fix Burp's DNS/network (Settings > Project > Collaborator > Run health check), then poll again; payloads already sent keep their interactions on the server.`);
      }
    }
    return out.map(view);
  }

  timeline(f: unknown) {
    const { matched, cov } = this.scan(f, false);
    return {
      rows: matched.map((i) => ({ id: i.id, time: i.time, source: i.source, method: i.method, host: i.host, path: i.path, status: i.status })),
      ...cov,
    };
  }

  private jwt(t: string) {
    const parts = t.split('.');
    if (parts.length < 2) throw new ApiError('BAD_ARGUMENT', 'not a JWT');
    const dec = (s: string) => JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    try {
      return { header: dec(parts[0]), payload: dec(parts[1]), signed: parts.length === 3 && parts[2] !== '' };
    } catch (e) {
      throw new ApiError('BAD_ARGUMENT', `JWT does not decode: ${(e as Error).message}`);
    }
  }
}
