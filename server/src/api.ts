// Host side of the burp.* API. Every function here runs in Node against the full
// store; the sandbox only sees JSON results. Rules (design doc, "Truncation rules"):
//   - nothing returned here is ever a string with a truncation marker;
//   - a partial value is an object carrying its true length and the slice it shows;
//   - every scan reports coverage, and absence is only claimed with skipped === 0;
//   - bad input throws an ApiError with a code, never an empty result.

import type { Message, StoredItem, Store } from './store.ts';
import { sha256 } from './store.ts';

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
  scannedItems: number;
  scannedBytes: number;
  skipped: number;
}

export interface Body {
  text: string;
  encoding: 'utf8' | 'base64';
  len: number;
  sha256: string;
  slice?: { offset: number; length: number };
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
      if (sources && !sources.includes(item.source)) return false;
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

/** Text of one part, decoded the way regexes see it. Bytes are counted on the raw buffer. */
function part(item: StoredItem, where: Where): { text: string; bytes: number } {
  const msg = (m: Message | null, which: 'head' | 'body') => {
    if (!m) return { text: '', bytes: 0 };
    const b = which === 'head' ? m.head : m.body;
    return { text: which === 'head' ? b.toString('latin1') : b.toString('utf8'), bytes: b.length };
  };
  switch (where) {
    case 'url': {
      const u = url(item);
      return { text: u, bytes: Buffer.byteLength(u) };
    }
    case 'req.headers':
      return msg(item.req, 'head');
    case 'req.body':
      return msg(item.req, 'body');
    case 'resp.headers':
      return msg(item.resp, 'head');
    case 'resp.body':
      return msg(item.resp, 'body');
  }
}

function body(b: Buffer, slice?: { offset?: number; length?: number }): Body {
  const len = b.length;
  const offset = Math.max(0, Math.min(len, slice?.offset ?? 0));
  const length = Math.max(0, Math.min(len - offset, slice?.length ?? len));
  const shown = b.subarray(offset, offset + length);
  let text: string;
  let encoding: Body['encoding'] = 'utf8';
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(shown);
  } catch {
    text = shown.toString('base64');
    encoding = 'base64';
  }
  const out: Body = { text, encoding, len, sha256: sha256(b) };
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
    reqLen: item.req.raw.length,
    respLen: item.resp?.raw.length ?? 0,
  };
}

export class HostApi {
  private readonly store: Store;
  stats: RunStats = { itemsScanned: 0, bytesScanned: 0, hostCalls: 0 };
  /** Wall-clock deadline for scans; items past it are reported as skipped. */
  deadline = Number.POSITIVE_INFINITY;

  constructor(store: Store) {
    this.store = store;
  }

  resetRun(deadline: number) {
    this.stats = { itemsScanned: 0, bytesScanned: 0, hostCalls: 0 };
    this.deadline = deadline;
  }

  /** Dispatch from the sandbox. `args` is the decoded JSON argument array. */
  call(name: string, args: unknown[]): unknown {
    this.stats.hostCalls++;
    switch (name) {
      case 'query':
        return this.query(args[0], args[1] as { limit?: number; order?: 'asc' | 'desc' } | undefined);
      case 'get':
        return this.get(args[0], args[1] as { body?: { offset?: number; length?: number } } | undefined);
      case 'grep':
        return this.grep(args[0], args[1], args[2] as { in: Where[]; flags?: string; context?: number; max?: number });
      case 'assertAbsent':
        return this.assertAbsent(args[0], args[1], args[2] as { in: Where[] });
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
      default:
        throw new ApiError('UNKNOWN_FUNCTION', `burp.${name} does not exist; call burp_api for the list`);
    }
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

  /** Runs the filter's content matches; returns matching items and coverage. */
  private scan(f: unknown): { matched: StoredItem[]; cov: Coverage; cf: CompiledFilter } {
    const { cf, items } = this.candidates(f);
    const cov: Coverage = { scannedItems: 0, scannedBytes: 0, skipped: 0 };
    const matched: StoredItem[] = [];
    for (const item of items) {
      if (Date.now() > this.deadline) {
        cov.skipped++;
        continue;
      }
      cov.scannedItems++;
      let ok = true;
      for (const m of cf.match) {
        let any = false;
        for (const w of m.in) {
          const p = part(item, w);
          cov.scannedBytes += p.bytes;
          if (m.re.test(p.text)) any = true;
        }
        if (!any) ok = false;
      }
      if (ok) matched.push(item);
    }
    this.stats.itemsScanned += cov.scannedItems;
    this.stats.bytesScanned += cov.scannedBytes;
    return { matched, cov, cf };
  }

  query(f: unknown, o?: { limit?: number; order?: 'asc' | 'desc' }) {
    const limit = Math.max(1, Math.min(1000, o?.limit ?? 50));
    const { matched, cov } = this.scan(f);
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
    const item = this.store.get(id);
    if (!item) throw new ApiError('NOT_FOUND', `no item ${id}`);
    const msg = (m: Message) => ({ line: m.line, headers: m.headers, body: body(m.body, o?.body) });
    return { ...meta(item), notes: item.notes, req: msg(item.req), resp: item.resp ? msg(item.resp) : null };
  }

  grep(f: unknown, re: unknown, o: { in: Where[]; flags?: string; context?: number; max?: number }) {
    const where = checkWhere(o?.in, 'grep options');
    const rx = compile(re, o?.flags, 'g');
    const ctx = Math.max(0, Math.min(400, o?.context ?? 60));
    const max = Math.max(1, Math.min(500, o?.max ?? 50));
    const { matched, cov } = this.scan(f);
    const hits: { id: string; in: Where; offset: number; snippet: Body }[] = [];
    let total = 0;
    for (const item of matched) {
      for (const w of where) {
        const p = part(item, w);
        cov.scannedBytes += p.bytes;
        this.stats.bytesScanned += p.bytes;
        rx.lastIndex = 0;
        for (let m = rx.exec(p.text); m; m = rx.exec(p.text)) {
          total++;
          if (hits.length < max) {
            const start = Math.max(0, m.index - ctx);
            const end = Math.min(p.text.length, m.index + m[0].length + ctx);
            hits.push({
              id: item.id,
              in: w,
              offset: m.index,
              snippet: { text: p.text.slice(start, end), encoding: 'utf8', len: p.text.length, sha256: '', slice: { offset: start, length: end - start } },
            });
          }
          if (m[0] === '') rx.lastIndex++;
        }
      }
    }
    return { hits, totalHits: total, more: total - hits.length, ...cov };
  }

  assertAbsent(needle: unknown, f: unknown, o: { in: Where[] }) {
    const where = checkWhere(o?.in, 'assertAbsent options');
    let rx: RegExp;
    if (typeof needle === 'string') rx = compile(needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), undefined, 'g');
    else if (needle && typeof needle === 'object' && 're' in needle) rx = compile((needle as { re: string }).re, (needle as { flags?: string }).flags, 'g');
    else throw new ApiError('BAD_ARGUMENT', 'needle must be a string or { re, flags? }');
    const { items } = this.candidates(f);
    const cov: Coverage = { scannedItems: 0, scannedBytes: 0, skipped: 0 };
    const firstHits: { id: string; in: Where; offset: number }[] = [];
    let hitCount = 0;
    for (const item of items) {
      if (Date.now() > this.deadline) {
        cov.skipped++;
        continue;
      }
      cov.scannedItems++;
      for (const w of where) {
        const p = part(item, w);
        cov.scannedBytes += p.bytes;
        rx.lastIndex = 0;
        for (let m = rx.exec(p.text); m; m = rx.exec(p.text)) {
          hitCount++;
          if (firstHits.length < 5) firstHits.push({ id: item.id, in: w, offset: m.index });
          if (m[0] === '') rx.lastIndex++;
        }
      }
    }
    this.stats.itemsScanned += cov.scannedItems;
    this.stats.bytesScanned += cov.scannedBytes;
    // Absence is only claimed when every candidate was read in full.
    const absent = hitCount > 0 ? false : cov.skipped > 0 ? null : true;
    return { absent, hitCount, firstHits, ...cov };
  }

  timeline(f: unknown) {
    const { matched, cov } = this.scan(f);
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
