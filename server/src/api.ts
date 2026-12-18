// Host side of the burp.* API. Every function here runs in Node against the full
// store; the sandbox only sees JSON results. Rules (design doc, "Truncation rules"):
//   - nothing returned here is ever a string with a truncation marker;
//   - a partial value is an object carrying its true length and the slice it shows;
//   - every scan reports coverage, and absence is only claimed with skipped === 0;
//   - bad input throws an ApiError with a code, never an empty result.

import { isUtf8 } from 'node:buffer';
import type { Bridge, InteractionWire, Part, SendInput, SettingsKind } from './bridge.ts';
import type { Message, StoredItem, Store, WsItem } from './store.ts';
import { headInfo, sha256 } from './store.ts';

/** Deferred bodies above this size are never pulled for a deep scan; they stay "skipped". */
export const DEEP_MAX_BYTES = 256 << 20;
const RAW_CHUNK = 32 << 20;
/** Longest a send may block: Burp's approval dialog times out at 120 s; the bridge call at 180 s. */
const SEND_MAX_WAIT_MS = 190_000;
/** URLs per isInScope() batch sent to the bridge (it accepts up to 5000). */
const SCOPE_BATCH = 2000;
const HTTP_URL = /^https?:\/\/[^\s/?#]+\S*$/i;
const SETTINGS_PATH = /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$/;
export const REDACTED = '<redacted>';
/** Setting names whose string values are secrets (passwords, tokens, keys). */
const SECRET_KEY = /pass(word|phrase)|secret|(^|_)(token|api_?key|private_?key|credentials?)$/i;

/** Copies settings with secret values replaced by REDACTED, so they never reach a script. */
export function redactSecrets(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) return v.map((x) => redactSecrets(x, key));
  if (v !== null && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactSecrets(x, k)]));
  }
  return typeof v === 'string' && v !== '' && SECRET_KEY.test(key) ? REDACTED : v;
}

/** Paths to read back after a change: each top-level key, one level down where it is an object. */
function settingsPaths(v: Record<string, unknown>): string[] {
  return Object.entries(v).flatMap(([k, x]) =>
    x !== null && typeof x === 'object' && !Array.isArray(x) && Object.keys(x).length ? Object.keys(x).map((c) => `${k}.${c}`) : [k],
  );
}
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
  inScope?: boolean;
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

const FILTER_KEYS = new Set(['source', 'host', 'hostSuffix', 'method', 'path', 'status', 'agent', 'since', 'until', 'afterId', 'match', 'inScope']);
const FLAGS_OK = /^[imsu]*$/;

/** Optional typed filter fields: undefined/null means "not set"; a wrong type is BAD_FILTER. */
function optStr(v: unknown, name: string): string | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'string') throw new ApiError('BAD_FILTER', `${name} must be a string`);
  return v;
}
function optTime(v: unknown, name: string): number | undefined {
  const s = optStr(v, name);
  if (s === undefined) return undefined;
  const t = Date.parse(s);
  if (Number.isNaN(t)) throw new ApiError('BAD_FILTER', `${name} must be an ISO-8601 time`);
  return t;
}
function optStrArr(v: unknown, name: string): string[] | undefined {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) throw new ApiError('BAD_FILTER', `${name} must be an array of strings`);
  return v as string[];
}
function optIntArr(v: unknown, name: string): number[] | undefined {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || !v.every((x) => Number.isInteger(x))) throw new ApiError('BAD_FILTER', `${name} must be an array of integers`);
  return v as number[];
}
function plainObject(v: unknown, name: string): Record<string, unknown> {
  if (v === undefined || v === null) return {};
  if (typeof v !== 'object' || Array.isArray(v)) throw new ApiError('BAD_FILTER', `${name} must be an object`);
  return v as Record<string, unknown>;
}

/** An optional integer option: undefined/null gives the default; anything else must be an integer. */
function int(v: unknown, name: string, def: number): number {
  if (v === undefined || v === null) return def;
  if (typeof v !== 'number' || !Number.isInteger(v)) throw new ApiError('BAD_ARGUMENT', `${name} must be an integer (got ${JSON.stringify(v)})`);
  return v;
}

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
  /** Burp's own target-scope check, applied after the cheap filters (needs the bridge). */
  inScope?: boolean;
}

function compileFilter(f: unknown): CompiledFilter {
  const flt = plainObject(f, 'filter');
  for (const k of Object.keys(flt)) if (!FILTER_KEYS.has(k)) throw new ApiError('BAD_FILTER', `unknown filter key ${JSON.stringify(k)}; allowed: ${[...FILTER_KEYS].join(', ')}`);
  const sources = optStrArr(flt.source, 'source');
  const methods = optStrArr(flt.method, 'method')?.map((m) => m.toUpperCase());
  const statuses = optIntArr(flt.status, 'status');
  const host = optStr(flt.host, 'host')?.toLowerCase();
  const suffix = optStr(flt.hostSuffix, 'hostSuffix')?.toLowerCase().replace(/^\./, '');
  const pathSrc = optStr(flt.path, 'path');
  const path = pathSrc === undefined ? undefined : compile(pathSrc, undefined);
  const agent = flt.agent;
  if (agent !== undefined && agent !== null && typeof agent !== 'boolean') throw new ApiError('BAD_FILTER', 'agent must be true or false');
  const inScope = flt.inScope;
  if (inScope !== undefined && inScope !== null && typeof inScope !== 'boolean') throw new ApiError('BAD_FILTER', 'inScope must be true or false');
  const since = optTime(flt.since, 'since');
  const until = optTime(flt.until, 'until');
  optStr(flt.afterId, 'afterId');
  if (flt.match !== undefined && flt.match !== null && !Array.isArray(flt.match)) throw new ApiError('BAD_FILTER', 'match must be an array of { in, re, flags? }');
  const match = ((flt.match ?? []) as unknown[]).map((raw, i) => {
    const m = plainObject(raw, `match[${i}]`);
    return { in: checkWhere(m.in, `match[${i}]`), re: compile(m.re, m.flags) };
  });
  return {
    match,
    inScope: typeof inScope === 'boolean' ? inScope : undefined,
    test(item) {
      if (sources ? !sources.includes(item.source) : item.source === 'issue') return false; // Scanner evidence only on request
      if (host !== undefined && item.host !== host) return false;
      if (suffix !== undefined && item.host !== suffix && !item.host.endsWith('.' + suffix)) return false;
      if (methods && !methods.includes(item.method)) return false;
      if (statuses && !statuses.includes(item.status as number)) return false;
      if (path && !path.test(item.path.split('?')[0])) return false;
      if (agent === true && item.agent === null) return false;
      if (agent === false && item.agent !== null) return false;
      if (since !== undefined && item.timeMs < since) return false;
      if (until !== undefined && item.timeMs > until) return false;
      return true;
    },
  };
}

/** Most grep hits one call returns; more is an error, not a silent cap. */
export const GREP_MAX_HITS = 5000;

/** Byte offset of a character offset in a scanned part, or null when it cannot be exact. */
function byteOffset(p: { text: string; enc: 'latin1' | 'utf8' | null }, index: number): number | null {
  if (p.enc === 'latin1') return index;
  if (p.enc === null) return null;
  return Buffer.byteLength(p.text.slice(0, index), 'utf8');
}

/** WHATWG URL parsing for scripts (the sandbox has no URL class). */
/**
 * Format slips in a request an agent wrote that Burp's Repeater would fix on Send but send()
 * delivers as given: bare LF line endings in the head, no blank line after the headers, and a
 * Content-Length that does not match the body. The request is still sent: a mismatch may be the
 * point of the test (request smuggling), so these are warnings, not errors.
 */
export function formatWarnings(raw: Buffer): string[] {
  const out: string[] = [];
  const crlf = raw.indexOf('\r\n\r\n');
  const lf = raw.indexOf('\n\n');
  let headEnd: number;
  let bodyStart: number;
  if (crlf >= 0 && (lf < 0 || crlf < lf)) [headEnd, bodyStart] = [crlf, crlf + 4];
  else if (lf >= 0) [headEnd, bodyStart] = [lf, lf + 2];
  else {
    [headEnd, bodyStart] = [raw.length, raw.length];
    out.push('the head has no blank line (CRLF CRLF) after the headers: the server will wait for the rest of the request');
  }
  const head = raw.subarray(0, headEnd).toString('latin1');
  const bareLf = (raw.subarray(0, bodyStart).toString('latin1').match(/(?<!\r)\n/g) ?? []).length;
  if (bareLf > 0) {
    out.push(`the head has ${bareLf} bare LF line ending(s): send() delivers them as given (Repeater would turn them into CRLF), and many servers reject them; use \\r\\n`);
  }
  const bodyLen = raw.length - bodyStart;
  const cls = [...head.matchAll(/^content-length:[ \t]*(.*?)[ \t]*\r?$/gim)].map((m) => m[1]);
  const chunked = /^transfer-encoding:.*chunked/im.test(head);
  if (cls.length > 1) out.push(`the head has ${cls.length} Content-Length headers`);
  else if (cls.length === 1 && !chunked && cls[0] !== String(bodyLen)) {
    out.push(`Content-Length is ${JSON.stringify(cls[0])} but the body is ${bodyLen} bytes: send() does not fix it (Repeater would); set it to ${bodyLen} unless the mismatch is the test`);
  } else if (cls.length === 0 && !chunked && bodyLen > 0) {
    out.push(`the body is ${bodyLen} bytes but there is no Content-Length or chunked Transfer-Encoding: the server cannot tell where it ends`);
  }
  return out;
}

function parseUrl(raw: unknown) {
  if (typeof raw !== 'string') throw new ApiError('BAD_ARGUMENT', 'parseUrl takes a string');
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new ApiError('BAD_ARGUMENT', `not an absolute URL: ${raw.slice(0, 200)}`);
  }
  return {
    protocol: u.protocol.replace(/:$/, ''),
    host: u.hostname,
    port: u.port === '' ? (u.protocol === 'https:' ? 443 : u.protocol === 'http:' ? 80 : null) : Number(u.port),
    path: u.pathname,
    query: u.search.replace(/^\?/, ''),
    params: [...u.searchParams.entries()],
    fragment: u.hash.replace(/^#/, ''),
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
  const offset = Math.max(0, Math.min(len, int(slice?.offset, 'body.offset', 0)));
  const length = Math.max(0, Math.min(len - offset, int(slice?.length, 'body.length', len)));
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
    agent: item.agent !== null,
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
  /** Burp's isInScope() answers for this run; the scope can change between runs. */
  private scopeCache = new Map<string, boolean>();
  stats: RunStats = { itemsScanned: 0, bytesScanned: 0, hostCalls: 0 };
  /** Wall-clock deadline for scans; items past it are reported as skipped. */
  deadline = Number.POSITIVE_INFINITY;
  /** Told when a host call moves the deadline (a send waiting for approval), for the watchdog. */
  onDeadline: (deadline: number) => void = () => {};

  constructor(store: Store, bridge: () => Bridge | null = () => null) {
    this.store = store;
    this.bridge = bridge;
  }

  resetRun(deadline: number) {
    this.stats = { itemsScanned: 0, bytesScanned: 0, hostCalls: 0 };
    this.scopeCache.clear();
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
      case 'meta': {
        if (typeof args[0] !== 'string') throw new ApiError('BAD_ARGUMENT', 'meta(id): id must be a string such as "p:12"');
        const item = this.store.get(args[0]);
        if (!item) throw new ApiError('NOT_FOUND', `no item ${args[0]}`);
        return { ...meta(item), notes: item.notes };
      }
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
      case 'parseUrl':
        return parseUrl(args[0]);
      case 'byteLength':
        if (typeof args[0] !== 'string') throw new ApiError('BAD_ARGUMENT', 'byteLength takes a string');
        return Buffer.byteLength(args[0], 'utf8');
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
      case 'scopeRules':
        return this.scopeRules();
      case 'scopeCheck':
        return this.scopeCheck(args[0]);
      case 'scopeInclude':
        return this.scopeChange('include', args[0]);
      case 'scopeExclude':
        return this.scopeChange('exclude', args[0]);
      case 'configGet':
        return this.configGet(args[0], args[1]);
      case 'configSet':
        return this.configSet(args[0], args[1]);
      case 'run': {
        const r = this.store.run(int(args[0], 'runId', -1));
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
  /**
   * The text of one part, as scanned. `enc` says how to turn a character offset in it back
   * into a byte offset: headers are latin1 (one byte per character), bodies UTF-8; null for
   * a body that is not valid UTF-8, where replacement characters break the mapping.
   */
  private part(item: StoredItem, where: Where, deep: boolean): { text: string; bytes: number; enc: 'latin1' | 'utf8' | null } | null {
    if (where === 'url') {
      const u = url(item);
      return { text: u, bytes: Buffer.byteLength(u), enc: 'utf8' };
    }
    const [p, which] = where.split('.') as [Part, 'headers' | 'body'];
    const m = p === 'req' ? item.req : item.resp;
    if (!m) return { text: '', bytes: 0, enc: 'utf8' };
    if (which === 'headers') {
      const h = m.head; // one database read
      return { text: h.toString('latin1'), bytes: h.length, enc: 'latin1' };
    }
    let b = m.body;
    if (b === null) {
      if (!deep) return null;
      b = this.deferredBody(item, p, m);
      if (b === null) return null;
    }
    return { text: b.toString('utf8'), bytes: b.length, enc: isUtf8(b) ? 'utf8' : null };
  }

  /** Items passing metadata filters, in history order, honouring afterId. */
  private candidates(f: unknown): { cf: CompiledFilter; items: StoredItem[] } {
    const cf = compileFilter(f);
    let items = this.store.all().filter((i) => cf.test(i));
    const afterId = optStr((f as Filter | null | undefined)?.afterId, 'afterId');
    if (afterId !== undefined) {
      const anchor = this.store.get(afterId);
      if (!anchor) throw new ApiError('NOT_FOUND', `afterId ${afterId} is not in the history`);
      items = items.filter((i) => i.seq > anchor.seq);
    }
    if (cf.inScope !== undefined) {
      const want = cf.inScope;
      const inScope = this.inScopeOf(items.map(url));
      items = items.filter((i) => inScope.get(url(i)) === want);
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
    const limit = Math.max(1, Math.min(1000, int(o?.limit, 'limit', 50)));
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
    const msg = (m: Message, p: Part) => ({ ...headInfo(m.head), body: this.bodyOf(item, p, m, o?.body) });
    return { ...meta(item), notes: item.notes, req: msg(item.req, 'req'), resp: item.resp ? msg(item.resp, 'resp') : null };
  }

  private bodyOf(item: StoredItem, p: Part, m: Message, slice?: { offset?: number; length?: number }): Body {
    const b = m.body;
    if (b !== null) return body(b, slice);
    const len = m.len - m.bodyOffset;
    const offset = Math.max(0, Math.min(len, int(slice?.offset, 'body.offset', 0)));
    const length = Math.max(0, Math.min(len - offset, DEFERRED_SLICE_MAX, int(slice?.length, 'body.length', DEFERRED_SLICE_DEFAULT)));
    const bytes = length === 0 ? Buffer.alloc(0) : this.raw(item.id, p, m.bodyOffset + offset, length);
    return { ...decode(bytes), len, sha256: null, slice: { offset, length: bytes.length }, deferred: true };
  }

  grep(f: unknown, re: unknown, o: { in: Where[]; flags?: string; context?: number; max?: number } & ScanOptions) {
    const where = checkWhere(o?.in, 'grep options');
    const rx = compile(re, o?.flags, 'g');
    const ctx = Math.max(0, Math.min(400, int(o?.context, 'context', 60)));
    const max = int(o?.max, 'max', 50);
    if (max < 1 || max > GREP_MAX_HITS) throw new ApiError('BAD_ARGUMENT', `grep max must be 1-${GREP_MAX_HITS}; count the rest with totalHits, or narrow the filter`);
    const deep = o?.deep === true;
    const { matched, cov } = this.scan(f, deep);
    const hits: { id: string; in: Where; offset: number; byteOffset: number | null; snippet: Body }[] = [];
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
            hits.push({ id: item.id, in: w, offset: m.index, byteOffset: byteOffset(p, m.index), snippet: { text: p.text.slice(start, end), encoding: 'utf8', len: p.text.length, sha256: null, slice: { offset: start, length: end - start } } });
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
    const firstHits: { id: string; in: Where; offset: number; byteOffset: number | null }[] = [];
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
          if (firstHits.length < 5) firstHits.push({ id: item.id, in: w, offset: m.index, byteOffset: byteOffset(p, m.index) });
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
    if (!b) throw new ApiError('BRIDGE_DOWN', 'no bridge: is Burp running with the Bwrp MCP extension loaded?');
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
    const b = m.body;
    if (b !== null) return Buffer.concat([m.head, b]);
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
    // A replay of a recorded request ({ from } alone) is sent as Burp saw it: nothing to warn about.
    const a = arg as { raw?: unknown; rawB64?: unknown };
    const warnings = a.raw !== undefined || a.rawB64 !== undefined ? formatWarnings(input.raw) : [];
    const w = this.waitingForHuman(() => this.bridged((b) => b.send(input)));
    const item = this.get(this.store.put(w).id);
    return warnings.length > 0 ? { ...item, warnings } : item;
  }

  /** A bridge call that may wait for a human in Burp: that wait does not count against the script. */
  private waitingForHuman<T>(fn: () => T): T {
    const started = Date.now();
    // The bridge may wait up to 120 s for a human, plus transfer time: tell the watchdog first.
    this.onDeadline(Math.max(this.deadline, started + SEND_MAX_WAIT_MS));
    try {
      return fn();
    } finally {
      this.deadline += Date.now() - started;
      this.onDeadline(this.deadline);
    }
  }

  /** isInScope() for each distinct URL, batched; answers are cached for the run. */
  private inScopeOf(urls: string[]): Map<string, boolean> {
    const missing = [...new Set(urls)].filter((u) => !this.scopeCache.has(u));
    for (let i = 0; i < missing.length; i += SCOPE_BATCH) {
      const batch = missing.slice(i, i + SCOPE_BATCH);
      const answers = this.bridged((b) => b.scopeCheck(batch));
      batch.forEach((u, n) => this.scopeCache.set(u, answers[n] === true));
    }
    return this.scopeCache;
  }

  scopeRules() {
    const all = this.settings('project', ['target.scope']) as { target?: { scope?: Record<string, unknown> } };
    const sc = all.target?.scope;
    if (!sc) throw new ApiError('BRIDGE_ERROR', 'Burp exported no target.scope section');
    const list = (v: unknown) => (Array.isArray(v) ? v : []) as Record<string, unknown>[];
    return { advanced: sc.advanced_mode === true, include: list(sc.include), exclude: list(sc.exclude) };
  }

  scopeCheck(arg: unknown) {
    const one = typeof arg === 'string';
    const urls = one ? [arg] : arg;
    if (!Array.isArray(urls) || urls.length === 0 || !urls.every((u) => typeof u === 'string' && HTTP_URL.test(u))) {
      throw new ApiError('BAD_ARGUMENT', 'scope.check takes an http(s) URL or a non-empty array of them');
    }
    const answers = this.inScopeOf(urls as string[]);
    const out = (urls as string[]).map((u) => answers.get(u) === true);
    return one ? out[0] : out;
  }

  scopeChange(op: 'include' | 'exclude', arg: unknown) {
    if (typeof arg !== 'string' || !HTTP_URL.test(arg)) throw new ApiError('BAD_ARGUMENT', `scope.${op} takes an http(s) URL`);
    const inScope = this.waitingForHuman(() => this.bridged((b) => b.scopeChange(op, arg)));
    this.scopeCache.clear();
    return { ok: true, inScope };
  }

  private settingsKind(o: unknown): SettingsKind {
    const opts = plainObject(o, 'options');
    for (const k of Object.keys(opts)) if (k !== 'user') throw new ApiError('BAD_ARGUMENT', `unknown option ${JSON.stringify(k)}; allowed: user`);
    if (opts.user !== undefined && typeof opts.user !== 'boolean') throw new ApiError('BAD_ARGUMENT', 'user must be true or false');
    return opts.user === true ? 'user' : 'project';
  }

  private settings(kind: SettingsKind, paths: string[]): unknown {
    const text = this.bridged((b) => b.config(kind, paths));
    try {
      return JSON.parse(text);
    } catch {
      throw new ApiError('BRIDGE_ERROR', `Burp exported settings that are not JSON (${text.length} chars)`);
    }
  }

  configGet(p: unknown, o: unknown) {
    const kind = this.settingsKind(o);
    const paths = p === undefined || p === null ? [] : typeof p === 'string' ? [p] : p;
    if (!Array.isArray(paths) || !paths.every((x) => typeof x === 'string' && SETTINGS_PATH.test(x))) {
      throw new ApiError('BAD_ARGUMENT', 'config.get takes a dot-separated settings path (e.g. "target.scope"), an array of them, or nothing for all');
    }
    return redactSecrets(this.settings(kind, paths as string[]));
  }

  configSet(v: unknown, o: unknown) {
    const kind = this.settingsKind(o);
    if (typeof v !== 'object' || v === null || Array.isArray(v) || Object.keys(v).length === 0) {
      throw new ApiError('BAD_ARGUMENT', 'config.set takes a non-empty object shaped like config.get() output');
    }
    if (JSON.stringify(v).includes(JSON.stringify(REDACTED))) {
      throw new ApiError('BAD_ARGUMENT', `the settings contain ${REDACTED}: config.get() hides secrets, so write back only the keys you change`);
    }
    this.waitingForHuman(() => this.bridged((b) => b.configSet(kind, JSON.stringify(v, null, 2))));
    this.scopeCache.clear();
    return { applied: true, now: redactSecrets(this.settings(kind, settingsPaths(v as Record<string, unknown>))) };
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
    const raw = plainObject(f, 'issue filter');
    const known = new Set(['severity', 'confidence', 'host', 'name']);
    for (const k of Object.keys(raw)) if (!known.has(k)) throw new ApiError('BAD_FILTER', `unknown issue filter key ${JSON.stringify(k)}; allowed: ${[...known].join(', ')}`);
    const flt = { severity: optStrArr(raw.severity, 'severity'), confidence: optStrArr(raw.confidence, 'confidence'), host: optStr(raw.host, 'host'), name: optStr(raw.name, 'name') };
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
    const offset = Math.max(0, Math.min(m.len, int(slice?.offset, 'offset', 0)));
    const length = Math.max(0, Math.min(m.len - offset, DEFERRED_SLICE_MAX, int(slice?.length, 'length', DEFERRED_SLICE_DEFAULT)));
    const bytes = length === 0 ? Buffer.alloc(0) : this.bridged((b) => b.wsRaw(m.id, offset, length));
    return { ...decode(bytes), len: m.len, sha256: null, slice: { offset, length: bytes.length }, deferred: true };
  }

  ws(f: unknown, o?: { limit?: number; order?: 'asc' | 'desc' } & ScanOptions) {
    const raw = plainObject(f, 'ws filter');
    const known = new Set(['host', 'hostSuffix', 'direction', 'wsId', 'path', 'since', 'until', 'match']);
    for (const k of Object.keys(raw)) if (!known.has(k)) throw new ApiError('BAD_FILTER', `unknown ws filter key ${JSON.stringify(k)}; allowed: ${[...known].join(', ')}`);
    const host = optStr(raw.host, 'host')?.toLowerCase();
    const suffix = optStr(raw.hostSuffix, 'hostSuffix')?.toLowerCase().replace(/^\./, '');
    const pathSrc = optStr(raw.path, 'path');
    const pathRe = pathSrc === undefined ? undefined : compile(pathSrc, undefined);
    const matchObj = raw.match === undefined || raw.match === null ? undefined : plainObject(raw.match, 'match');
    const re = matchObj === undefined ? undefined : compile(matchObj.re, matchObj.flags);
    const since = optTime(raw.since, 'since');
    const until = optTime(raw.until, 'until');
    const flt = { direction: optStr(raw.direction, 'direction'), wsId: raw.wsId === undefined || raw.wsId === null ? undefined : int(raw.wsId, 'wsId', 0) };
    const limit = Math.max(1, Math.min(1000, int(o?.limit, 'limit', 100)));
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
