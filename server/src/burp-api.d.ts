// bwrp-mcp: the `burp` global available to scripts run by the `execute` tool.
//
// Rules for using it:
// - Print only what answers the question. Everything you print or return comes back
//   to you; the full data stays in the store.
// - Errors throw a BurpError with a `code` (BAD_FILTER, BAD_REGEX, NOT_FOUND,
//   BAD_ARGUMENT, NOT_IMPLEMENTED). Do not catch them to carry on with empty data.
// - State that something is ABSENT only from assertAbsent() with absent === true
//   (which implies skipped === 0). absent === null means part of the data was not
//   scanned (time budget), so nothing can be concluded.
// - A partial value is always an object with `len` (true size) and `slice`; there is
//   no truncation marker inside any string.
// - `host` compares the parsed request host exactly; `hostSuffix: "example.com"`
//   matches a.example.com but not example.com.evil.test. Never match hosts as URL
//   substrings.

type Where = 'url' | 'req.headers' | 'req.body' | 'resp.headers' | 'resp.body';
type Source = 'proxy' | 'repeater' | 'intruder' | 'scanner' | 'extension';

interface Filter {
  source?: Source[];
  host?: string;
  hostSuffix?: string;
  method?: string[];
  /** Regex on the path only (query string excluded). */
  path?: string;
  status?: number[];
  /** ISO-8601, compared with Burp's own request time. */
  since?: string;
  until?: string;
  /** Only items recorded after this id. */
  afterId?: string;
  /** Every entry must match in at least one of its parts. Flags: i, m, s, u. */
  match?: { in: Where[]; re: string; flags?: string }[];
}

interface Coverage {
  scannedItems: number;
  scannedBytes: number;
  skipped: number;
}

interface ItemMeta {
  /** "p:<n>" = proxy history, "x:<n>" = other tools (Repeater, Intruder, ...). */
  id: string;
  source: Source;
  time: string;
  method: string;
  host: string;
  port: number;
  secure: boolean;
  path: string;
  status: number | null;
  mime: string | null;
  edited: boolean;
  reqLen: number;
  respLen: number;
}

interface Body {
  text: string;
  encoding: 'utf8' | 'base64';
  /** True size in bytes of the whole body. */
  len: number;
  sha256: string;
  /** Present when `text` is only part of the body. */
  slice?: { offset: number; length: number };
}

interface Msg {
  line: string;
  headers: [string, string][];
  body: Body;
}

interface Item extends ItemMeta {
  notes: string | null;
  req: Msg;
  resp: Msg | null;
}

declare const burp: {
  /** Items matching the filter, metadata only. Default limit 50, max 1000. */
  query(f?: Filter, o?: { limit?: number; order?: 'asc' | 'desc' }): { items: ItemMeta[]; total: number; returned: number; cursor: string | null } & Coverage;
  /** One full item. Bodies are complete unless o.body asks for a slice. Throws NOT_FOUND. */
  get(id: string, o?: { body?: { offset?: number; length?: number } }): Item;
  /** All values of a header, case-insensitive. Pure helper, no host call. */
  header(item: Item, part: 'req' | 'resp', name: string): string[];
  /** Regex hits with context. offset = character offset in the decoded part. */
  grep(
    f: Filter | undefined,
    re: string,
    o: { in: Where[]; flags?: string; context?: number; max?: number },
  ): { hits: { id: string; in: Where; offset: number; snippet: Body }[]; totalHits: number; more: number } & Coverage;
  /** Exhaustive search for a literal string or { re }. The only valid basis for an absence claim. */
  assertAbsent(
    needle: string | { re: string; flags?: string },
    f: Filter | undefined,
    o: { in: Where[] },
  ): { absent: boolean | null; hitCount: number; firstHits: { id: string; in: Where; offset: number }[] } & Coverage;
  /** Compact rows in history order. */
  timeline(f?: Filter): { rows: { id: string; time: string; source: Source; method: string; host: string; path: string; status: number | null }[] } & Coverage;
  /** M3: send a request through Burp (scope check + approval). Throws NOT_IMPLEMENTED in M0. */
  send(req: { raw: string; host: string; port: number; secure: boolean; http2?: boolean }): Item;
  /** M3: open a Repeater tab. Throws NOT_IMPLEMENTED in M0. */
  repeater(req: { raw: string; host: string; port: number; secure: boolean; name?: string }): void;
  util: {
    b64decode(s: string): string;
    b64encode(s: string): string;
    urlDecode(s: string): string;
    jwtDecode(t: string): { header: object; payload: object; signed: boolean };
    cookies(cookieHeader: string): Record<string, string>;
  };
};

/** Prints values (objects as JSON). console.log is an alias. */
declare function print(...values: unknown[]): void;
