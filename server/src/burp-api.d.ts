// bwrp-mcp: the `burp` global available to scripts run by the `execute` tool.
//
// Rules for using it:
// - Print only what answers the question. Everything you print or return comes back
//   to you; the full data stays in the store.
// - Every execute() reply carries a run_id; the run (code, full output) is kept in the
//   project's evidence store. Cite run_id in findings; burp.run(id) reads one back.
// - Errors throw a BurpError with a `code` (BAD_FILTER, BAD_REGEX, NOT_FOUND,
//   BAD_ARGUMENT, TOO_LARGE, OUT_OF_SCOPE, DENIED, APPROVAL_TIMEOUT, NO_UI, NOT_AVAILABLE,
//   FORBIDDEN_SETTING, BAD_CONFIG, COLLABORATOR_UNREACHABLE, BRIDGE_DOWN). Do not catch them
//   to carry on with empty data.
// - State that something is ABSENT only from assertAbsent() with absent === true
//   (which implies skipped === 0). absent === null means part of the data was not
//   scanned (time budget), so nothing can be concluded.
// - A partial value is always an object with `len` (true size) and `slice`; there is
//   no truncation marker inside any string.
// - Messages over 1 MiB are DEFERRED: headers are always searchable, but their bodies
//   stay in Burp. Scans skip deferred bodies (they show up in `skipped`/`skippedIds`)
//   unless you pass `deep: true`, which reads them from Burp (up to 256 MiB each; slower).
//   get() returns a 64 KiB slice of a deferred body by default; ask for other slices
//   with `body: { offset, length }` (max 8 MiB per call). A body over 256 MiB is never
//   scanned, even with deep: exclude it with a filter and say so in your report.
// - Offsets: get()'s `body.offset` counts BYTES. grep/assertAbsent hits give `offset` in
//   characters of the decoded text and `byteOffset` in bytes; pass byteOffset to get().
//   byteOffset is null for a body that is not valid UTF-8.
// - The sandbox is plain ES2023: no URL, TextEncoder, fetch or timers. Use
//   burp.util.parseUrl and burp.util.byteLength instead.
// - burp.send() sends ONLY to targets in Burp's target scope, and a human approves each
//   request in a Burp dialog (or allows the host for the session). It may block up to
//   2 minutes; that wait does not count against timeout_ms. Refusals throw OUT_OF_SCOPE,
//   DENIED, APPROVAL_TIMEOUT or NO_UI: report them, do not retry around them.
// - The target scope is the engagement's scope: read it with burp.scope.rules(), check URLs
//   with burp.scope.check(), and filter history with `inScope: true`. Change it
//   (scope.include/exclude) or other Burp settings (config.set) only when the human asked.
//   It works only after they enable config tools in Burp's Bwrp MCP tab (else NOT_AVAILABLE),
//   and each change is approved in Burp like a send unless they turned approval off.
//   Settings that load extensions or Bambdas throw FORBIDDEN_SETTING. config.get() shows
//   secrets as "<redacted>"; config.set() refuses that placeholder, so write back only the
//   keys you change.
// - `host` compares the parsed request host exactly; `hostSuffix: "example.com"`
//   matches a.example.com but not example.com.evil.test. Never match hosts as URL
//   substrings.
// - Your own traffic: route your browser or HTTP client through an agent proxy listener
//   (the ports in the second line of this header). Burp labels those requests in Proxy
//   history, and `agent` in the filter selects them: `{ agent: true }` is yours,
//   `{ agent: false }` only the human's. burp.send() traffic is always yours.

type Where = 'url' | 'req.headers' | 'req.body' | 'resp.headers' | 'resp.body';
/**
 * proxy, repeater, intruder, scanner, extension, bwrp (sent by burp.send), issue (Scanner
 * evidence; only returned when `source` asks for it), or another Burp tool name in lowercase.
 */
type Source = string;

interface Filter {
  source?: Source[];
  host?: string;
  hostSuffix?: string;
  method?: string[];
  /** Regex on the path only (query string excluded). */
  path?: string;
  status?: number[];
  /** true: only the agent's traffic; false: only everyone else's. */
  agent?: boolean;
  /** ISO-8601, compared with Burp's own request time. */
  since?: string;
  until?: string;
  /** Only items recorded after this id. */
  afterId?: string;
  /** Every entry must match in at least one of its parts. Flags: i, m, s, u. */
  match?: { in: Where[]; re: string; flags?: string }[];
  /** true: only items Burp's target scope includes (Burp's own check, on the full URL); false: only the rest. */
  inScope?: boolean;
}

interface Coverage {
  /** Items whose requested parts were all read. */
  scannedItems: number;
  scannedBytes: number;
  /** Items with a requested part not read: deferred body without deep, body > 256 MiB, or time budget. */
  skipped: number;
  /** Up to 20 skipped ids. */
  skippedIds: string[];
}

interface ScanOptions {
  /** Read deferred (> 1 MiB) bodies from Burp so they are scanned too. */
  deep?: boolean;
}

interface ItemMeta {
  /** "p:<n>" = proxy history (Burp's own id), "x:<instance>.<n>" = other tools (Repeater, Intruder, ...). */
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
  /** true when Burp's proxy or tool changed the request or response in flight. */
  edited: boolean;
  /** false while Burp still waits for the response (resp is null until then). */
  complete: boolean;
  /** true when you sent it: through an agent proxy listener, or with burp.send(). */
  agent: boolean;
  /** true when a message is over 1 MiB and its body stays in Burp until read. */
  deferred: boolean;
  reqLen: number;
  respLen: number;
}

interface Body {
  text: string;
  encoding: 'utf8' | 'base64';
  /** True size in bytes of the whole body. */
  len: number;
  /** sha256 of the whole body; null when only a slice of a deferred body was read. */
  sha256: string | null;
  /** Present when `text` is only part of the body. */
  slice?: { offset: number; length: number };
  /** Present when the body is deferred (only the slice was read from Burp). */
  deferred?: true;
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
  /**
   * Items matching the filter, metadata only. Default limit 50, max 1000. `total` counts every
   * match of the filter, including afterId: with afterId it is what is left after the cursor.
   * Page with { ...f, afterId: cursor } until cursor is null.
   */
  query(f?: Filter, o?: { limit?: number; order?: 'asc' | 'desc' } & ScanOptions): { items: ItemMeta[]; total: number; returned: number; cursor: string | null } & Coverage;
  /** One item. Bodies are complete unless deferred or o.body asks for a slice. Throws NOT_FOUND. */
  get(id: string, o?: { body?: { offset?: number; length?: number } }): Item;
  /** One item's metadata and notes, without reading any message. Throws NOT_FOUND. */
  meta(id: string): ItemMeta & { notes: string | null };
  /** All values of a header, case-insensitive. Pure helper, no host call. */
  header(item: Item, part: 'req' | 'resp', name: string): string[];
  /**
   * Regex hits with context. offset: characters into the decoded part; byteOffset: bytes,
   * for get()'s body.offset. max: default 50, at most 5000 (more throws BAD_ARGUMENT);
   * totalHits counts every hit, `more` the ones not returned.
   */
  grep(
    f: Filter | undefined,
    re: string,
    o: { in: Where[]; flags?: string; context?: number; max?: number } & ScanOptions,
  ): { hits: { id: string; in: Where; offset: number; byteOffset: number | null; snippet: Body }[]; totalHits: number; more: number } & Coverage;
  /** Exhaustive search for a literal string or { re }. The only valid basis for an absence claim. */
  assertAbsent(
    needle: string | { re: string; flags?: string },
    f: Filter | undefined,
    o: { in: Where[] } & ScanOptions,
  ): { absent: boolean | null; hitCount: number; firstHits: { id: string; in: Where; offset: number; byteOffset: number | null }[] } & Coverage;
  /** Compact rows in history order. */
  timeline(f?: Filter): { rows: { id: string; time: string; source: Source; method: string; host: string; path: string; status: number | null }[] } & Coverage;
  /** A previous execute() run of this project (code, full stdout, result, stats), by the run_id its reply carried. */
  run(runId: number): { run_id: number; time: string; ok: boolean; code: string; stdout: string; result: unknown; error: unknown; stats: object };
  /**
   * Sends a request through Burp: target scope check, then human approval in Burp. Returns the
   * recorded item (source "bwrp"), also stored for later queries. Give the request as `raw`
   * text (sent as UTF-8, byte for byte), `rawB64`, or `from` an item id to replay it unchanged;
   * host/port/secure default to that item's. http2: undefined lets Burp negotiate.
   * Unlike Repeater, send() fixes nothing: for `raw`/`rawB64` input, `warnings` lists bare LF
   * line endings, a missing blank line after the headers, or a Content-Length that does not
   * match the body. The request was still sent; check warnings before trusting the response.
   */
  send(req: SendInput): Item & { warnings?: string[] };
  /** Opens a Repeater tab with the request (nothing is sent). */
  repeater(req: SendInput & { name?: string }): { ok: true; name: string };
  /** The exact request bytes of an item as text, to edit and pass to send({ raw }). */
  rawRequest(id: string): { text: string; encoding: 'utf8' | 'base64'; len: number; sha256: string };
  /** Scanner issues (fetched fresh, stored with first-seen time). Evidence ids work with get() and send({ from }). */
  issues(f?: { severity?: ('high' | 'medium' | 'low' | 'information' | 'false_positive')[]; confidence?: ('certain' | 'firm' | 'tentative')[]; host?: string; name?: string }): Issue[];
  /** Proxy WebSocket messages. Payloads over 64 KiB come as a slice; match scans whole payloads (deferred ones with deep). */
  ws(
    f?: { host?: string; hostSuffix?: string; direction?: 'client_to_server' | 'server_to_client'; wsId?: number; path?: string; since?: string; until?: string; match?: { re: string; flags?: string } },
    o?: { limit?: number; order?: 'asc' | 'desc' } & ScanOptions,
  ): { messages: WsMessage[]; total: number; returned: number; cursor: string | null } & Coverage;
  /** One WebSocket message, with any slice of its payload. */
  wsGet(id: string, slice?: { offset?: number; length?: number }): WsMessage;
  collaborator: {
    /** A new Burp Collaborator payload (Burp Professional). customData: 1-16 letters or digits. Put `payload` in your test input. */
    payload(customData?: string): { payload: string; id: string; server: string; custom_data: string | null };
    /**
     * Interactions (DNS, HTTP, SMTP) for one payload id, or all. Each is stored, so polling again
     * never loses one. Interactions can take a minute to arrive: poll again before concluding.
     * Throws COLLABORATOR_UNREACHABLE instead of returning [] when Burp cannot resolve its
     * polling server, because then an empty list would prove nothing.
     */
    interactions(payloadId?: string): Interaction[];
    /** Whether Burp can resolve the Collaborator polling host (null: cannot be checked). */
    health(): { server: string; polling_host: string | null; polling_resolves: boolean | null; detail: string | null };
  };
  scope: {
    /**
     * Target > Scope rules as Burp stores them. Simple mode: { enabled, prefix }; advanced mode:
     * { enabled, protocol, host, port, file } with regexes. exclude wins over include.
     */
    rules(): { advanced: boolean; include: Record<string, unknown>[]; exclude: Record<string, unknown>[] };
    /** Burp's isInScope(), the same check burp.send() makes. An array gives an array of answers. */
    check(url: string): boolean;
    check(urls: string[]): boolean[];
    /** Adds a URL prefix to the scope, after approval in Burp. inScope: the check afterwards. */
    include(url: string): { ok: true; inScope: boolean };
    /** Excludes a URL prefix from the scope, after approval in Burp. */
    exclude(url: string): { ok: true; inScope: boolean };
  };
  config: {
    /**
     * Burp's settings as Burp exports them (Settings > ... > Save), project or `user: true`.
     * paths: dot-separated keys such as "proxy.request_listeners" or "target.scope"; none for
     * all (large: pick what you need). Secret values come back as "<redacted>".
     */
    get(paths?: string | string[], o?: { user?: boolean }): Record<string, unknown>;
    /**
     * Merges a fragment shaped like get() output into Burp's settings, after approval in Burp
     * (arrays are replaced whole). `now` re-reads the sections it touched, so you can see what
     * Burp kept.
     */
    set(settings: Record<string, unknown>, o?: { user?: boolean }): { applied: true; now: Record<string, unknown> };
  };
  util: {
    b64decode(s: string): string;
    b64encode(s: string): string;
    urlDecode(s: string): string;
    jwtDecode(t: string): { header: object; payload: object; signed: boolean };
    cookies(cookieHeader: string): Record<string, string>;
    /** WHATWG URL parsing; port filled in for http/https. Throws BAD_ARGUMENT for a relative URL. */
    parseUrl(url: string): { protocol: string; host: string; port: number | null; path: string; query: string; params: [string, string][]; fragment: string };
    /** UTF-8 length in bytes. */
    byteLength(s: string): number;
  };
};

interface SendInput {
  raw?: string;
  rawB64?: string;
  /** Item id to replay; its request bytes are used when raw/rawB64 are absent, and its target by default. */
  from?: string;
  host?: string;
  port?: number;
  secure?: boolean;
  http2?: boolean;
}

interface Issue {
  key: string;
  name: string;
  severity: string;
  confidence: string;
  baseUrl: string;
  host: string | null;
  firstSeen: string;
  detail: string | null;
  remediation: string | null;
  background: string | null;
  typeIndex: number;
  /** Item ids ("i:<key>.<n>") of the request/response pairs Burp attached. */
  evidence: string[];
  collaboratorInteractions: number;
}

interface WsMessage {
  id: string;
  time: string;
  wsId: number;
  direction: 'client_to_server' | 'server_to_client';
  host: string;
  path: string;
  edited?: boolean;
  len: number;
  deferred: boolean;
  payload: Body;
}

interface Interaction {
  id: string;
  type: string;
  time: string;
  clientIp: string;
  clientPort: number;
  customData: string | null;
  dns: { queryType: string; query: { text: string; encoding: 'utf8' | 'base64' } } | null;
  http: { protocol: string; request: Body | null; response: Body | null } | null;
  smtp: { protocol: string; conversation: string } | null;
}

/** Prints values (objects as JSON). console.log is an alias. */
declare function print(...values: unknown[]): void;
