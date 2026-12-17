// Code Mode sandbox: QuickJS compiled to WebAssembly. The script gets no fs, net,
// process or require; its only way out is the frozen `burp` object, whose calls are
// marshalled as JSON to HostApi in Node.

import { getQuickJS } from 'quickjs-emscripten';
import type { QuickJSContext, QuickJSHandle } from 'quickjs-emscripten';
import type { HostApi } from './api.ts';

/** Most a script may print in one run. Past it the script stops with OUTPUT_LIMIT. */
export const STDOUT_LIMIT = 64 << 20;

export interface RunOptions {
  timeoutMs: number;
  memoryBytes: number;
}

export interface RunResult {
  ok: boolean;
  stdout: string;
  result: unknown;
  error?: { code: string; message: string; line?: number };
  ms: number;
}

const PRELUDE = String.raw`
(function () {
  const host = globalThis.__host, out = globalThis.__print;
  delete globalThis.__host; delete globalThis.__print;
  const fmt = (x) => typeof x === 'string' ? x : JSON.stringify(x, null, 2);
  const print = (...a) => out(a.map(fmt).join(' '));
  globalThis.print = print;
  globalThis.console = Object.freeze({ log: print, info: print, warn: print, error: print });
  const call = (name, args) => {
    const r = JSON.parse(host(name, JSON.stringify(args)));
    if (!r.ok) { const e = new Error(r.message); e.name = 'BurpError'; e.code = r.code; throw e; }
    return r.v;
  };
  const cookies = (h) => {
    const o = {};
    String(h || '').split(';').forEach((kv) => { const i = kv.indexOf('='); if (i > 0) o[kv.slice(0, i).trim()] = kv.slice(i + 1).trim(); });
    return o;
  };
  globalThis.burp = Object.freeze({
    query: (f, o) => call('query', [f, o]),
    get: (id, o) => call('get', [id, o]),
    meta: (id) => call('meta', [id]),
    grep: (f, re, o) => call('grep', [f, re, o]),
    assertAbsent: (needle, f, o) => call('assertAbsent', [needle, f, o]),
    timeline: (f) => call('timeline', [f]),
    run: (id) => call('run', [id]),
    header: (item, part, name) => {
      const m = item && item[part];
      if (!m) return [];
      const n = String(name).toLowerCase();
      return m.headers.filter((h) => h[0].toLowerCase() === n).map((h) => h[1]);
    },
    send: (r) => call('send', [r]),
    repeater: (r) => call('repeater', [r]),
    rawRequest: (id) => call('rawRequest', [id]),
    issues: (f) => call('issues', [f]),
    ws: (f, o) => call('ws', [f, o]),
    wsGet: (id, o) => call('wsGet', [id, o]),
    collaborator: Object.freeze({
      payload: (customData) => call('collabPayload', [customData]),
      interactions: (payloadId) => call('collabInteractions', [payloadId]),
      health: () => call('collabHealth', []),
    }),
    scope: Object.freeze({
      rules: () => call('scopeRules', []),
      check: (url) => call('scopeCheck', [url]),
      include: (url) => call('scopeInclude', [url]),
      exclude: (url) => call('scopeExclude', [url]),
    }),
    config: Object.freeze({
      get: (paths, o) => call('configGet', [paths, o]),
      set: (settings, o) => call('configSet', [settings, o]),
    }),
    util: Object.freeze({
      b64decode: (s) => call('b64decode', [s]),
      b64encode: (s) => call('b64encode', [s]),
      urlDecode: (s) => call('urlDecode', [s]),
      jwtDecode: (t) => call('jwtDecode', [t]),
      parseUrl: (u) => call('parseUrl', [u]),
      byteLength: (s) => call('byteLength', [s]),
      cookies,
    }),
  });
})();
`;

function errorFrom(ctx: QuickJSContext, h: QuickJSHandle): RunResult['error'] {
  const e = ctx.dump(h) as { name?: string; message?: string; code?: string; stack?: string } | string;
  if (typeof e !== 'object' || e === null) return { code: 'SCRIPT_ERROR', message: String(e) };
  const msg = e.message ?? String(e);
  let code = e.code ?? (e.name === 'SyntaxError' ? 'SYNTAX_ERROR' : 'SCRIPT_ERROR');
  if (/interrupted/i.test(msg)) code = 'TIMEOUT';
  if (msg.startsWith('OUTPUT_LIMIT:')) code = 'OUTPUT_LIMIT';
  if (/out of memory/i.test(msg)) code = 'MEMORY_LIMIT';
  const m = /script\.js:(\d+)/.exec(e.stack ?? '');
  // The user's code is wrapped in a function on line 1, so its line N is file line N + 1.
  return { code, message: msg, line: m && Number(m[1]) > 1 ? Number(m[1]) - 1 : undefined };
}

export async function runScript(code: string, host: HostApi, opts: RunOptions): Promise<RunResult> {
  const QuickJS = await getQuickJS();
  const started = Date.now();
  const deadline = started + opts.timeoutMs;
  host.resetRun(deadline);
  const rt = QuickJS.newRuntime();
  rt.setMemoryLimit(opts.memoryBytes);
  rt.setMaxStackSize(1024 * 1024);
  // Read the deadline on every check: host calls that wait for a human extend it.
  rt.setInterruptHandler(() => Date.now() > host.deadline);
  const ctx = rt.newContext();
  let stdout = '';
  try {
    let overLimit = false;
    const printFn = ctx.newFunction('__print', (s) => {
      if (overLimit || stdout.length > STDOUT_LIMIT) {
        overLimit = true;
        return { error: ctx.newError({ name: 'BurpError', message: `OUTPUT_LIMIT: the script printed more than ${STDOUT_LIMIT} characters; print less (the store keeps the data)` }) };
      }
      stdout += ctx.getString(s) + '\n';
    });
    ctx.setProp(ctx.global, '__print', printFn);
    printFn.dispose();
    const hostFn = ctx.newFunction('__host', (nameH, argsH) => {
      const name = ctx.getString(nameH);
      let reply: string;
      try {
        const v = host.call(name, JSON.parse(ctx.getString(argsH)) as unknown[]);
        reply = JSON.stringify({ ok: true, v: v === undefined ? null : v });
      } catch (e) {
        const err = e as { code?: string; message?: string };
        reply = JSON.stringify({ ok: false, code: err.code ?? 'HOST_ERROR', message: err.message ?? String(e) });
      }
      return ctx.newString(reply);
    });
    ctx.setProp(ctx.global, '__host', hostFn);
    hostFn.dispose();
    ctx.unwrapResult(ctx.evalCode(PRELUDE, 'prelude.js')).dispose();

    const res = ctx.evalCode(`globalThis.__result = (function () {\n${code}\n})();`, 'script.js');
    if (res.error) {
      const error = errorFrom(ctx, res.error);
      res.error.dispose();
      return { ok: false, stdout, result: null, error, ms: Date.now() - started };
    }
    res.value.dispose();
    // Normalise sync and async scripts: wrap the result in a promise and drain jobs.
    const promise = ctx.unwrapResult(ctx.evalCode('Promise.resolve(globalThis.__result)', 'settle.js'));
    rt.executePendingJobs();
    const state = ctx.getPromiseState(promise);
    promise.dispose();
    if (state.type === 'pending') {
      return { ok: false, stdout, result: null, error: { code: 'PENDING', message: 'returned promise never settled' }, ms: Date.now() - started };
    }
    if (state.type === 'rejected') {
      const error = errorFrom(ctx, state.error);
      state.error.dispose();
      return { ok: false, stdout, result: null, error, ms: Date.now() - started };
    }
    const result = ctx.dump(state.value);
    state.value.dispose();
    return { ok: true, stdout, result: result === undefined ? null : result, ms: Date.now() - started };
  } finally {
    ctx.dispose();
    rt.dispose();
  }
}
