// MCP-thread side of the execution worker. Each execute() gets a watchdog: if the worker is
// still busy past the script's deadline plus a grace period (host-side work the sandbox
// cannot interrupt, such as a regex backtracking forever over a large body), the worker is
// terminated and the call fails with TIMEOUT. The next call starts a fresh worker, which
// reopens the evidence store from disk. The MCP server itself never hangs.

import { Worker } from 'node:worker_threads';
import { extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { BridgeConfig, ExecuteResult, RunHooks, RuntimeLike } from './runtime.ts';

/** Time allowed for the pre-script sync (first sync of a large project, slow Burp). */
const SYNC_ALLOWANCE_MS = 15 * 60_000;

interface Pending {
  resolve: (v: unknown) => void;
  expireAt: number; // 0 = queued, no watchdog yet
  timer: NodeJS.Timeout | null;
  kind: 'execute' | 'status' | 'close';
  hooks?: RunHooks;
}

export interface IsolationOptions {
  graceMs?: number;
  /** V8 old-generation limit for the worker; going over it fails the call, not the server. */
  maxOldGenerationSizeMb?: number;
}

export class IsolatedRuntime implements RuntimeLike {
  private worker: Worker | null = null;
  private readonly pending = new Map<number, Pending>();
  private seq = 0;
  private readonly config: { bridge: BridgeConfig; root: string | null };
  private readonly graceMs: number;
  private readonly maxOld: number;
  /** Number of workers terminated by the watchdog or lost to a crash (for tests and status). */
  restarts = 0;

  constructor(config: { bridge: BridgeConfig; root: string | null }, opts: IsolationOptions = {}) {
    this.config = config;
    this.graceMs = opts.graceMs ?? 5_000;
    this.maxOld = opts.maxOldGenerationSizeMb ?? 4_096;
  }

  private ensure(): Worker {
    if (this.worker) return this.worker;
    const here = fileURLToPath(import.meta.url);
    const w = new Worker(new URL(`./worker${extname(here)}`, import.meta.url), {
      workerData: this.config,
      resourceLimits: { maxOldGenerationSizeMb: this.maxOld },
    });
    w.on('message', (m: { id: number; started?: boolean; deadline?: number; value?: unknown; failure?: { code: string; message: string } }) => {
      const p = this.pending.get(m.id);
      if (!p) return;
      if (m.started) {
        p.hooks?.onStart?.();
        this.arm(m.id, Date.now() + SYNC_ALLOWANCE_MS);
      } else if (m.deadline !== undefined) {
        p.hooks?.onDeadline?.(m.deadline);
        this.arm(m.id, m.deadline + this.graceMs);
      } else {
        this.settle(m.id, m.failure ? this.failed(p, m.failure.code, m.failure.message) : m.value);
      }
    });
    w.on('error', (e: Error & { code?: string }) => this.lost(w, e.code === 'ERR_WORKER_OUT_OF_MEMORY' ? 'MEMORY_LIMIT' : 'WORKER_CRASH', e.message));
    w.on('exit', (code) => this.lost(w, 'WORKER_CRASH', `execution worker exited with code ${code}`));
    this.worker = w;
    return w;
  }

  private arm(id: number, expireAt: number) {
    const p = this.pending.get(id);
    if (!p) return;
    p.expireAt = expireAt;
    if (p.timer) clearTimeout(p.timer);
    p.timer = setTimeout(() => this.expire(id), Math.max(0, expireAt - Date.now()));
  }

  private expire(id: number) {
    const p = this.pending.get(id);
    if (!p || Date.now() < p.expireAt) return;
    const w = this.worker;
    this.worker = null;
    this.restarts++;
    // Fail the overrunning call first, then everything queued behind it on the same worker.
    this.settle(id, this.failed(p, 'TIMEOUT', 'the script overran its time limit inside host code (for example a regex that backtracks without end); the execution worker was stopped and restarted, and this run was not recorded'));
    for (const other of [...this.pending.keys()]) this.settle(other, this.failed(this.pending.get(other)!, 'WORKER_RESTARTED', 'the execution worker was restarted while this call was queued; run it again'));
    void w?.terminate();
  }

  private lost(w: Worker, code: string, message: string) {
    if (this.worker !== w) return; // already replaced (terminated by the watchdog)
    this.worker = null;
    this.restarts++;
    for (const id of [...this.pending.keys()]) this.settle(id, this.failed(this.pending.get(id)!, code, message));
  }

  private failed(p: Pending, code: string, message: string): unknown {
    if (p.kind === 'status') return `// bridge: ${code} - ${message}`;
    const r: ExecuteResult = { ok: false, stdout: '', result: null, error: { code, message }, stats: { items_scanned: 0, bytes_scanned: 0, host_calls: 0, ms: 0 }, runId: null };
    return r;
  }

  private settle(id: number, value: unknown) {
    const p = this.pending.get(id);
    if (!p) return;
    if (p.timer) clearTimeout(p.timer);
    this.pending.delete(id);
    p.resolve(value);
  }

  private call<T>(kind: Pending['kind'], msg: object, hooks?: RunHooks): Promise<T> {
    const w = this.ensure();
    const id = ++this.seq;
    return new Promise<T>((resolve) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, expireAt: 0, timer: null, kind, hooks });
      w.postMessage({ id, op: kind, ...msg });
    });
  }

  execute(code: string, timeoutMs: number, hooks?: RunHooks): Promise<ExecuteResult> {
    return this.call<ExecuteResult>('execute', { code, timeoutMs }, hooks);
  }

  status(): Promise<string> {
    return this.call<string>('status', {});
  }

  async close(): Promise<void> {
    if (!this.worker) return;
    const w = this.worker;
    await this.call('close', {});
    this.worker = null;
    await w.terminate();
  }
}
