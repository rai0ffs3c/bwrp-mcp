// Everything one execute() needs: bridge, store, host API, sandbox, run log. Runs either in
// the MCP thread (tests) or inside the execution worker (worker.ts), where a watchdog in the
// MCP thread can kill it if host-side work, such as a catastrophic regex, never returns.

import v8 from 'node:v8';
import { HostApi } from './api.ts';
import { BridgeError, FixtureBridge, HttpBridge } from './bridge.ts';
import type { Bridge } from './bridge.ts';
import { runScript } from './sandbox.ts';
import type { RunResult } from './sandbox.ts';
import { Store } from './store.ts';

// Cheap first line of defence: V8 switches regexes it can run linearly to its linear-time
// engine when they backtrack too much. Patterns it cannot run linearly (case-insensitive,
// lookaround, backreferences) rely on the worker watchdog instead.
v8.setFlagsFromString('--enable-experimental-regexp-engine-on-excessive-backtracks');

export type BridgeConfig =
  | { kind: 'fixture'; path: string; inlineMax?: number }
  | { kind: 'http'; file?: string; url?: string; token?: string };

export function makeBridge(c: BridgeConfig): Bridge {
  return c.kind === 'fixture' ? new FixtureBridge(c.path, { inlineMax: c.inlineMax }) : new HttpBridge({ file: c.file, url: c.url, token: c.token });
}

export const MEMORY_BYTES = 64 * 1024 * 1024;

export interface ExecuteResult {
  ok: boolean;
  stdout: string;
  result: unknown;
  error?: RunResult['error'];
  stats: { items_scanned: number; bytes_scanned: number; host_calls: number; ms: number };
  runId: number | null;
}

/** What execute() and burp_api need, in-process or across the worker boundary. */
export interface RunHooks {
  /** The call left the queue and started (sync, then the script). */
  onStart?: () => void;
  /** The script's deadline, sent when it starts and whenever a host call extends it. */
  onDeadline?: (deadline: number) => void;
}

export interface RuntimeLike {
  execute(code: string, timeoutMs: number, hooks?: RunHooks): Promise<ExecuteResult>;
  status(): Promise<string>;
  close(): Promise<void>;
}

export class Runtime implements RuntimeLike {
  private readonly store: Store;
  private readonly host: HostApi;
  private readonly bridgeFactory: () => Bridge;
  private bridge: Bridge | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(bridgeFactory: () => Bridge, root: string | null) {
    this.bridgeFactory = bridgeFactory;
    this.store = new Store({ root });
    this.host = new HostApi(this.store, () => this.bridge);
  }

  private async sync(): Promise<void> {
    try {
      this.bridge ??= this.bridgeFactory();
      await this.store.sync(this.bridge);
    } catch (e) {
      this.bridge = null; // retry the connection on the next call
      if (e instanceof BridgeError) throw e;
      throw new BridgeError('BRIDGE_DOWN', (e as Error).message);
    }
  }

  /** Runs calls one at a time: two executes never interleave their syncs or host state. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.queue.then(fn, fn);
    this.queue = next.catch(() => {});
    return next;
  }

  status(): Promise<string> {
    return this.serial(async () => {
      try {
        await this.sync();
        const dropped = this.store.logDropped ? `; WARNING: Burp dropped ${this.store.logDropped} traffic-log entries before sync` : '';
        const meta = await this.bridge!.meta();
        const agent = meta.agentPorts.length
          ? `agent proxy listener ports: ${meta.agentPorts.join(', ')} (send your browser/HTTP traffic through one of them)`
          : 'agent proxy listener ports: none set in Burp (your proxy traffic is not labelled)';
        // Count what query({}) counts: Scanner evidence (source "issue") only shows on request.
        const evidence = this.store.all().filter((i) => i.source === 'issue').length;
        const items = `${this.store.size - evidence} history items${evidence ? ` (+${evidence} Scanner evidence)` : ''}`;
        return `// bridge: ${meta.description}; ${items} in ${this.store.dbPath}${dropped}\n// ${agent}\n// ${this.scopeLine()}`;
      } catch (e) {
        return `// bridge: ${(e as BridgeError).code ?? 'BRIDGE_DOWN'} - ${(e as Error).message}`;
      }
    });
  }

  /** One line naming the target scope, so the agent does not have to guess its targets. */
  private scopeLine(): string {
    try {
      const r = this.host.scopeRules();
      const show = (xs: Record<string, unknown>[]) => {
        const on = xs.filter((x) => x.enabled !== false).map((x) => String(x.prefix ?? [x.protocol, x.host, x.port, x.file].filter((v) => v && v !== 'any').join(' ')));
        return on.length ? on.slice(0, 8).join(', ') + (on.length > 8 ? ` (+${on.length - 8} more)` : '') : 'none';
      };
      return `target scope (${r.advanced ? 'advanced' : 'simple'} mode): include ${show(r.include)}; exclude ${show(r.exclude)}`;
    } catch (e) {
      return `target scope: unknown (${(e as { code?: string }).code ?? 'ERROR'}: ${(e as Error).message})`;
    }
  }

  execute(code: string, timeoutMs: number, hooks: RunHooks = {}): Promise<ExecuteResult> {
    return this.serial(async () => {
      hooks.onStart?.();
      const onDeadline = hooks.onDeadline ?? (() => {});
      this.host.onDeadline = onDeadline;
      const zero = { items_scanned: 0, bytes_scanned: 0, host_calls: 0, ms: 0 };
      try {
        await this.sync();
      } catch (e) {
        return { ok: false, stdout: '', result: null, error: { code: (e as BridgeError).code ?? 'BRIDGE_DOWN', message: (e as Error).message }, stats: zero, runId: null };
      }
      onDeadline(Date.now() + timeoutMs);
      const run = await runScript(code, this.host, { timeoutMs, memoryBytes: MEMORY_BYTES });
      const s = this.host.stats;
      const stats = { items_scanned: s.itemsScanned, bytes_scanned: s.bytesScanned, host_calls: s.hostCalls, ms: run.ms };
      // Every run is kept (full output) so a finding can cite it by run_id.
      const runId = this.store.recordRun({ code, ok: run.ok, stdout: run.stdout, result: run.result, error: run.error, stats });
      return { ok: run.ok, stdout: run.stdout, result: run.result, error: run.error, stats, runId };
    });
  }

  async close(): Promise<void> {
    this.store.close();
  }
}
