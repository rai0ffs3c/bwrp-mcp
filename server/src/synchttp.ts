// Synchronous HTTP GET for host functions called from the (synchronous) QuickJS sandbox.
// A worker thread performs the fetch; the main thread blocks on Atomics.wait and takes the
// reply with receiveMessageOnPort. Used only for localhost bridge reads of deferred bodies.

import { MessageChannel, Worker, receiveMessageOnPort } from 'node:worker_threads';
import type { MessagePort } from 'node:worker_threads';

const WORKER_SRC = `
const { parentPort, workerData } = require('node:worker_threads');
const port = workerData.port;
parentPort.on('message', async (m) => {
  const flag = new Int32Array(m.sab);
  try {
    const res = await fetch(m.url, { method: m.method, headers: m.headers, body: m.body, signal: AbortSignal.timeout(m.timeoutMs) });
    const body = await res.arrayBuffer();
    const headers = Object.fromEntries(res.headers.entries());
    port.postMessage({ status: res.status, headers, body }, [body]);
  } catch (e) {
    port.postMessage({ error: String((e && e.cause) || (e && e.message) || e) });
  }
  Atomics.store(flag, 0, 1);
  Atomics.notify(flag, 0);
});
`;

export interface SyncResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

export class SyncHttp {
  private worker: Worker | null = null;
  private port: MessagePort | null = null;

  private ensure(): { worker: Worker; port: MessagePort } {
    if (!this.worker || !this.port) {
      const { port1, port2 } = new MessageChannel();
      this.worker = new Worker(WORKER_SRC, { eval: true, workerData: { port: port2 }, transferList: [port2] });
      this.worker.unref();
      port1.unref();
      this.port = port1;
    }
    return { worker: this.worker, port: this.port };
  }

  get(url: string, headers: Record<string, string>, timeoutMs: number): SyncResponse {
    return this.request('GET', url, headers, undefined, timeoutMs);
  }

  request(method: 'GET' | 'POST', url: string, headers: Record<string, string>, body: Buffer | undefined, timeoutMs: number): SyncResponse {
    const { worker, port } = this.ensure();
    const sab = new SharedArrayBuffer(4);
    const flag = new Int32Array(sab);
    worker.postMessage({ method, url, headers, body, timeoutMs, sab });
    if (Atomics.wait(flag, 0, 0, timeoutMs + 2_000) === 'timed-out') {
      void this.worker?.terminate();
      this.worker = null;
      this.port = null;
      throw Object.assign(new Error(`${method} ${url} timed out`), { code: 'BRIDGE_DOWN' });
    }
    const msg = receiveMessageOnPort(port)?.message as { status?: number; headers?: Record<string, string>; body?: ArrayBuffer; error?: string } | undefined;
    if (!msg || msg.error !== undefined) throw Object.assign(new Error(`${method} ${url} failed: ${msg?.error ?? 'no reply'}`), { code: 'BRIDGE_DOWN' });
    return { status: msg.status!, headers: msg.headers!, body: Buffer.from(msg.body!) };
  }
}
