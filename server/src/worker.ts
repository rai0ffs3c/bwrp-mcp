// Execution worker: owns the Runtime (store, host API, sandbox). The MCP thread talks to it
// through isolated.ts and terminates it if a call overruns its deadline.

import { parentPort, workerData } from 'node:worker_threads';
import { Runtime, makeBridge } from './runtime.ts';
import type { BridgeConfig } from './runtime.ts';

const { bridge, root } = workerData as { bridge: BridgeConfig; root: string | null };
const runtime = new Runtime(() => makeBridge(bridge), root);

parentPort!.on('message', async (m: { id: number; op: 'execute' | 'status' | 'close'; code?: string; timeoutMs?: number }) => {
  try {
    if (m.op === 'execute') {
      const value = await runtime.execute(m.code!, m.timeoutMs!, {
        onStart: () => parentPort!.postMessage({ id: m.id, started: true }),
        onDeadline: (deadline) => parentPort!.postMessage({ id: m.id, deadline }),
      });
      parentPort!.postMessage({ id: m.id, value });
    } else if (m.op === 'status') {
      parentPort!.postMessage({ id: m.id, value: await runtime.status() });
    } else {
      await runtime.close();
      parentPort!.postMessage({ id: m.id, value: null });
    }
  } catch (e) {
    parentPort!.postMessage({ id: m.id, failure: { code: (e as { code?: string }).code ?? 'INTERNAL', message: (e as Error).message } });
  }
});
