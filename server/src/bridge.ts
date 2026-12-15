// The bridge is how the MCP server reads Burp. In M1 it is the Kotlin extension's
// localhost HTTP API; in this M0 demo it is a recorded NDJSON fixture with the same
// wire format, so everything above this file is the real code path.

import { readFileSync } from 'node:fs';

/** One history item exactly as the bridge sends it (GET /v1/history, one per line). */
export interface WireItem {
  seq: number; // monotonic across all sources; the sync cursor
  id: string; // "p:<burp proxy id>" or "x:<extension log id>"
  source: 'proxy' | 'repeater' | 'intruder' | 'scanner' | 'extension';
  time: string; // ISO-8601, Burp's own request time
  host: string;
  port: number;
  secure: boolean;
  method: string;
  path: string;
  status: number | null;
  mime: string | null;
  edited: boolean;
  req_b64: string;
  resp_b64: string | null;
  notes: string | null;
}

export interface BridgeMeta {
  kind: 'fixture' | 'burp';
  maxSeq: number;
  description: string;
}

export interface Bridge {
  meta(): Promise<BridgeMeta>;
  history(afterSeq: number, limit: number): Promise<WireItem[]>;
}

export class BridgeError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export class FixtureBridge implements Bridge {
  private readonly items: WireItem[];
  private readonly path: string;

  constructor(path: string) {
    this.path = path;
    try {
      this.items = readFileSync(path, 'utf8')
        .split('\n')
        .filter((l) => l.trim() !== '')
        .map((l) => JSON.parse(l) as WireItem);
    } catch (e) {
      throw new BridgeError('BRIDGE_DOWN', `cannot read fixture ${path}: ${(e as Error).message}`);
    }
  }

  async meta(): Promise<BridgeMeta> {
    return { kind: 'fixture', maxSeq: this.items.length, description: `fixture ${this.path}` };
  }

  async history(afterSeq: number, limit: number): Promise<WireItem[]> {
    return this.items.filter((i) => i.seq > afterSeq).slice(0, limit);
  }
}
