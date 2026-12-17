// Output ceiling for execute(). Past the ceiling the reply carries the first part and an
// explicit overflow handle; read_output() returns the rest byte-exact. Nothing is dropped.

import { randomBytes } from 'node:crypto';
import { sha256 } from './store.ts';

export const DEFAULT_CEILING = 12 * 1024;

export interface Overflow {
  handle: string;
  totalBytes: number;
  returnedBytes: number;
  sha256: string;
  hint: string;
}

/** Largest end <= want that does not split a UTF-8 sequence. */
function boundary(buf: Buffer, want: number): number {
  let end = Math.min(want, buf.length);
  while (end > 0 && end < buf.length && (buf[end] & 0xc0) === 0x80) end--;
  return end;
}

export class OutputStore {
  private readonly blobs = new Map<string, Buffer>();
  private readonly ceiling: number;

  constructor(ceiling = DEFAULT_CEILING) {
    this.ceiling = ceiling;
  }

  /** Applies the ceiling to one run's stdout + result. */
  fit(stdout: string, result: unknown): { stdout: string; result: unknown; overflow: Overflow | null } {
    // Compact, as in the reply when it fits: indentation would spend the ceiling on spaces.
    const resultText = result === null ? '' : JSON.stringify(result);
    const size = Buffer.byteLength(stdout) + Buffer.byteLength(resultText);
    if (size <= this.ceiling) return { stdout, result, overflow: null };
    const full = Buffer.from(resultText === '' ? stdout : `${stdout}--- return value ---\n${resultText}\n`);
    const handle = `out_${randomBytes(6).toString('hex')}`;
    this.blobs.set(handle, full);
    const end = boundary(full, this.ceiling);
    return {
      stdout: full.subarray(0, end).toString('utf8'),
      result: null,
      overflow: {
        handle,
        totalBytes: full.length,
        returnedBytes: end,
        sha256: sha256(full),
        hint: `Output exceeded ${this.ceiling} bytes. stdout holds bytes 0-${end} of stdout + return value. Call read_output({handle: "${handle}", offset: ${end}}) for the rest, or print less.`,
      },
    };
  }

  read(handle: string, offset: number, length?: number) {
    const full = this.blobs.get(handle);
    if (!full) {
      const e = new Error(`unknown output handle ${handle}`) as Error & { code: string };
      e.code = 'NOT_FOUND';
      throw e;
    }
    const start = boundary(full, Math.max(0, offset));
    const end = boundary(full, start + Math.min(this.ceiling, Math.max(1, length ?? this.ceiling)));
    return {
      text: full.subarray(start, end).toString('utf8'),
      slice: { offset: start, length: end - start },
      totalBytes: full.length,
      done: end >= full.length,
    };
  }
}
