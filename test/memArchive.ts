import { Readable } from 'node:stream';
import type { ArchiveBackend } from '../src/archive/backend.js';

/** An archive bucket in memory, with switches to make it misbehave. */
export class MemoryArchive implements ArchiveBackend {
  readonly objects = new Map<string, Buffer>();
  /** Fails the next put(s) with this error. */
  failPuts = 0;
  /** Flips a byte of every stored object (a provider returning damaged data). */
  corrupt = false;
  /** Called with each body as it is consumed; lets a test act mid-upload. */
  onPut?: (key: string) => void | Promise<void>;
  gets = 0;

  async put(key: string, body: Readable, size: number, signal?: AbortSignal): Promise<void> {
    if (this.failPuts > 0) {
      this.failPuts--;
      body.destroy();
      throw new Error('simulated provider error');
    }
    await this.onPut?.(key);
    const parts: Buffer[] = [];
    for await (const c of body) {
      if (signal?.aborted) throw new Error('aborted');
      parts.push(c as Buffer);
    }
    const data = Buffer.concat(parts);
    if (data.length !== size) throw new Error(`size mismatch: ${data.length} != ${size}`);
    if (this.corrupt && data.length > 60) data[60]! ^= 0xff;
    this.objects.set(key, data);
  }

  async get(key: string, from: number, to: number): Promise<Readable> {
    this.gets++;
    const data = this.objects.get(key);
    if (!data) throw Object.assign(new Error('NoSuchKey'), { name: 'NoSuchKey' });
    return Readable.from([data.subarray(from, to + 1)]);
  }

  async size(key: string): Promise<number | null> {
    return this.objects.get(key)?.length ?? null;
  }

  async delete(key: string): Promise<void> {
    this.objects.delete(key);
  }

  async check(): Promise<void> {}
}
