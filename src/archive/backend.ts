import type { Readable } from 'node:stream';
import { AbortMultipartUploadCommand, DeleteObjectCommand, GetObjectCommand, HeadBucketCommand, HeadObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { Upload } from '@aws-sdk/lib-storage';
import type { ArchiveConfig } from '../config.js';

/** Where archived (already encrypted) objects are kept. Keys are built by the application only. */
export interface ArchiveBackend {
  /** Stores `body` (exactly `size` bytes) under `key`. Rejects, leaving nothing behind, when `signal` aborts. */
  put(key: string, body: Readable, size: number, signal?: AbortSignal): Promise<void>;
  /** Bytes [from, to] of an object, both ends inclusive. */
  get(key: string, from: number, to: number): Promise<Readable>;
  /** Size of an object, or null when it does not exist. */
  size(key: string): Promise<number | null>;
  /** Idempotent. */
  delete(key: string): Promise<void>;
  /** Bucket reachable with these credentials. */
  check(): Promise<void>;
}

const KEY_RE = /^[A-Za-z0-9._/-]{1,512}$/;

function assertKey(key: string): void {
  if (!KEY_RE.test(key) || key.includes('..')) throw new Error('invalid archive key');
}

/** S3 allows 10 000 parts per upload; stay well below and never under 16 MB a part. */
export function partSizeFor(size: number): number {
  return Math.max(16 * 1024 * 1024, Math.ceil(size / 9000));
}

export class S3ArchiveBackend implements ArchiveBackend {
  private readonly client: S3Client;

  constructor(private readonly cfg: ArchiveConfig) {
    this.client = new S3Client({
      region: cfg.region,
      endpoint: cfg.endpoint,
      forcePathStyle: cfg.forcePathStyle,
      credentials: cfg.accessKeyId && cfg.secretAccessKey ? { accessKeyId: cfg.accessKeyId, secretAccessKey: cfg.secretAccessKey } : undefined,
    });
  }

  async put(key: string, body: Readable, size: number, signal?: AbortSignal): Promise<void> {
    assertKey(key);
    const upload = new Upload({
      client: this.client,
      params: { Bucket: this.cfg.bucket, Key: key, Body: body, ContentType: 'application/octet-stream' },
      partSize: partSizeFor(size),
      queueSize: 4,
      // A failed or aborted upload removes its parts: no half-written object, no billed leftovers.
      leavePartsOnError: false,
    });
    // Not upload.abort(): that rejects at once and removes the parts later, in the background, if at
    // all. Ending the body instead fails the upload the ordinary way, which removes its parts first.
    const onAbort = () => { body.destroy(new Error('archive upload aborted')); };
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      await upload.done();
    } catch (err) {
      // Belt and braces: an unfinished multipart upload is invisible, and billed, until it is aborted.
      if (upload.uploadId) {
        await this.client.send(new AbortMultipartUploadCommand({ Bucket: this.cfg.bucket, Key: key, UploadId: upload.uploadId })).catch(() => undefined);
      }
      throw err;
    } finally {
      signal?.removeEventListener('abort', onAbort);
    }
  }

  async get(key: string, from: number, to: number): Promise<Readable> {
    assertKey(key);
    const res = await this.client.send(new GetObjectCommand({ Bucket: this.cfg.bucket, Key: key, Range: `bytes=${from}-${to}` }));
    if (!res.Body) throw new Error('archive object has no body');
    return res.Body as Readable;
  }

  async size(key: string): Promise<number | null> {
    assertKey(key);
    try {
      const res = await this.client.send(new HeadObjectCommand({ Bucket: this.cfg.bucket, Key: key }));
      return res.ContentLength ?? 0;
    } catch (err) {
      const e = err as { name?: string; $metadata?: { httpStatusCode?: number } };
      if (e?.name === 'NotFound' || e?.name === 'NoSuchKey' || e?.$metadata?.httpStatusCode === 404) return null;
      throw err;
    }
  }

  async delete(key: string): Promise<void> {
    assertKey(key);
    await this.client.send(new DeleteObjectCommand({ Bucket: this.cfg.bucket, Key: key }));
  }

  async check(): Promise<void> {
    await this.client.send(new HeadBucketCommand({ Bucket: this.cfg.bucket }));
  }
}
