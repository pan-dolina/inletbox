import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import { CreateBucketCommand, DeleteBucketCommand, ListMultipartUploadsCommand, S3Client } from '@aws-sdk/client-s3';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { partSizeFor, S3ArchiveBackend } from '../src/archive/backend.js';
import { USE_S3 } from './helpers.js';

// The real S3 client of the archive, against MinIO (TEST_S3=1, as in CI).
const endpoint = process.env.TEST_S3_ENDPOINT ?? 'http://127.0.0.1:9000';
const credentials = { accessKeyId: process.env.TEST_S3_ACCESS_KEY ?? 'minioadmin', secretAccessKey: process.env.TEST_S3_SECRET_KEY ?? 'minioadmin' };
const bucket = `inletbox-archive-${Date.now().toString(36)}`;
const admin = new S3Client({ region: 'us-east-1', endpoint, forcePathStyle: true, credentials });
const backend = new S3ArchiveBackend({ endpoint, region: 'us-east-1', bucket, prefix: 'a/', ...credentials, forcePathStyle: true, encryptionKey: randomBytes(32), verify: 'full' });

describe.skipIf(!USE_S3)('archive on S3', () => {
  beforeAll(async () => { await admin.send(new CreateBucketCommand({ Bucket: bucket })); });
  afterAll(async () => { await admin.send(new DeleteBucketCommand({ Bucket: bucket })).catch(() => undefined); });

  it('stores, reads ranges, reports sizes and deletes', async () => {
    await backend.check();
    const body = randomBytes(40 * 1024 * 1024 + 123); // more than two parts
    await backend.put('a/c_x/f_1', Readable.from([body.subarray(0, 1000), body.subarray(1000)]), body.length);
    expect(await backend.size('a/c_x/f_1')).toBe(body.length);
    const parts: Buffer[] = [];
    for await (const c of await backend.get('a/c_x/f_1', 20_000_000, 20_000_099)) parts.push(c as Buffer);
    expect(Buffer.concat(parts).equals(body.subarray(20_000_000, 20_000_100))).toBe(true);
    await backend.delete('a/c_x/f_1');
    expect(await backend.size('a/c_x/f_1')).toBeNull();
    await backend.delete('a/c_x/f_1');
  });

  it('leaves no parts behind when aborted', async () => {
    const ac = new AbortController();
    const body = new Readable({ read() { this.push(randomBytes(1024 * 1024)); } });
    const put = backend.put('a/c_x/f_2', body, 1e9, ac.signal);
    setTimeout(() => ac.abort(), 1500);
    await expect(put).rejects.toThrow();
    body.destroy();
    const uploads = await admin.send(new ListMultipartUploadsCommand({ Bucket: bucket }));
    expect(uploads.Uploads ?? []).toHaveLength(0);
    expect(await backend.size('a/c_x/f_2')).toBeNull();
  });

  it('refuses keys it did not build', async () => {
    await expect(backend.size('../etc')).rejects.toThrow(/invalid archive key/);
    expect(partSizeFor(1e9)).toBe(16 * 1024 * 1024);
    expect(partSizeFor(1e12)).toBeGreaterThan(1e12 / 10_000);
  });
});
