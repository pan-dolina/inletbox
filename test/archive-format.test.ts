import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { loadConfig, parseArchiveKey } from '../src/config.js';
import { archiveFromConfig } from '../src/services/archive.js';
import { MemoryArchive } from './memArchive.js';
import { ArchiveIntegrityError, cipherSpan, encryptedSize, EncryptStream, HEADER_BYTES, openDecrypted, TAG_BYTES } from '../src/archive/format.js';

const KEY = randomBytes(32);
const CHUNK = 1024;

async function collect(stream: Readable): Promise<Buffer> {
  const parts: Buffer[] = [];
  for await (const c of stream) parts.push(c as Buffer);
  return Buffer.concat(parts);
}

/** Encrypts `plain`, feeding it in uneven pieces as a disk or socket would. */
async function encrypt(plain: Buffer, fileId = 'f_aaaaaaaaaaaaaaaa', key = KEY): Promise<Buffer> {
  const pieces: Buffer[] = [];
  for (let i = 0; i < plain.length;) { const n = 1 + ((i * 7919) % 1500); pieces.push(plain.subarray(i, i + n)); i += n; }
  return collect(Readable.from(pieces).pipe(new EncryptStream(key, fileId, CHUNK)));
}

function decrypt(stored: Buffer, plainSize: number, range?: { start: number; end: number }, opts: { fileId?: string; key?: Buffer } = {}): Promise<Buffer> {
  return openDecrypted({
    master: opts.key ?? KEY, fileId: opts.fileId ?? 'f_aaaaaaaaaaaaaaaa', plainSize, range,
    fetch: async (from, to) => Readable.from([stored.subarray(from, to + 1)]),
  }).then(collect);
}

describe('archive encryption format', () => {
  it('round-trips files of every awkward size, and its size is predictable', async () => {
    for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 517]) {
      const plain = randomBytes(size);
      const stored = await encrypt(plain);
      expect(stored.length, `size ${size}`).toBe(encryptedSize(size, CHUNK));
      expect((await decrypt(stored, size)).equals(plain), `size ${size}`).toBe(true);
    }
  });

  it('serves any byte range by touching only the chunks it needs', async () => {
    const size = 5 * CHUNK + 300;
    const plain = randomBytes(size);
    const stored = await encrypt(plain);
    const ranges = [[0, 0], [0, size - 1], [CHUNK - 1, CHUNK], [CHUNK, 2 * CHUNK - 1], [1500, 4100], [size - 1, size - 1], [5 * CHUNK, size - 1], [17, 17 + CHUNK * 3]];
    for (const [start, end] of ranges) {
      expect((await decrypt(stored, size, { start: start!, end: end! })).equals(plain.subarray(start!, end! + 1)), `${start}-${end}`).toBe(true);
    }
    const span = cipherSpan(size, CHUNK, 1500, 2100);
    expect(span).toEqual({ first: 1, last: 2, from: HEADER_BYTES + (CHUNK + TAG_BYTES), to: HEADER_BYTES + 3 * (CHUNK + TAG_BYTES) - 1 });
  });

  it('never emits tampered, truncated, reordered or misdirected data', async () => {
    const size = 3 * CHUNK + 10;
    const plain = randomBytes(size);
    const stored = await encrypt(plain);
    const reject = (p: Promise<unknown>) => expect(p).rejects.toBeInstanceOf(ArchiveIntegrityError);

    const flipped = Buffer.from(stored); flipped[HEADER_BYTES + CHUNK + 40]! ^= 1;
    await reject(decrypt(flipped, size));
    // The untouched first chunk still decrypts on its own: damage stays local to its chunk.
    expect((await decrypt(flipped, size, { start: 0, end: CHUNK - 1 })).equals(plain.subarray(0, CHUNK))).toBe(true);

    await reject(decrypt(stored.subarray(0, stored.length - 5), size));
    // Cut at a chunk boundary: the new "last" chunk was not sealed as last.
    await reject(decrypt(stored.subarray(0, HEADER_BYTES + 2 * (CHUNK + TAG_BYTES)), 2 * CHUNK));

    const c = CHUNK + TAG_BYTES;
    const swapped = Buffer.concat([stored.subarray(0, HEADER_BYTES), stored.subarray(HEADER_BYTES + c, HEADER_BYTES + 2 * c), stored.subarray(HEADER_BYTES, HEADER_BYTES + c), stored.subarray(HEADER_BYTES + 2 * c)]);
    await reject(decrypt(swapped, size));

    // Another file's object put in this one's place.
    await reject(decrypt(stored, size, undefined, { fileId: 'f_bbbbbbbbbbbbbbbb' }));
    await expect(decrypt(stored, size, undefined, { key: randomBytes(32) })).rejects.toThrow(/different ARCHIVE_ENCRYPTION_KEY/);
    await expect(decrypt(Buffer.alloc(200), 10)).rejects.toThrow(/not an inletbox archive object/);
  });

  it('uses a fresh salt per file, so the same content never looks the same twice', async () => {
    const plain = randomBytes(2000);
    const [a, b] = [await encrypt(plain), await encrypt(plain)];
    expect(a.equals(b)).toBe(false);
  });

  it('accepts the key as base64 or hex, and nothing weaker', () => {
    const key = randomBytes(32);
    expect(parseArchiveKey(key.toString('base64')).equals(key)).toBe(true);
    expect(parseArchiveKey(key.toString('hex')).equals(key)).toBe(true);
    for (const bad of ['', 'secret', randomBytes(16).toString('base64'), randomBytes(31).toString('hex')]) expect(() => parseArchiveKey(bad)).toThrow(/ARCHIVE_ENCRYPTION_KEY/);
  });

  it('is configured all or nothing, with a safe prefix', () => {
    const key = randomBytes(32).toString('base64');
    const base = { PUBLIC_URL: 'https://drop.example.com' };
    expect(loadConfig(base).archive).toBeNull();
    expect(archiveFromConfig(loadConfig(base), new MemoryArchive())).toBeNull();
    expect(() => loadConfig({ ...base, ARCHIVE_ENCRYPTION_KEY: key })).toThrow(/ARCHIVE_S3_BUCKET is not/);
    expect(() => loadConfig({ ...base, ARCHIVE_S3_BUCKET: 'b' })).toThrow(/ARCHIVE_ENCRYPTION_KEY is required/);

    const cfg = loadConfig({ ...base, ARCHIVE_S3_BUCKET: 'b', ARCHIVE_ENCRYPTION_KEY: key });
    expect(cfg.archive).toMatchObject({ bucket: 'b', prefix: 'inletbox/', region: 'us-east-1', forcePathStyle: false, verify: 'full' });
    const archive = archiveFromConfig(cfg, new MemoryArchive())!;
    expect(archive.key.toString('base64')).toBe(key);
    expect(archive.prefix).toBe('inletbox/');

    const custom = loadConfig({ ...base, ARCHIVE_S3_BUCKET: 'b', ARCHIVE_ENCRYPTION_KEY: key, ARCHIVE_S3_PREFIX: '/dc9/drop', ARCHIVE_VERIFY: 'size', ARCHIVE_S3_FORCE_PATH_STYLE: 'true', ARCHIVE_S3_ENDPOINT: 'https://s3.example.net', ARCHIVE_S3_REGION: 'eu-central-1' });
    expect(custom.archive).toMatchObject({ prefix: 'dc9/drop/', verify: 'size', forcePathStyle: true, endpoint: 'https://s3.example.net', region: 'eu-central-1' });
    expect(loadConfig({ ...base, ARCHIVE_S3_BUCKET: 'b', ARCHIVE_ENCRYPTION_KEY: key, ARCHIVE_S3_PREFIX: '' }).archive!.prefix).toBe('');
    for (const prefix of ['a/../b', 'a//b', 'a b', './x']) {
      expect(() => loadConfig({ ...base, ARCHIVE_S3_BUCKET: 'b', ARCHIVE_ENCRYPTION_KEY: key, ARCHIVE_S3_PREFIX: prefix }), prefix).toThrow(/ARCHIVE_S3_PREFIX/);
    }
    expect(() => loadConfig({ ...base, ARCHIVE_S3_BUCKET: 'b', ARCHIVE_ENCRYPTION_KEY: key, ARCHIVE_VERIFY: 'none' })).toThrow(/ARCHIVE_VERIFY/);
  });
});
