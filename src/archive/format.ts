/**
 * The encrypted form of an archived file.
 *
 *   header (48 bytes) | chunk 0 | chunk 1 | ... | chunk n-1
 *   header = "INLBARC1" | version (1) | 3 zero bytes | chunk size (u32 BE) | key id (16) | salt (16)
 *   chunk  = AES-256-GCM(plaintext of `chunk size` bytes, the last one shorter) | tag (16)
 *
 * Each file has its own key, HKDF-SHA256(master key, salt, file id), so a nonce built from the chunk
 * number never repeats under one key, and an object copied over another file's object fails to
 * decrypt. The chunk number and a "last chunk" flag are authenticated too: chunks cannot be
 * reordered, and a cut-off object is detected. Fixed-size chunks let any byte range be served by
 * fetching and decrypting only the chunks it touches, which is what resumed and split downloads ask for.
 * An empty file is one empty chunk.
 */
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';
import { Transform, type Readable, type TransformCallback } from 'node:stream';

const MAGIC = Buffer.from('INLBARC1', 'ascii');
const VERSION = 1;
export const HEADER_BYTES = 48;
export const TAG_BYTES = 16;
export const DEFAULT_CHUNK_BYTES = 1024 * 1024;

export class ArchiveIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ArchiveIntegrityError';
  }
}

/** Identifies the master key without revealing it, so a wrong key is reported as such. */
export function keyId(master: Buffer): Buffer {
  return createHash('sha256').update('inletbox archive key id\0').update(master).digest().subarray(0, 16);
}

function fileKey(master: Buffer, salt: Buffer, fileId: string): Buffer {
  return Buffer.from(hkdfSync('sha256', master, salt, `inletbox archive v1\0${fileId}`, 32));
}

function nonce(index: number): Buffer {
  const n = Buffer.alloc(12);
  n.writeBigUInt64BE(BigInt(index), 4);
  return n;
}

function aad(index: number, last: boolean): Buffer {
  const a = Buffer.alloc(9);
  a.writeBigUInt64BE(BigInt(index), 0);
  a[8] = last ? 1 : 0;
  return a;
}

export function chunkCount(plainSize: number, chunkBytes: number): number {
  return plainSize === 0 ? 1 : Math.ceil(plainSize / chunkBytes);
}

/** Size of the stored object for a file of `plainSize` bytes. */
export function encryptedSize(plainSize: number, chunkBytes = DEFAULT_CHUNK_BYTES): number {
  return HEADER_BYTES + chunkCount(plainSize, chunkBytes) * TAG_BYTES + plainSize;
}

/** Encrypts a stream. The input length need not be known in advance. */
export class EncryptStream extends Transform {
  private readonly key: Buffer;
  private readonly header: Buffer;
  private pending: Buffer[] = [];
  private pendingBytes = 0;
  private index = 0;
  private headerSent = false;

  constructor(master: Buffer, fileId: string, private readonly chunkBytes = DEFAULT_CHUNK_BYTES) {
    super();
    const salt = randomBytes(16);
    this.key = fileKey(master, salt, fileId);
    this.header = Buffer.alloc(HEADER_BYTES);
    MAGIC.copy(this.header, 0);
    this.header[8] = VERSION;
    this.header.writeUInt32BE(chunkBytes, 12);
    keyId(master).copy(this.header, 16);
    salt.copy(this.header, 32);
  }

  private sendHeader(): void {
    if (!this.headerSent) { this.push(this.header); this.headerSent = true; }
  }

  private seal(plain: Buffer, last: boolean): void {
    const c = createCipheriv('aes-256-gcm', this.key, nonce(this.index));
    c.setAAD(aad(this.index, last));
    const body = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
    this.index++;
    this.push(body);
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback): void {
    this.sendHeader();
    this.pending.push(chunk);
    this.pendingBytes += chunk.length;
    // A full chunk is sealed only once more data follows it: until the input ends we cannot know
    // whether it is the last one.
    if (this.pendingBytes > this.chunkBytes) {
      let all = Buffer.concat(this.pending);
      while (all.length > this.chunkBytes) {
        this.seal(all.subarray(0, this.chunkBytes), false);
        all = all.subarray(this.chunkBytes);
      }
      this.pending = [all];
      this.pendingBytes = all.length;
    }
    cb();
  }

  override _flush(cb: TransformCallback): void {
    this.sendHeader();
    this.seal(Buffer.concat(this.pending), true);
    this.pending = [];
    cb();
  }
}

export interface ParsedHeader { chunkBytes: number; salt: Buffer }

export function parseHeader(buf: Buffer, master: Buffer): ParsedHeader {
  if (buf.length < HEADER_BYTES || !buf.subarray(0, 8).equals(MAGIC)) throw new ArchiveIntegrityError('not an inletbox archive object');
  if (buf[8] !== VERSION) throw new ArchiveIntegrityError(`unsupported archive format version ${buf[8]}`);
  if (!buf.subarray(16, 32).equals(keyId(master))) throw new ArchiveIntegrityError('archived with a different ARCHIVE_ENCRYPTION_KEY');
  const chunkBytes = buf.readUInt32BE(12);
  if (chunkBytes < 1024 || chunkBytes > 64 * 1024 * 1024) throw new ArchiveIntegrityError('invalid chunk size in archive header');
  return { chunkBytes, salt: Buffer.from(buf.subarray(32, 48)) };
}

/** Where in the stored object the chunks covering plaintext bytes [start, end] lie. */
export function cipherSpan(plainSize: number, chunkBytes: number, start: number, end: number): { first: number; last: number; from: number; to: number } {
  const n = chunkCount(plainSize, chunkBytes);
  const first = Math.floor(start / chunkBytes);
  const last = Math.min(Math.floor(end / chunkBytes), n - 1);
  const from = HEADER_BYTES + first * (chunkBytes + TAG_BYTES);
  const to = Math.min(HEADER_BYTES + (last + 1) * (chunkBytes + TAG_BYTES), encryptedSize(plainSize, chunkBytes)) - 1;
  return { first, last, from, to };
}

/**
 * Decrypts the chunks `first..last` arriving on `source` and emits plaintext bytes [start, end].
 * Any tampering, truncation or wrong key ends the stream with an ArchiveIntegrityError: nothing
 * unauthenticated is ever emitted.
 */
export class DecryptStream extends Transform {
  private readonly key: Buffer;
  private readonly chunkBytes: number;
  private readonly chunks: number;
  private index: number;
  // Pieces as they arrive; joined only once a whole chunk is there, not on every network packet.
  private pieces: Buffer[] = [];
  private buffered = 0;

  constructor(master: Buffer, fileId: string, header: ParsedHeader, private readonly plainSize: number,
    private readonly first: number, private readonly last: number, private readonly rangeStart: number, private readonly rangeEnd: number) {
    super();
    this.key = fileKey(master, header.salt, fileId);
    this.chunkBytes = header.chunkBytes;
    this.chunks = chunkCount(plainSize, header.chunkBytes);
    this.index = first;
  }

  private plainLength(i: number): number {
    return i < this.chunks - 1 ? this.chunkBytes : this.plainSize - (this.chunks - 1) * this.chunkBytes;
  }

  private open(i: number, body: Buffer): Buffer {
    const plainLen = body.length - TAG_BYTES;
    const d = createDecipheriv('aes-256-gcm', this.key, nonce(i));
    d.setAAD(aad(i, i === this.chunks - 1));
    d.setAuthTag(body.subarray(plainLen));
    try {
      return Buffer.concat([d.update(body.subarray(0, plainLen)), d.final()]);
    } catch {
      throw new ArchiveIntegrityError(`archived data failed authentication at chunk ${i}`);
    }
  }

  private drain(): void {
    while (this.index <= this.last) {
      const need = this.plainLength(this.index) + TAG_BYTES;
      if (this.buffered < need) return;
      const all = this.pieces.length === 1 ? this.pieces[0]! : Buffer.concat(this.pieces);
      const plain = this.open(this.index, all.subarray(0, need));
      const rest = all.subarray(need);
      this.pieces = rest.length ? [rest] : [];
      this.buffered = rest.length;
      const base = this.index * this.chunkBytes;
      const from = Math.max(this.rangeStart - base, 0);
      const to = Math.min(this.rangeEnd - base + 1, plain.length);
      if (to > from) this.push(plain.subarray(from, to));
      this.index++;
    }
    if (this.buffered) throw new ArchiveIntegrityError('archived object is longer than expected');
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback): void {
    this.pieces.push(chunk);
    this.buffered += chunk.length;
    try { this.drain(); cb(); } catch (err) { cb(err as Error); }
  }

  override _flush(cb: TransformCallback): void {
    if (this.index <= this.last) return cb(new ArchiveIntegrityError('archived object is shorter than expected'));
    cb();
  }
}

/**
 * Opens plaintext bytes [start, end] (inclusive; the whole file when omitted) of an archived file.
 * `fetch` returns bytes [from, to] of the stored object.
 */
export async function openDecrypted(opts: {
  master: Buffer; fileId: string; plainSize: number; range?: { start: number; end: number };
  fetch: (from: number, to: number) => Promise<Readable>;
}): Promise<Readable> {
  const head = await readAll(await opts.fetch(0, HEADER_BYTES - 1), HEADER_BYTES + 1);
  const header = parseHeader(head, opts.master);
  const start = opts.range?.start ?? 0;
  const end = opts.range?.end ?? opts.plainSize - 1;
  const span = cipherSpan(opts.plainSize, header.chunkBytes, start, Math.max(end, 0));
  const body = await opts.fetch(span.from, span.to);
  const out = new DecryptStream(opts.master, opts.fileId, header, opts.plainSize, span.first, span.last, start, end);
  body.on('error', (err) => out.destroy(err));
  out.on('close', () => { if (!body.destroyed) body.destroy(); });
  return body.pipe(out);
}

async function readAll(stream: Readable, max: number): Promise<Buffer> {
  const parts: Buffer[] = [];
  let len = 0;
  for await (const c of stream) {
    parts.push(c as Buffer);
    len += (c as Buffer).length;
    if (len > max) { stream.destroy(); break; }
  }
  return Buffer.concat(parts);
}
