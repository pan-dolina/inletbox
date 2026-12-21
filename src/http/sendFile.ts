import type { Request, Response } from 'express';
import { create as contentDisposition } from 'content-disposition';
import { pipeline } from 'node:stream/promises';
import { ArchiveIntegrityError } from '../archive/format.js';
import { log } from '../log.js';
import type { FileRow } from '../services/files.js';
import type { ByteRange } from '../storage/index.js';
import { openFileData } from '../services/archive.js';
import type { AppContext } from './context.js';

/**
 * The one byte range a request asks for; 'invalid' when it lies outside the file, null for the
 * whole file. Anything unusual (several ranges, another unit) is answered with the whole file,
 * which HTTP allows.
 */
export function parseRange(header: string | undefined, size: number): ByteRange | 'invalid' | null {
  const m = /^bytes=(\d*)-(\d*)$/.exec(header?.trim() ?? '');
  if (!m || (!m[1] && !m[2])) return null;
  if (!m[1]) {
    const last = Number(m[2]);
    return last === 0 || size === 0 ? 'invalid' : { start: Math.max(size - last, 0), end: size - 1 };
  }
  const start = Number(m[1]);
  const end = m[2] ? Number(m[2]) : size - 1;
  if (m[2] && end < start) return null;
  return start >= size ? 'invalid' : { start, end: Math.min(end, size - 1) };
}

/** Streams a stored file, or the part asked for, so an interrupted download can be resumed. Throws StorageNotFoundError before anything is sent. */
export async function sendFile(ctx: AppContext, req: Request, res: Response, file: FileRow): Promise<void> {
  const size = file.size ?? (await ctx.storage.stat(file.id))?.size ?? 0;
  // A stored file never changes, so its id identifies the bytes.
  const etag = `"${file.id}"`;
  const ifRange = req.headers['if-range'];
  const range = ifRange === undefined || ifRange === etag ? parseRange(req.headers.range, size) : null;

  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Cache-Control', 'no-store');
  if (range === 'invalid') {
    res.setHeader('Content-Range', `bytes */${size}`);
    res.status(416).end();
    return;
  }
  const stream = await openFileData(ctx, file, range ?? undefined);
  // Always an opaque attachment: never sniffed, never rendered, never scripted.
  res.status(range ? 206 : 200);
  res.setHeader('ETag', etag);
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', contentDisposition(file.original_name, { type: 'attachment' }));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('Content-Length', String(range ? range.end - range.start + 1 : size));
  if (range) res.setHeader('Content-Range', `bytes ${range.start}-${range.end}/${size}`);
  if (req.method === 'HEAD') {
    stream.destroy();
    res.end();
    return;
  }
  try {
    await pipeline(stream, res);
  } catch (err) {
    // Damaged or wrong archived data is worth an alarm; anything else is the client going away.
    if (err instanceof ArchiveIntegrityError) log.error('archived file failed its integrity check', { fileId: file.id, err });
    else log.debug('download interrupted', { fileId: file.id, err: err as Error });
  }
}
