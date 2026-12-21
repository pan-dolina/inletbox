/**
 * Moving closed cases to an external S3 bucket (docs/archive.md).
 *
 * An administrator starts it per case; files are then encrypted, uploaded, checked and only after
 * that removed from local storage, one at a time. Archived files stay downloadable through the
 * panel and download keys: the bytes are fetched from the archive and decrypted on the way.
 * The run is recorded on the case, so a restart resumes it rather than losing it.
 */
import { createHash } from 'node:crypto';
import { PassThrough, type Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ArchiveBackend } from '../archive/backend.js';
import { DEFAULT_CHUNK_BYTES, EncryptStream, encryptedSize, openDecrypted } from '../archive/format.js';
import type { Config } from '../config.js';
import type { Db } from '../db.js';
import { now, transaction } from '../db.js';
import { log } from '../log.js';
import { StorageNotFoundError, type ByteRange, type StorageBackend } from '../storage/index.js';
import { audit } from './audit.js';
import type { FileRow } from './files.js';

export interface Archive {
  backend: ArchiveBackend;
  /** ARCHIVE_ENCRYPTION_KEY. */
  key: Buffer;
  prefix: string;
  verify: 'full' | 'size';
  chunkBytes: number;
}

export function archiveFromConfig(cfg: Config, backend: ArchiveBackend): Archive | null {
  if (!cfg.archive) return null;
  return { backend, key: cfg.archive.encryptionKey, prefix: cfg.archive.prefix, verify: cfg.archive.verify, chunkBytes: DEFAULT_CHUNK_BYTES };
}

interface Deps { db: Db; storage: StorageBackend; archive: Archive | null }

// ---- reading files wherever they are ---------------------------------------

/** The bytes of a complete file, from local storage or from the archive. Throws StorageNotFoundError. */
export async function openFileData(deps: Deps, file: FileRow, range?: ByteRange): Promise<Readable> {
  if (!file.archive_key) return deps.storage.get(file.id, range);
  if (!deps.archive) {
    log.error('archived file requested but no archive is configured', { fileId: file.id });
    throw new StorageNotFoundError(file.id);
  }
  const archive = deps.archive;
  const key = file.archive_key;
  return openDecrypted({
    master: archive.key, fileId: file.id, plainSize: file.size ?? 0, range,
    fetch: (from, to) => archive.backend.get(key, from, to),
  });
}

/** Whether the file's bytes are still where the database says they are. */
export async function fileDataExists(deps: Deps, file: FileRow): Promise<boolean> {
  if (!file.archive_key) return (await deps.storage.stat(file.id)) !== null;
  if (!deps.archive) return false;
  return (await deps.archive.backend.size(file.archive_key)) !== null;
}

/** Removes a file's bytes, wherever they are. */
export async function deleteFileData(deps: Deps, file: FileRow): Promise<void> {
  if (!file.archive_key) return deps.storage.delete(file.id);
  if (!deps.archive) {
    log.warn('archived object left in place: no archive is configured', { fileId: file.id, key: file.archive_key });
    return;
  }
  await deps.archive.backend.delete(file.archive_key);
}

/** Reads an archived file back in full and returns the SHA-256 of its plaintext. Throws on any mismatch. */
export async function verifyArchived(deps: Deps, file: FileRow): Promise<string> {
  const hash = createHash('sha256');
  let bytes = 0;
  const stream = await openFileData(deps, file);
  for await (const c of stream) { hash.update(c as Buffer); bytes += (c as Buffer).length; }
  if (bytes !== (file.size ?? 0)) throw new Error(`archived file ${file.id} decrypted to ${bytes} bytes, expected ${file.size}`);
  return hash.digest('hex');
}

// ---- state ---------------------------------------------------------------

export type ArchiveState = 'running' | 'failed' | null;

export interface CaseArchiveView {
  state: ArchiveState;
  error: string | null;
  startedAt: string | null;
  /** Complete files, and how many of them are archived. */
  files: number; archived: number;
  bytes: number; archivedBytes: number;
}

export function caseArchiveView(db: Db, caseId: string): CaseArchiveView {
  const c = db.prepare('SELECT archive_state, archive_error, archive_started_at FROM cases WHERE id = ?').get(caseId) as
    { archive_state: ArchiveState; archive_error: string | null; archive_started_at: string | null } | undefined;
  const n = db.prepare(
    `SELECT COUNT(*) AS files, COALESCE(SUM(archive_key IS NOT NULL), 0) AS archived,
            COALESCE(SUM(size), 0) AS bytes, COALESCE(SUM(CASE WHEN archive_key IS NOT NULL THEN size END), 0) AS archivedBytes
     FROM files WHERE case_id = ? AND status = 'complete'`,
  ).get(caseId) as { files: number; archived: number; bytes: number; archivedBytes: number };
  return { state: c?.archive_state ?? null, error: c?.archive_error ?? null, startedAt: c?.archive_started_at ?? null, ...n };
}

export type StartResult = 'started' | 'not_closed' | 'running' | 'nothing';

/** Marks a closed case for archiving. The Archiver picks it up. */
export function requestArchive(db: Db, caseId: string, adminId: string): StartResult {
  return transaction(db, () => {
    const c = db.prepare('SELECT status, archive_state FROM cases WHERE id = ?').get(caseId) as { status: string; archive_state: ArchiveState } | undefined;
    if (!c || c.status !== 'closed') return 'not_closed';
    if (c.archive_state === 'running') return 'running';
    const left = db.prepare(`SELECT COUNT(*) AS n FROM files WHERE case_id = ? AND status = 'complete' AND archive_key IS NULL`).get(caseId) as { n: number };
    if (left.n === 0) return 'nothing';
    db.prepare(`UPDATE cases SET archive_state = 'running', archive_error = NULL, archive_by = ?, archive_started_at = ? WHERE id = ?`).run(adminId, now(), caseId);
    return 'started';
  });
}

export function isArchiving(db: Db, caseId: string): boolean {
  const c = db.prepare('SELECT archive_state FROM cases WHERE id = ?').get(caseId) as { archive_state: ArchiveState } | undefined;
  return c?.archive_state === 'running';
}

// ---- the worker --------------------------------------------------------------

class Stopped extends Error {}

/**
 * Archives the cases marked 'running', one file at a time, oldest request first. One per process:
 * the bottleneck is the uplink, and running cases side by side would only make each one slower.
 */
export class Archiver {
  private running: Promise<void> | null = null;
  private abort = new AbortController();
  private stopped = false;

  constructor(private readonly deps: Deps) {}

  /** Starts working if there is work and it is not already working. */
  kick(): void {
    if (this.running || this.stopped || !this.deps.archive) return;
    this.running = this.loop().finally(() => { this.running = null; });
  }

  /** Resolves once the worker is idle (tests, the CLI). */
  async idle(): Promise<void> {
    while (this.running) await this.running;
  }

  /** Interrupts the current upload; the case stays 'running' and resumes at the next start. */
  async stop(): Promise<void> {
    this.stopped = true;
    this.abort.abort();
    await this.running?.catch(() => undefined);
  }

  private nextCase(): { id: string; archive_by: string | null } | undefined {
    return this.deps.db.prepare(`SELECT id, archive_by FROM cases WHERE archive_state = 'running' ORDER BY archive_started_at, id LIMIT 1`).get() as { id: string; archive_by: string | null } | undefined;
  }

  private async loop(): Promise<void> {
    for (let c = this.nextCase(); c && !this.stopped; c = this.nextCase()) {
      await this.archiveCase(c.id);
    }
  }

  private async archiveCase(caseId: string): Promise<void> {
    const { db } = this.deps;
    let files = 0;
    let bytes = 0;
    log.info('archive: case started', { caseId });
    try {
      for (;;) {
        if (this.stopped) throw new Stopped();
        const c = db.prepare('SELECT status FROM cases WHERE id = ?').get(caseId) as { status: string } | undefined;
        if (c?.status !== 'closed') throw new Error('the case was reopened');
        const file = db.prepare(`SELECT * FROM files WHERE case_id = ? AND status = 'complete' AND archive_key IS NULL ORDER BY created_at, id LIMIT 1`).get(caseId) as FileRow | undefined;
        if (!file) break;
        if (await this.archiveFile(file)) { files++; bytes += file.size ?? 0; }
      }
    } catch (err) {
      if (err instanceof Stopped || this.stopped) {
        log.info('archive: interrupted, resumes at the next start', { caseId });
        return;
      }
      const message = (err as Error).message?.slice(0, 500) || 'unknown error';
      db.prepare(`UPDATE cases SET archive_state = 'failed', archive_error = ? WHERE id = ?`).run(message, caseId);
      audit(db, { actorType: 'system', action: 'case.archive_failed', caseId, details: { error: message, files, bytes } });
      log.error('archive: case failed', { caseId, err: err as Error });
      return;
    }
    db.prepare(`UPDATE cases SET archive_state = NULL, archive_error = NULL WHERE id = ?`).run(caseId);
    audit(db, { actorType: 'system', action: 'case.archived', caseId, details: { files, bytes } });
    log.info('archive: case finished', { caseId, files, bytes });
  }

  /** Returns false when the file went away meanwhile (deleted by somebody): nothing was archived. */
  private async archiveFile(file: FileRow): Promise<boolean> {
    const { db, storage } = this.deps;
    const archive = this.deps.archive!;
    const key = `${archive.prefix}${file.case_id}/${file.id}`;
    const size = file.size ?? 0;
    const expected = encryptedSize(size, archive.chunkBytes);
    const started = Date.now();

    const gone = () => (db.prepare('SELECT status FROM files WHERE id = ?').get(file.id) as { status: string } | undefined)?.status !== 'complete';

    // 1. Upload: local bytes -> hash -> encrypt -> archive.
    const hash = createHash('sha256');
    let read = 0;
    const counter = new PassThrough();
    counter.on('data', (c: Buffer) => { hash.update(c); read += c.length; });
    const enc = new EncryptStream(archive.key, file.id, archive.chunkBytes);
    try {
      const source = await storage.get(file.id);
      const feeding = pipeline(source, counter, enc).catch((err) => { enc.destroy(err as Error); throw err; });
      const sending = archive.backend.put(key, enc, expected, this.abort.signal).catch((err) => { source.destroy(); throw err; });
      await Promise.all([feeding, sending]);
    } catch (err) {
      if (this.stopped) throw new Stopped();
      if (gone()) { await archive.backend.delete(key).catch(() => undefined); return false; }
      throw new Error(`uploading ${file.id} failed: ${(err as Error).message}`);
    }
    const digest = hash.digest('hex');

    // 2. Check before anything local is removed.
    const fail = async (why: string): Promise<never> => {
      await archive.backend.delete(key).catch(() => undefined);
      throw new Error(`${file.id}: ${why}`);
    };
    if (read !== size) await fail(`read ${read} bytes from local storage, the database says ${size}`);
    if (file.sha256 && file.sha256 !== digest) await fail('local copy does not match the SHA-256 recorded at upload');
    const stored = await archive.backend.size(key);
    if (stored !== expected) await fail(`archive holds ${stored} bytes, expected ${expected}`);
    if (archive.verify === 'full') {
      const back = await verifyArchived(this.deps, { ...file, archive_key: key }).catch((err) => fail(`read-back failed: ${(err as Error).message}`));
      if (back !== digest) await fail('read-back does not match what was sent');
    }

    // 3. Switch the file over, then remove the local copy. The hash is now known for every file,
    //    including resumable uploads that never had one.
    const switched = transaction(db, () => db.prepare(
      `UPDATE files SET archive_key = ?, archived_at = ?, sha256 = COALESCE(sha256, ?) WHERE id = ? AND status = 'complete' AND archive_key IS NULL`,
    ).run(key, now(), digest, file.id).changes > 0);
    if (!switched) { await archive.backend.delete(key).catch(() => undefined); return false; }
    // If this fails the local copy is no longer referenced, and the orphan sweep removes it later.
    await storage.delete(file.id).catch((err) => log.warn('archive: local copy not removed', { fileId: file.id, err: err as Error }));
    log.info('archive: file archived', { fileId: file.id, bytes: size, ms: Date.now() - started });
    return true;
  }
}
