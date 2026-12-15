import type { Db } from '../db.js';
import { now, transaction } from '../db.js';
import { plainIp, sameAddress } from '../clientIp.js';
import { newId, newToken, sha256Hex, TOKEN_RE } from '../crypto.js';
import { getCase, type Case } from './cases.js';
import { canAccessCase, type Viewer } from './users.js';

/** How long a key may live, in days. It opens a whole case without a second factor, so not for long. */
export const KEY_DAYS = [1, 3, 7, 14] as const;

export interface DownloadKey {
  id: string; case_id: string; admin_id: string; created_at: string; expires_at: string; revoked_at: string | null; last_used_at: string | null;
  /** Where the browser session that made the key was; the key works only from there. */
  ip: string | null;
  /** 1 when the key opens only the files in download_key_files, 0 for the whole case. */
  selected: number;
}
export interface DownloadKeyView extends DownloadKey { username: string; file_count: number }

const COLUMNS = 'k.id, k.case_id, k.admin_id, k.created_at, k.expires_at, k.revoked_at, k.last_used_at, k.ip, k.selected';

/**
 * The token is returned once and stored only as a hash. With `fileIds` the key opens those files
 * only, otherwise the whole case, files that arrive later included. Null when one of them is not
 * a completed file of the case.
 */
export function createDownloadKey(db: Db, input: { caseId: string; adminId: string; days: number; ip: string; fileIds?: string[] }): { key: DownloadKey; token: string } | null {
  if (!(KEY_DAYS as readonly number[]).includes(input.days)) throw new Error('Invalid validity');
  const fileIds = [...new Set(input.fileIds ?? [])];
  const isOurs = db.prepare("SELECT 1 FROM files WHERE id = ? AND case_id = ? AND status = 'complete'");
  if (!fileIds.every((id) => isOurs.get(id, input.caseId))) return null;
  const token = newToken();
  const key: DownloadKey = {
    id: newId('k'), case_id: input.caseId, admin_id: input.adminId, created_at: now(),
    expires_at: new Date(Date.now() + input.days * 86_400_000).toISOString(), revoked_at: null, last_used_at: null, ip: plainIp(input.ip), selected: fileIds.length ? 1 : 0,
  };
  transaction(db, () => {
    db.prepare('INSERT INTO download_keys (id, case_id, admin_id, token_hash, created_at, expires_at, ip, selected) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(key.id, key.case_id, key.admin_id, sha256Hex(token), key.created_at, key.expires_at, key.ip, key.selected);
    const add = db.prepare('INSERT INTO download_key_files (key_id, file_id) VALUES (?, ?)');
    for (const id of fileIds) add.run(key.id, id);
  });
  return { key, token };
}

export function getDownloadKey(db: Db, id: string): DownloadKey | null {
  return (db.prepare(`SELECT ${COLUMNS} FROM download_keys k WHERE k.id = ?`).get(id) as DownloadKey | undefined) ?? null;
}

/** Keys that still work, newest first. */
export function listDownloadKeys(db: Db, caseId: string): DownloadKeyView[] {
  return db.prepare(
    `SELECT ${COLUMNS}, a.username, (SELECT COUNT(*) FROM download_key_files f WHERE f.key_id = k.id) AS file_count FROM download_keys k JOIN admins a ON a.id = k.admin_id
     WHERE k.case_id = ? AND k.revoked_at IS NULL AND k.expires_at > ? ORDER BY k.created_at DESC`,
  ).all(caseId, now()) as unknown as DownloadKeyView[];
}

export function revokeDownloadKey(db: Db, id: string): boolean {
  return db.prepare('UPDATE download_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL').run(now(), id).changes > 0;
}

/** After a password change or reset: whoever knew the old password may have made keys too. */
export function revokeDownloadKeysOf(db: Db, adminId: string): void {
  db.prepare('UPDATE download_keys SET revoked_at = ? WHERE admin_id = ? AND revoked_at IS NULL').run(now(), adminId);
}

/**
 * The case a token opens, or null. Checked on every request, against the account as it is
 * now: disabling it or taking it off the case stops its keys at once.
 */
export function resolveDownloadKey(db: Db, token: string): { key: DownloadKey; case: Case } | null {
  if (!TOKEN_RE.test(token)) return null;
  const key = db.prepare(`SELECT ${COLUMNS} FROM download_keys k WHERE k.token_hash = ?`).get(sha256Hex(token)) as DownloadKey | undefined;
  if (!key || key.revoked_at || key.expires_at <= now()) return null;
  const viewer = db.prepare('SELECT id, role FROM admins WHERE id = ? AND disabled_at IS NULL').get(key.admin_id) as Viewer | undefined;
  const c = getCase(db, key.case_id);
  if (!viewer || !c || !canAccessCase(db, viewer, c.id)) return null;
  return { key, case: c };
}

/** Whether the key covers this file of its case. */
export function keyCovers(db: Db, key: DownloadKey, fileId: string): boolean {
  return !key.selected || db.prepare('SELECT 1 FROM download_key_files WHERE key_id = ? AND file_id = ?').get(key.id, fileId) !== undefined;
}

/** A stolen key is of no use elsewhere. */
export function keyAllowedFrom(key: DownloadKey, ip: string | undefined): boolean {
  return sameAddress(key.ip, ip);
}

export function touchDownloadKey(db: Db, id: string): void {
  db.prepare('UPDATE download_keys SET last_used_at = ? WHERE id = ?').run(now(), id);
}
