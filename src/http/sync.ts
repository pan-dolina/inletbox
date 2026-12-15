import { Router, type Request, type Response } from 'express';
import { ID_RE } from '../crypto.js';
import { audit } from '../services/audit.js';
import { keyAllowedFrom, keyCovers, resolveDownloadKey, touchDownloadKey } from '../services/downloadKeys.js';
import { exportNames } from '../services/exportNames.js';
import { getFile, type FileRow } from '../services/files.js';
import { StorageNotFoundError } from '../storage/index.js';
import type { AppContext } from './context.js';
import { extractBearer, publicLimiter, tokenFailureLimiter } from './middleware.js';
import { sendFile } from './sendFile.js';

const AUDIT_EVERY_MS = 60 * 60_000;

/**
 * Fetching a whole case with a download key (docs/downloading.md). The list is an input file
 * for aria2, which downloads in parallel, resumes, and skips what it already has.
 */
export function syncRouter(ctx: AppContext): Router {
  const r = Router();
  r.use(publicLimiter(ctx));
  r.use(tokenFailureLimiter(ctx));

  // aria2 fetches one file in many ranges: that is one download in the audit log, not hundreds.
  const audited = new Map<string, number>();
  function auditOnce(id: string, write: () => void): void {
    const ts = Date.now();
    for (const [k, at] of audited) if (ts - at > AUDIT_EVERY_MS) audited.delete(k);
    if (audited.has(id)) return;
    audited.set(id, ts);
    write();
  }

  /** Wrong, expired, revoked and orphaned keys all get the same answer. */
  function authorize(req: Request, res: Response): { resolved: NonNullable<ReturnType<typeof resolveDownloadKey>>; token: string } | null {
    const token = extractBearer(req);
    const resolved = token ? resolveDownloadKey(ctx.db, token) : null;
    if (!token || !resolved) {
      res.status(401).json({ error: 'invalid_key', message: 'A valid download key is required: Authorization: Bearer <key>' });
      return null;
    }
    const { key } = resolved;
    if (!keyAllowedFrom(key, req.ip)) {
      // Either its owner moved to another network or somebody else has the key: worth a trace.
      auditOnce(`refused ${key.id} ${req.ip}`, () => audit(ctx.db, { actorType: 'admin', actorId: key.admin_id, action: 'sync.refused', caseId: key.case_id, ip: req.ip, details: { key: key.id, expected_ip: key.ip } }));
      res.status(403).json({ error: 'wrong_address', message: 'This download key works only from the IP address it was created from' });
      return null;
    }
    touchDownloadKey(ctx.db, key.id);
    return { resolved, token };
  }

  r.get('/aria2', (req, res) => {
    const auth = authorize(req, res);
    if (!auth) return;
    const { key, case: c } = auth.resolved;
    const all = ctx.db.prepare(`SELECT * FROM files WHERE case_id = ? AND status = 'complete' ORDER BY completed_at, id`).all(c.id) as unknown as FileRow[];
    // Named before choosing, so a file is called the same whichever key fetches it.
    const names = exportNames(all);
    const files = all.filter((f) => keyCovers(ctx.db, key, f.id));
    auditOnce(key.id, () => audit(ctx.db, { actorType: 'admin', actorId: key.admin_id, action: 'sync.list', caseId: c.id, ip: req.ip, details: { key: key.id, files: files.length } }));
    res.setHeader('Cache-Control', 'no-store');
    res.type('text/plain').send(files.map((f) => [
      `${ctx.cfg.publicUrl}/api/sync/files/${f.id}`,
      `  out=${names.get(f.id)!}`,
      `  header=Authorization: Bearer ${auth.token}`,
      // Known only for files sent in one request; a resumed upload is never hashed as a whole.
      ...(f.sha256 ? [`  checksum=sha-256=${f.sha256}`] : []),
    ].join('\n') + '\n').join(''));
  });

  r.get('/files/:id', async (req, res) => {
    const auth = authorize(req, res);
    if (!auth) return;
    const { key, case: c } = auth.resolved;
    const id = String(req.params.id);
    const file = ID_RE.test(id) ? getFile(ctx.db, id) : null;
    if (!file || file.status !== 'complete' || file.case_id !== c.id || !keyCovers(ctx.db, key, file.id)) {
      res.status(404).json({ error: 'not_found' });
      return;
    }
    if (req.method !== 'HEAD') {
      auditOnce(`${key.id} ${file.id}`, () => audit(ctx.db, { actorType: 'admin', actorId: key.admin_id, action: 'file.download', caseId: c.id, linkId: file.link_id, fileId: file.id, ip: req.ip, details: { key: key.id } }));
    }
    try {
      await sendFile(ctx, req, res, file);
    } catch (err) {
      if (!(err instanceof StorageNotFoundError)) throw err;
      res.status(410).json({ error: 'storage_missing' });
    }
  });

  return r;
}
