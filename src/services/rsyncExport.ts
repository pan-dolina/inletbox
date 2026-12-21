import fsp from 'node:fs/promises';
import path from 'node:path';
import type { Config } from '../config.js';
import type { Db } from '../db.js';
import { log } from '../log.js';
import { listCases } from './cases.js';
import { exportNames, portableName } from './exportNames.js';
import type { FileRow } from './files.js';
import type { Viewer } from './users.js';

/**
 * The tree the rsync container serves: <export>/<account>/<case>/<file>, with the original
 * names. Files are hard links to the stored objects, so the tree takes no extra space and
 * reading it never touches the database. Each account sees the cases it sees in the panel.
 *
 * The tree is derived data: every run makes it match the database, so a file deleted, an
 * account disabled or a case unassigned disappears from it within one interval.
 */
export async function syncExport(db: Db, cfg: Config): Promise<{ linked: number; removed: number }> {
  const report = { linked: 0, removed: 0 };
  const root = cfg.rsyncExportDir;
  // The root itself is never removed: the rsync container has it mounted.
  await fsp.mkdir(root, { recursive: true, mode: 0o700 });

  const wanted = new Map<string, Map<string, Map<string, string>>>(); // account -> case dir -> file name -> storage key
  if (cfg.rsyncExport) {
    const accounts = db.prepare('SELECT id, username, role FROM admins WHERE disabled_at IS NULL').all() as unknown as Array<Viewer & { username: string }>;
    const filesOf = new Map<string, Map<string, string>>();
    for (const a of accounts) {
      if (a.username.startsWith('.')) continue; // '..' is a valid account name, but not a directory we may write to
      const cases = new Map<string, Map<string, string>>();
      for (const c of listCases(db, a)) {
        if (c.file_count === 0) continue;
        let files = filesOf.get(c.id);
        if (!files) {
          const rows = db.prepare(`SELECT id, original_name, completed_at FROM files WHERE case_id = ? AND status = 'complete' AND archive_key IS NULL`).all(c.id) as unknown as FileRow[];
          files = new Map([...exportNames(rows)].map(([id, name]) => [name, id]));
          filesOf.set(c.id, files);
        }
        cases.set(`${portableName(c.name)}_${c.id}`, files);
      }
      wanted.set(a.username, cases);
    }
  }

  const prune = async (dir: string, keep: { has(name: string): boolean }): Promise<void> => {
    for (const name of await fsp.readdir(dir)) {
      if (keep.has(name)) continue;
      await fsp.rm(path.join(dir, name), { recursive: true, force: true });
      report.removed++;
    }
  };

  await prune(root, wanted);
  for (const [account, cases] of wanted) {
    const accountDir = path.join(root, account);
    await fsp.mkdir(accountDir, { recursive: true, mode: 0o700 });
    await prune(accountDir, cases);
    for (const [caseDir, files] of cases) {
      const dir = path.join(accountDir, caseDir);
      await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
      await prune(dir, files);
      for (const [name, key] of files) {
        const source = path.join(cfg.localStorageDir, key);
        const target = path.join(dir, name);
        const [src, dst] = await Promise.all([source, target].map((p) => fsp.lstat(p).catch(() => null)));
        if (!src || (dst && dst.ino === src.ino)) continue;
        if (dst) await fsp.rm(target, { recursive: true, force: true });
        await fsp.link(source, target);
        report.linked++;
      }
    }
  }
  return report;
}

/** Keeps the tree current; runs never overlap. Returns a function that stops it. */
export function startExport(db: Db, cfg: Config, intervalMs = 30_000): () => Promise<void> {
  let current: Promise<void> | null = null;
  let lastError = '';
  const tick = (): void => {
    current ??= syncExport(db, cfg).then(() => { lastError = ''; }, (err: Error) => {
      // The same problem every half minute says nothing new.
      if (err.message !== lastError) log.error('rsync export failed', { err });
      lastError = err.message;
    }).finally(() => { current = null; });
  };
  tick();
  // Switched off: one run empties a tree left from before, whose links would keep deleted files on disk.
  const timer = cfg.rsyncExport ? setInterval(tick, intervalMs).unref() : undefined;
  return async () => { clearInterval(timer); await current; };
}
