import { createHash, randomBytes as cryptoRandom } from 'node:crypto';
import fs from 'node:fs';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { encryptedSize } from '../src/archive/format.js';
import { Archiver, caseArchiveView, type Archive } from '../src/services/archive.js';
import { findAdminByUsername } from '../src/services/auth.js';
import { runCleanup } from '../src/services/cleanup.js';
import { updateCase } from '../src/services/cases.js';
import { createDownloadKey } from '../src/services/downloadKeys.js';
import { getFile } from '../src/services/files.js';
import { addCaseMember } from '../src/services/users.js';
import { ADMIN_USER, adminPost, boot, putFile, randomBytes, tusCreate, tusPatch, USE_S3, type AdminSession, type TestApp } from './helpers.js';
import { MemoryArchive } from './memArchive.js';

let app: TestApp;
let mem: MemoryArchive;
let s: AdminSession;
beforeAll(async () => { app = await boot(); s = await app.adminLogin(); });
afterAll(async () => { await app.close(); });
beforeEach(() => {
  mem = new MemoryArchive();
  const archive: Archive = { backend: mem, key: cryptoRandom(32), prefix: 'arch/', verify: 'full', chunkBytes: 1024 };
  app.ctx.archive = archive;
});

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

/** A closed case with a direct upload (hash known) and a resumable one (no hash), as on DC9. */
async function closedCase(): Promise<{ caseId: string; files: Array<{ id: string; body: Buffer }> }> {
  const c = app.mkCase();
  const l = app.mkLink(c.id);
  const direct = randomBytes(5000);
  const directId = ((await (await putFile(app, l.token, 'direct.bin', direct)).json()) as { id: string }).id;
  const tus = randomBytes(3333);
  const loc = (await tusCreate(app, l.token, tus.length, 'resumed.bin')).headers.get('location')!;
  expect((await tusPatch(app, l.token, loc, 0, tus)).status).toBe(204);
  const empty = Buffer.alloc(0);
  const emptyId = ((await (await putFile(app, l.token, 'empty.txt', empty)).json()) as { id: string }).id;
  updateCase(app.ctx.db, c.id, { status: 'closed' });
  return { caseId: c.id, files: [{ id: directId, body: direct }, { id: loc.split('/').pop()!, body: tus }, { id: emptyId, body: empty }] };
}

async function archive(caseId: string, fields: Record<string, string> = { confirm: 'yes' }, session = s): Promise<Response> {
  const res = await adminPost(app, session, `/admin/cases/${caseId}/archive`, fields);
  await app.ctx.archiver.idle();
  return res;
}

const download = (id: string, headers: Record<string, string> = {}) => fetch(`${app.base}/admin/files/${id}/download`, { headers: { cookie: s.cookie, ...headers } });

describe('archiving a case to external S3', () => {
  it('moves every file: encrypted remotely, gone locally, still downloadable whole and in ranges', async () => {
    const { caseId, files } = await closedCase();
    const res = await archive(caseId);
    expect(res.status).toBe(303);
    expect(res.headers.get('location')).toBe(`/admin/cases/${caseId}#archive`);

    for (const f of files) {
      const row = getFile(app.ctx.db, f.id)!;
      expect(row.status).toBe('complete');
      expect(row.archive_key).toBe(`arch/${caseId}/${f.id}`);
      // Resumable uploads had no hash; archiving computed it.
      expect(row.sha256).toBe(sha(f.body));
      expect(await app.ctx.storage.stat(f.id)).toBeNull();
      const stored = mem.objects.get(row.archive_key!)!;
      expect(stored.length).toBe(encryptedSize(f.body.length, 1024));
      // Nothing of the content is readable at the provider.
      if (f.body.length) expect(stored.includes(f.body.subarray(0, 32))).toBe(false);

      const whole = await download(f.id);
      expect(whole.status).toBe(200);
      expect(Buffer.from(await whole.arrayBuffer()).equals(f.body)).toBe(true);
    }

    const big = files[0]!;
    const part = await download(big.id, { range: 'bytes=1000-3999' });
    expect(part.status).toBe(206);
    expect(part.headers.get('content-range')).toBe('bytes 1000-3999/5000');
    expect(Buffer.from(await part.arrayBuffer()).equals(big.body.subarray(1000, 4000))).toBe(true);

    // The same through a download key, which aria2 uses.
    const admin = findAdminByUsername(app.ctx.db, ADMIN_USER)!;
    const { token } = createDownloadKey(app.ctx.db, { caseId, adminId: admin.id, days: 1, ip: '127.0.0.1' })!;
    const list = await (await fetch(`${app.base}/api/sync/aria2`, { headers: { authorization: `Bearer ${token}` } })).text();
    expect(list).toContain(`checksum=sha-256=${sha(files[1]!.body)}`);
    const viaKey = await fetch(`${app.base}/api/sync/files/${big.id}`, { headers: { authorization: `Bearer ${token}`, range: 'bytes=4990-' } });
    expect(Buffer.from(await viaKey.arrayBuffer()).equals(big.body.subarray(4990))).toBe(true);

    const view = caseArchiveView(app.ctx.db, caseId);
    expect(view).toMatchObject({ state: null, files: 3, archived: 3, bytes: 8333, archivedBytes: 8333 });
    const page = await (await fetch(`${app.base}/admin/cases/${caseId}`, { headers: { cookie: s.cookie } })).text();
    expect(page).toContain('All files are in the external archive');
    expect(page).toContain('badge-archived');

    const events = app.ctx.db.prepare(`SELECT action, details FROM audit_log WHERE case_id = ? AND action LIKE 'case.archive%' ORDER BY id`).all(caseId) as Array<{ action: string; details: string }>;
    expect(events.map((e) => e.action)).toEqual(['case.archive', 'case.archived']);
    expect(JSON.parse(events[1]!.details)).toEqual({ files: 3, bytes: 8333 });
  });

  it('leaves archived files alone in housekeeping, and sweeps a local copy left behind', async () => {
    const { caseId, files } = await closedCase();
    await archive(caseId);
    // As if the process died between switching the file over and removing its local copy.
    const leftover = files[0]!;
    if (!USE_S3) {
      fs.writeFileSync(app.fileOnDisk(leftover.id), leftover.body);
      const old = new Date(Date.now() - 3_600_000);
      fs.utimesSync(app.fileOnDisk(leftover.id), old, old);
    }
    const report = await runCleanup(app.ctx, { ttlMs: 0 });
    expect(report.missingFiles).toBe(0);
    expect(getFile(app.ctx.db, leftover.id)!.status).toBe('complete');
    if (!USE_S3) expect(fs.existsSync(app.fileOnDisk(leftover.id))).toBe(false);
    expect(Buffer.from(await (await download(leftover.id)).arrayBuffer()).equals(leftover.body)).toBe(true);
  });

  it('cuts a download short rather than deliver damaged archived data', async () => {
    const { caseId, files } = await closedCase();
    await archive(caseId);
    const big = files[0]!;
    const stored = mem.objects.get(getFile(app.ctx.db, big.id)!.archive_key!)!;
    stored[stored.length - 100]! ^= 1; // inside the last chunk
    const res = await download(big.id);
    expect(res.status).toBe(200);
    const got = await res.arrayBuffer().then((b) => Buffer.from(b), () => null);
    // Either the connection breaks or the body ends early; never the full, wrong file.
    expect(got === null || got.length < big.body.length).toBe(true);
    // The undamaged start is still served.
    const head = await download(big.id, { range: 'bytes=0-1023' });
    expect(Buffer.from(await head.arrayBuffer()).equals(big.body.subarray(0, 1024))).toBe(true);
  });

  it('deletes the archived object when the file is deleted', async () => {
    const { caseId, files } = await closedCase();
    await archive(caseId);
    const key = getFile(app.ctx.db, files[0]!.id)!.archive_key!;
    expect((await adminPost(app, s, `/admin/files/${files[0]!.id}/delete`)).status).toBe(303);
    expect(mem.objects.has(key)).toBe(false);
    expect(getFile(app.ctx.db, files[0]!.id)!.status).toBe('deleted');
  });

  it('keeps the local copy when the upload fails, records why, and resumes on retry', async () => {
    const { caseId, files } = await closedCase();
    mem.failPuts = 1;
    await archive(caseId);
    let view = caseArchiveView(app.ctx.db, caseId);
    expect(view.state).toBe('failed');
    expect(view.error).toContain('simulated provider error');
    expect(view.archived).toBe(0);
    for (const f of files) expect(await app.ctx.storage.stat(f.id)).not.toBeNull();
    const page = await (await fetch(`${app.base}/admin/cases/${caseId}`, { headers: { cookie: s.cookie } })).text();
    expect(page).toContain('Archiving stopped: ');
    expect(page).toContain('Try again');

    await archive(caseId);
    view = caseArchiveView(app.ctx.db, caseId);
    expect(view).toMatchObject({ state: null, error: null, archived: 3 });
  });

  it('keeps the local copy when the read-back does not match', async () => {
    const { caseId, files } = await closedCase();
    mem.corrupt = true;
    await archive(caseId);
    const view = caseArchiveView(app.ctx.db, caseId);
    expect(view.state).toBe('failed');
    expect(view.error).toMatch(/read-back failed/);
    expect(await app.ctx.storage.stat(files[0]!.id)).not.toBeNull();
    // The bad object was removed rather than left to be mistaken for a good one.
    expect(mem.objects.size).toBe(0);
  });

  it('skips a file deleted while it was being archived', async () => {
    const { caseId, files } = await closedCase();
    mem.onPut = async (key) => {
      if (key.endsWith(files[0]!.id)) await adminPost(app, s, `/admin/files/${files[0]!.id}/delete`);
    };
    await archive(caseId);
    expect(caseArchiveView(app.ctx.db, caseId)).toMatchObject({ state: null, files: 2, archived: 2 });
    expect([...mem.objects.keys()].some((k) => k.endsWith(files[0]!.id))).toBe(false);
  });

  it('picks up a run interrupted by a restart', async () => {
    const { caseId } = await closedCase();
    // As left by a shutdown in the middle of a run.
    app.ctx.db.prepare(`UPDATE cases SET archive_state = 'running', archive_started_at = ? WHERE id = ?`).run(new Date().toISOString(), caseId);
    const fresh = new Archiver(app.ctx);
    fresh.kick();
    await fresh.idle();
    expect(caseArchiveView(app.ctx.db, caseId)).toMatchObject({ state: null, archived: 3 });
  });

  it('stops at once on shutdown and leaves the run to resume', async () => {
    const { caseId } = await closedCase();
    const worker = new Archiver(app.ctx);
    let release!: () => void;
    mem.onPut = () => new Promise<void>((r) => { release = r; });
    app.ctx.db.prepare(`UPDATE cases SET archive_state = 'running', archive_started_at = ? WHERE id = ?`).run(new Date().toISOString(), caseId);
    worker.kick();
    await new Promise((r) => setTimeout(r, 50));
    const stopping = worker.stop();
    release();
    await stopping;
    expect(caseArchiveView(app.ctx.db, caseId).state).toBe('running');
    app.ctx.db.prepare('UPDATE cases SET archive_state = NULL WHERE id = ?').run(caseId);
  });
});

describe('who may archive what', () => {
  it('needs a closed case, the box ticked, and an administrator', async () => {
    const open = app.mkCase();
    const l = app.mkLink(open.id);
    await putFile(app, l.token, 'a.bin', randomBytes(10));
    expect((await archive(open.id)).status).toBe(400);
    expect(caseArchiveView(app.ctx.db, open.id).state).toBeNull();

    updateCase(app.ctx.db, open.id, { status: 'closed' });
    const unticked = await archive(open.id, {});
    expect(unticked.status).toBe(400);
    expect(await unticked.text()).toContain('Tick the box to confirm.');

    const u = app.mkUser('archive-user');
    addCaseMember(app.ctx.db, open.id, u.id);
    const us = await app.login(u.username, u.password);
    expect((await archive(open.id, { confirm: 'yes' }, us)).status).toBe(403);
    const page = await (await fetch(`${app.base}/admin/cases/${open.id}`, { headers: { cookie: us.cookie } })).text();
    expect(page).toContain('Only an administrator can move a case to the archive.');
    expect(page).not.toContain(`/admin/cases/${open.id}/archive`);

    expect(caseArchiveView(app.ctx.db, open.id).archived).toBe(0);
  });

  it('refuses to reopen a case while it is being archived', async () => {
    const c = app.mkCase();
    updateCase(app.ctx.db, c.id, { status: 'closed' });
    app.ctx.db.prepare(`UPDATE cases SET archive_state = 'running' WHERE id = ?`).run(c.id);
    const res = await adminPost(app, s, `/admin/cases/${c.id}/status`, { status: 'open' });
    expect(res.status).toBe(409);
    app.ctx.db.prepare(`UPDATE cases SET archive_state = NULL WHERE id = ?`).run(c.id);
    expect((await adminPost(app, s, `/admin/cases/${c.id}/status`, { status: 'open' })).status).toBe(303);
  });

  it('shows nothing about archiving when no archive is configured', async () => {
    app.ctx.archive = null;
    const c = app.mkCase();
    const page = await (await fetch(`${app.base}/admin/cases/${c.id}`, { headers: { cookie: s.cookie } })).text();
    expect(page).not.toContain('id="archive"');
    updateCase(app.ctx.db, c.id, { status: 'closed' });
    expect((await adminPost(app, s, `/admin/cases/${c.id}/archive`, { confirm: 'yes' })).status).toBe(400);
  });
});
