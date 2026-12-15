import fs from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { plainIp, sameAddress } from '../src/clientIp.js';
import { parseRange } from '../src/http/sendFile.js';
import { createAdmin, findAdminByUsername } from '../src/services/auth.js';
import { runCleanup } from '../src/services/cleanup.js';
import { createDownloadKey } from '../src/services/downloadKeys.js';
import { exportNames, portableName } from '../src/services/exportNames.js';
import { getFile, markDeleted } from '../src/services/files.js';
import { syncExport } from '../src/services/rsyncExport.js';
import { addCaseMember, removeCaseMember } from '../src/services/users.js';
import { ADMIN_PASS, ADMIN_USER, adminPost, boot, putFile, randomBytes, tusCreate, tusPatch, USE_S3, type TestApp } from './helpers.js';

let app: TestApp;
beforeAll(async () => { app = await boot(); });
afterAll(async () => { await app.close(); });

const HOUR = 3_600_000;
const hoursAgo = (n: number) => new Date(Date.now() - n * HOUR).toISOString();
const bearer = (token: string, extra: Record<string, string> = {}) => ({ authorization: `Bearer ${token}`, ...extra });
async function upload(token: string, name: string, body: Buffer): Promise<string> {
  return ((await (await putFile(app, token, name, body)).json()) as { id: string }).id;
}

describe('expiry of unfinished uploads', () => {
  it('counts from the last data received, not from the start', async () => {
    const l = app.mkLink(app.mkCase().id);
    const start = async () => (await tusCreate(app, l.token, 20, 'slow.bin')).headers.get('location')!;
    const [slow, idle] = [await start(), await start()];
    const [slowId, idleId] = [slow, idle].map((u) => u.split('/').pop()!) as [string, string];
    // Both started three days ago; one of them is still sending.
    app.ctx.db.prepare('UPDATE files SET created_at = ?, last_activity_at = ? WHERE id IN (?, ?)').run(hoursAgo(72), hoursAgo(30), slowId, idleId);
    if (!USE_S3) {
      const sidecar = `${app.fileOnDisk(slowId)}.json`;
      fs.writeFileSync(sidecar, JSON.stringify({ ...JSON.parse(fs.readFileSync(sidecar, 'utf8')), creation_date: hoursAgo(72) }));
    }
    expect((await tusPatch(app, l.token, slow, 0, randomBytes(10))).status).toBe(204);

    await runCleanup(app.ctx, { ttlMs: 24 * HOUR });
    expect(getFile(app.ctx.db, slowId)!.status).toBe('uploading');
    expect(getFile(app.ctx.db, idleId)!.status).toBe('expired');
    expect((await tusPatch(app, l.token, slow, 10, randomBytes(10))).status).toBe(204);
    expect(getFile(app.ctx.db, slowId)!.status).toBe('complete');
  });
});

describe('byte ranges', () => {
  it('parses one range and falls back to the whole file for anything else', () => {
    expect(parseRange(undefined, 100)).toBeNull();
    expect(parseRange('bytes=0-9', 100)).toEqual({ start: 0, end: 9 });
    expect(parseRange('bytes=90-', 100)).toEqual({ start: 90, end: 99 });
    expect(parseRange('bytes=90-500', 100)).toEqual({ start: 90, end: 99 });
    expect(parseRange('bytes=-10', 100)).toEqual({ start: 90, end: 99 });
    expect(parseRange('bytes=-500', 100)).toEqual({ start: 0, end: 99 });
    expect(parseRange('bytes=100-', 100)).toBe('invalid');
    expect(parseRange('bytes=-0', 100)).toBe('invalid');
    expect(parseRange('bytes=0-', 0)).toBe('invalid');
    for (const odd of ['bytes=9-1', 'bytes=0-1,5-6', 'items=0-1', 'bytes=-', 'bytes=a-b']) expect(parseRange(odd, 100)).toBeNull();
  });

  it('resumes a download from the panel', async () => {
    const l = app.mkLink(app.mkCase().id);
    const body = randomBytes(5000);
    const id = await upload(l.token, 'big.bin', body);
    const s = await app.adminLogin();
    const get = (headers: Record<string, string> = {}, method = 'GET') => fetch(`${app.base}/admin/files/${id}/download`, { method, headers: { cookie: s.cookie, ...headers } });

    const whole = await get();
    expect(whole.status).toBe(200);
    expect(whole.headers.get('accept-ranges')).toBe('bytes');
    const etag = whole.headers.get('etag')!;
    expect(Buffer.from(await whole.arrayBuffer()).equals(body)).toBe(true);

    const rest = await get({ range: 'bytes=3000-', 'if-range': etag });
    expect(rest.status).toBe(206);
    expect(rest.headers.get('content-range')).toBe('bytes 3000-4999/5000');
    expect(rest.headers.get('content-disposition')).toContain('attachment');
    expect(Buffer.from(await rest.arrayBuffer()).equals(body.subarray(3000))).toBe(true);

    const changed = await get({ range: 'bytes=3000-', 'if-range': '"something-else"' });
    expect(changed.status).toBe(200);
    expect((await changed.arrayBuffer()).byteLength).toBe(5000);

    const beyond = await get({ range: 'bytes=5000-' });
    expect(beyond.status).toBe(416);
    expect(beyond.headers.get('content-range')).toBe('bytes */5000');

    const head = await get({}, 'HEAD');
    expect(head.status).toBe(200);
    expect(head.headers.get('content-length')).toBe('5000');
  });
});

describe('download keys', () => {
  async function newKey(caseId: string): Promise<string> {
    const s = await app.adminLogin();
    const page = await (await adminPost(app, s, `/admin/cases/${caseId}/download-keys`, { days: '1' })).text();
    // The key is in the file to save, and nowhere a command line would carry it.
    const file = decodeURIComponent(/href="data:text\/plain;charset=utf-8,([^"]+)"/.exec(page)![1]!);
    const token = /^header = "Authorization: Bearer ([A-Za-z0-9_-]{43})"$/m.exec(file)?.[1];
    expect(token).toBeTruthy();
    expect(file).toContain(`url = "${app.ctx.cfg.publicUrl}/api/sync/aria2"`);
    expect(page.split(token!)).toHaveLength(2);
    expect(/<pre[^>]*>([^<]*)<\/pre>/.exec(page.slice(page.indexOf('id="sync"')))![1]).toContain('curl --config inletbox-key.txt');
    // Shown once: the next view of the page lists the key, not the token.
    const later = await (await fetch(`${app.base}/admin/cases/${caseId}`, { headers: { cookie: s.cookie } })).text();
    expect(later).toContain('/admin/download-keys/k_');
    expect(later).not.toContain(token!);
    return token!;
  }

  it('list and fetch every complete file of one case, and nothing else', async () => {
    const c = app.mkCase(); const l = app.mkLink(c.id);
    const other = app.mkLink(app.mkCase().id);
    const body = randomBytes(2000);
    const id = await upload(l.token, 'a.bin', body);
    const twin = await upload(l.token, 'A.bin', randomBytes(10));
    const foreign = await upload(other.token, 'foreign.bin', randomBytes(10));
    await tusCreate(app, l.token, 10, 'unfinished.bin');
    const key = await newKey(c.id);

    const list = await fetch(`${app.base}/api/sync/aria2`, { headers: bearer(key) });
    expect(list.status).toBe(200);
    expect(list.headers.get('cache-control')).toBe('no-store');
    const text = await list.text();
    expect(text.match(/^http/gm)).toHaveLength(2);
    expect(text).toContain(`/api/sync/files/${id}\n  out=a.bin\n  header=Authorization: Bearer ${key}\n  checksum=sha-256=`);
    expect(text).toContain(`  out=A (${twin}).bin\n`);

    const part = await fetch(`${app.base}/api/sync/files/${id}`, { headers: bearer(key, { range: 'bytes=500-999' }) });
    expect(part.status).toBe(206);
    expect(Buffer.from(await part.arrayBuffer()).equals(body.subarray(500, 1000))).toBe(true);
    await (await fetch(`${app.base}/api/sync/files/${id}`, { headers: bearer(key, { range: 'bytes=1000-' }) })).arrayBuffer();
    // However many ranges a client uses, and wherever it starts, the log shows one download.
    expect(app.ctx.db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'file.download' AND file_id = ?").get(id)).toEqual({ n: 1 });

    expect((await fetch(`${app.base}/api/sync/files/${foreign}`, { headers: bearer(key) })).status).toBe(404);
    // Neither credential opens the other's door.
    expect((await fetch(`${app.base}/api/sync/aria2`, { headers: bearer(l.token) })).status).toBe(401);
    expect((await fetch(`${app.base}/api/files`, { headers: bearer(key) })).status).toBe(404);
  });

  it('stop working when expired, revoked, or when their owner loses the case or the account', async () => {
    const c = app.mkCase();
    const db = app.ctx.db;
    const user = createAdmin(db, 'syncer', ADMIN_PASS, { role: 'user' });
    addCaseMember(db, c.id, user.id);
    const { key, token } = createDownloadKey(db, { caseId: c.id, adminId: user.id, days: 1, ip: '127.0.0.1' })!;
    const status = async () => (await fetch(`${app.base}/api/sync/aria2`, { headers: bearer(token) })).status;
    expect(await status()).toBe(200);

    removeCaseMember(db, c.id, user.id);
    expect(await status()).toBe(401);
    addCaseMember(db, c.id, user.id);
    db.prepare('UPDATE admins SET disabled_at = ? WHERE id = ?').run(hoursAgo(1), user.id);
    expect(await status()).toBe(401);
    db.prepare('UPDATE admins SET disabled_at = NULL WHERE id = ?').run(user.id);
    db.prepare('UPDATE download_keys SET expires_at = ? WHERE id = ?').run(hoursAgo(1), key.id);
    expect(await status()).toBe(401);
    db.prepare('UPDATE download_keys SET expires_at = ? WHERE id = ?').run(hoursAgo(-1), key.id);
    expect(await status()).toBe(200);

    const s = await app.adminLogin();
    expect((await adminPost(app, s, `/admin/download-keys/${key.id}/revoke`)).status).toBe(303);
    expect(await status()).toBe(401);
    const { token: second } = createDownloadKey(db, { caseId: c.id, adminId: user.id, days: 1, ip: '127.0.0.1' })!;
    await adminPost(app, s, `/admin/users/${user.id}/password`);
    expect((await fetch(`${app.base}/api/sync/aria2`, { headers: bearer(second) })).status).toBe(401);
  });

  it('open only the chosen files when some are chosen', async () => {
    const c = app.mkCase(); const l = app.mkLink(c.id);
    const db = app.ctx.db;
    const [one, two, three] = [await upload(l.token, 'x.bin', randomBytes(10)), await upload(l.token, 'X.bin', randomBytes(20)), await upload(l.token, 'y.bin', randomBytes(30))];
    const foreign = await upload(app.mkLink(app.mkCase().id).token, 'foreign.bin', randomBytes(10));
    const s = await app.adminLogin();
    const create = (files: string[]) => {
      const body = new URLSearchParams([['_csrf', s.csrf], ['days', '1'], ...files.map((f) => ['files', f])]);
      return fetch(`${app.base}/admin/cases/${c.id}/download-keys`, { method: 'POST', redirect: 'manual', headers: { cookie: s.cookie, 'content-type': 'application/x-www-form-urlencoded' }, body });
    };
    const tokenOf = async (res: Response) => /Bearer ([A-Za-z0-9_-]{43})/.exec(decodeURIComponent(/href="data:([^"]+)"/.exec(await res.text())![1]!))![1]!;
    expect((await create([one, foreign])).status).toBe(400);
    expect((await create(['nonsense'])).status).toBe(400);

    const token = await tokenOf(await create([two, three]));
    const list = async (t: string) => (await (await fetch(`${app.base}/api/sync/aria2`, { headers: bearer(t) })).text());
    const status = async (t: string, id: string) => (await fetch(`${app.base}/api/sync/files/${id}`, { headers: bearer(t) })).status;
    expect((await list(token)).match(/out=.*/g)).toEqual([`out=X (${two}).bin`, 'out=y.bin']);
    expect([await status(token, one), await status(token, two), await status(token, three)]).toEqual([404, 200, 200]);
    const single = await tokenOf(await create([three]));
    expect((await list(single)).match(/^http/gm)).toHaveLength(1);

    // A file that arrives later is not part of the choice, and losing every chosen file opens nothing.
    await upload(l.token, 'late.bin', randomBytes(10));
    expect((await list(token)).match(/^http/gm)).toHaveLength(2);
    db.prepare('DELETE FROM download_key_files').run();
    expect(await list(token)).toBe('');
    expect(await status(token, two)).toBe(404);
  });

  it('work only from the address of the browser session that made them', async () => {
    const c = app.mkCase(); const l = app.mkLink(c.id);
    const id = await upload(l.token, 'a.bin', randomBytes(10));
    const token = await newKey(c.id);
    const db = app.ctx.db;
    const get = (p: string) => fetch(`${app.base}/api/sync/${p}`, { headers: bearer(token) });
    expect((await get('aria2')).status).toBe(200);

    // As if the key had been made elsewhere and carried here.
    db.prepare('UPDATE download_keys SET ip = ? WHERE case_id = ?').run('203.0.113.9', c.id);
    for (const p of ['aria2', `files/${id}`, 'aria2']) {
      const res = await get(p);
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe('wrong_address');
    }
    expect(db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'sync.refused' AND case_id = ?").get(c.id)).toEqual({ n: 1 });
    db.prepare('UPDATE download_keys SET ip = NULL WHERE case_id = ?').run(c.id);
    expect((await get('aria2')).status).toBe(403);
  });

  it('compare addresses by IPv4 address or IPv6 /64', () => {
    expect(plainIp('::ffff:192.0.2.1')).toBe('192.0.2.1');
    expect(sameAddress('192.0.2.1', '::ffff:192.0.2.1')).toBe(true);
    expect(sameAddress('192.0.2.1', '192.0.2.2')).toBe(false);
    expect(sameAddress('2001:db8:0:1::5', '2001:0db8:0000:0001:aaaa:bbbb:cccc:dddd')).toBe(true);
    expect(sameAddress('2001:db8:0:1::5', '2001:db8:0:2::5')).toBe(false);
    expect(sameAddress('192.0.2.1', '2001:db8::1')).toBe(false);
    for (const bad of ['', null, undefined, 'nonsense']) expect(sameAddress(bad, bad)).toBe(false);
  });

  it('need a recent confirmation and access to the case', async () => {
    const c = app.mkCase();
    const db = app.ctx.db;
    createAdmin(db, 'outsider', ADMIN_PASS, { role: 'user' });
    const login = await fetch(`${app.base}/admin/login`, {
      method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ username: 'outsider', password: ADMIN_PASS }),
    });
    const cookie = login.headers.get('set-cookie')!.split(';')[0]!;
    const csrf = /name="_csrf" value="([^"]+)"/.exec(await (await fetch(`${app.base}/admin`, { headers: { cookie } })).text())![1]!;
    expect((await adminPost(app, { cookie, csrf }, `/admin/cases/${c.id}/download-keys`, { days: '1' })).status).toBe(404);
    const { key } = createDownloadKey(db, { caseId: c.id, adminId: findAdminByUsername(db, ADMIN_USER)!.id, days: 1, ip: '127.0.0.1' })!;
    expect((await adminPost(app, { cookie, csrf }, `/admin/download-keys/${key.id}/revoke`)).status).toBe(404);

    const s = await app.adminLogin();
    expect((await adminPost(app, s, `/admin/cases/${c.id}/download-keys`, { days: '3650' })).status).toBe(400);
    db.prepare('UPDATE sessions SET confirmed_until = ?').run(hoursAgo(1));
    const late = await adminPost(app, s, `/admin/cases/${c.id}/download-keys`, { days: '1' });
    expect(late.status).toBe(303);
    expect(late.headers.get('location')).toContain('/admin/confirm?next=');
  });
});

describe('names on somebody else’s disk', () => {
  it('are portable, distinct and stable', () => {
    expect(portableName('a:b?.txt')).toBe('a_b_.txt');
    expect(portableName('..')).toBe('unnamed');
    expect(portableName('../../etc')).toBe('_.._etc');
    expect(portableName('.ssh')).toBe('ssh');
    expect(Buffer.byteLength(portableName('ż'.repeat(250) + '.pdf'))).toBeLessThanOrEqual(204);
    const first = { id: 'f_1', original_name: 'x.txt', completed_at: '2026-01-01' };
    const second = { id: 'f_2', original_name: 'X.txt', completed_at: '2026-01-02' };
    expect([...exportNames([second, first])]).toEqual([['f_1', 'x.txt'], ['f_2', 'X (f_2).txt']]);
  });
});

describe.skipIf(USE_S3)('rsync export', () => {
  it('mirrors what each account sees in the panel, without copying', async () => {
    const db = app.ctx.db;
    const cfg = { ...app.ctx.cfg, rsyncExport: true };
    const root = cfg.rsyncExportDir;
    const c = app.mkCase(); const l = app.mkLink(c.id);
    const id = await upload(l.token, 'report.pdf', randomBytes(100));
    const gone = await upload(l.token, 'gone.pdf', randomBytes(100));
    const user = createAdmin(db, 'fetcher', ADMIN_PASS, { role: 'user' });
    createAdmin(db, '..', ADMIN_PASS, { role: 'admin' }); // a valid name that must never become a path
    addCaseMember(db, c.id, user.id);

    await syncExport(db, cfg);
    const mine = fs.readdirSync(path.join(root, 'fetcher'));
    expect(mine).toHaveLength(1);
    expect(mine[0]).toContain(c.id);
    const dir = path.join(root, 'fetcher', mine[0]!);
    expect(fs.readdirSync(dir).sort()).toEqual(['gone.pdf', 'report.pdf']);
    expect(fs.statSync(path.join(dir, 'report.pdf')).ino).toBe(fs.statSync(app.fileOnDisk(id)).ino);
    expect(fs.readdirSync(path.join(root, ADMIN_USER)).length).toBeGreaterThan(1);
    expect(await syncExport(db, cfg)).toEqual({ linked: 0, removed: 0 });

    markDeleted(db, gone);
    await app.ctx.storage.delete(gone);
    await syncExport(db, cfg);
    expect(fs.readdirSync(dir)).toEqual(['report.pdf']);

    removeCaseMember(db, c.id, user.id);
    await syncExport(db, cfg);
    expect(fs.readdirSync(path.join(root, 'fetcher'))).toEqual([]);

    // Switched off, the tree empties but stays: the container has its root mounted.
    await syncExport(db, { ...cfg, rsyncExport: false });
    expect(fs.readdirSync(root)).toEqual([]);
    expect(fs.existsSync(app.fileOnDisk(id))).toBe(true);
  });
});
