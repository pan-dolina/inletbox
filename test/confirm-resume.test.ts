import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { findAdminByUsername, pendingTotpSecret } from '../src/services/auth.js';
import { totp } from '../src/totp.js';
import { ADMIN_PASS, ADMIN_USER, adminPost, boot, putFile, randomBytes, type AdminSession, type TestApp } from './helpers.js';

// A form sent after the confirmation ran out used to be dropped: the person confirmed, landed on
// the case page, and the link they had just filled in was never created.

let app: TestApp;
beforeAll(async () => { app = await boot(); });
afterAll(async () => { await app.close(); });

const expire = () => app.ctx.db.prepare('UPDATE sessions SET confirmed_until = ?').run(new Date(Date.now() - 1000).toISOString());
const get = (s: AdminSession, path: string) => fetch(`${app.base}${path}`, { redirect: 'manual', headers: { cookie: s.cookie } });

/** What the resume page would send: its form's action and fields, as the browser would post them. */
function resumeForm(page: string): { action: string; fields: URLSearchParams } {
  const form = /<form method="post" action="([^"]+)" data-resume>([\s\S]*?)<\/form>/.exec(page)!;
  const fields = new URLSearchParams();
  for (const m of form[2]!.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) fields.append(m[1]!, m[2]!.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>'));
  return { action: form[1]!.replace(/&amp;/g, '&'), fields };
}

describe('a form that ran into an expired confirmation', () => {
  it('is sent again after confirming, with everything that was typed', async () => {
    const s = await app.adminLogin();
    const c = app.mkCase();
    expire();
    const first = await adminPost(app, s, `/admin/cases/${c.id}/links`, { label: 'Kowalski & "syn" <ul>', max_files: '7', expires_at: '' });
    expect(first.status).toBe(303);
    const confirmUrl = first.headers.get('location')!;
    expect(confirmUrl).toBe(`/admin/confirm?next=${encodeURIComponent(`/admin/cases/${c.id}`)}`);
    expect(await (await get(s, confirmUrl)).text()).toContain('what you were doing continues by itself');
    expect(app.ctx.db.prepare('SELECT COUNT(*) AS n FROM links WHERE case_id = ?').get(c.id)).toEqual({ n: 0 });

    // This account has no second factor, so it confirms with its password.
    const ok = await adminPost(app, s, '/admin/confirm/password', { password: ADMIN_PASS, next: `/admin/cases/${c.id}` });
    expect(ok.status).toBe(303);
    expect(ok.headers.get('location')).toBe(`/admin/confirm/resume?next=${encodeURIComponent(`/admin/cases/${c.id}`)}`);

    const page = await (await get(s, ok.headers.get('location')!)).text();
    expect(page).toContain('/static/resume.js');
    const { action, fields } = resumeForm(page);
    expect(action).toBe(`/admin/cases/${c.id}/links`);
    expect(fields.get('label')).toBe('Kowalski & "syn" <ul>');
    expect(fields.get('_csrf')).toBe(s.csrf);

    const done = await fetch(`${app.base}${action}`, { method: 'POST', redirect: 'manual', headers: { cookie: s.cookie, 'content-type': 'application/x-www-form-urlencoded' }, body: fields });
    expect(done.status).toBe(200);
    expect(await done.text()).toContain('/u/');
    expect(app.ctx.db.prepare('SELECT label, max_files FROM links WHERE case_id = ?').get(c.id)).toEqual({ label: 'Kowalski & "syn" <ul>', max_files: 7 });

    // Taken once: a reload of the resume page sends nothing again.
    const again = await get(s, ok.headers.get('location')!);
    expect(again.status).toBe(303);
    expect(again.headers.get('location')).toBe(`/admin/cases/${c.id}`);
  });

  it('keeps repeated fields, such as the files ticked for a download key', async () => {
    const s = await app.adminLogin();
    const c = app.mkCase();
    const l = app.mkLink(c.id);
    const ids: string[] = [];
    for (const n of ['a', 'b', 'c']) ids.push(((await (await putFile(app, l.token, `${n}.bin`, randomBytes(10))).json()) as { id: string }).id);
    expire();
    const body = new URLSearchParams({ _csrf: s.csrf, days: '1' });
    body.append('files', ids[0]!);
    body.append('files', ids[2]!);
    await fetch(`${app.base}/admin/cases/${c.id}/download-keys`, { method: 'POST', redirect: 'manual', headers: { cookie: s.cookie, 'content-type': 'application/x-www-form-urlencoded' }, body });
    const ok = await adminPost(app, s, '/admin/confirm/password', { password: ADMIN_PASS, next: `/admin/cases/${c.id}` });
    const { fields } = resumeForm(await (await get(s, ok.headers.get('location')!)).text());
    expect(fields.getAll('files')).toEqual([ids[0], ids[2]]);
  });

  it('is not sent behind a later confirmation that was asked for something else', async () => {
    const s = await app.adminLogin();
    const c = app.mkCase();
    expire();
    await adminPost(app, s, `/admin/cases/${c.id}/links`, { label: 'abandoned' });
    // The person walks away, and later confirms for a download instead.
    const ok = await adminPost(app, s, '/admin/confirm/password', { password: ADMIN_PASS, next: '/admin/files/f_xxxxxxxxxxxxxxxx/download' });
    expect(ok.headers.get('location')).toBe('/admin/files/f_xxxxxxxxxxxxxxxx/download');
    expect((await get(s, `/admin/confirm/resume?next=${encodeURIComponent(`/admin/cases/${c.id}`)}`)).headers.get('location')).toBe(`/admin/cases/${c.id}`);
    expect(app.ctx.db.prepare('SELECT COUNT(*) AS n FROM links WHERE case_id = ?').get(c.id)).toEqual({ n: 0 });
  });

  it('belongs to the session that sent it', async () => {
    const s = await app.adminLogin();
    const other = await app.adminLogin();
    const c = app.mkCase();
    expire();
    await adminPost(app, s, `/admin/cases/${c.id}/links`, { label: 'mine' });
    const theirs = await adminPost(app, other, '/admin/confirm/password', { password: ADMIN_PASS, next: `/admin/cases/${c.id}` });
    expect(theirs.headers.get('location')).toBe(`/admin/cases/${c.id}`);
  });

  it('also comes back after a TOTP code', async () => {
    const s = await app.adminLogin();
    await adminPost(app, s, '/admin/security/totp/begin');
    const secret = pendingTotpSecret(app.ctx.db, findAdminByUsername(app.ctx.db, ADMIN_USER)!.id)!;
    expect((await adminPost(app, s, '/admin/security/totp/confirm', { code: totp(secret) })).status).toBeLessThan(400);
    const c = app.mkCase();
    expire();
    app.ctx.db.prepare('UPDATE admins SET totp_last_step = NULL').run();
    await adminPost(app, s, `/admin/cases/${c.id}/links`, { label: 'after totp' });
    const ok = await adminPost(app, s, '/admin/confirm/code', { code: totp(secret), next: `/admin/cases/${c.id}` });
    expect(ok.headers.get('location')).toBe(`/admin/confirm/resume?next=${encodeURIComponent(`/admin/cases/${c.id}`)}`);
    expect(resumeForm(await (await get(s, ok.headers.get('location')!)).text()).fields.get('label')).toBe('after totp');
  });
});
