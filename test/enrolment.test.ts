import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  beginTotpEnrolment, confirmTotpEnrolment, createSession, findAdminByUsername, forceDisableTotp, getSession, pendingTotpSecret,
} from '../src/services/auth.js';
import { totp } from '../src/totp.js';
import { ADMIN_USER, adminPost, boot, type TestApp } from './helpers.js';

// Regression tests for the 2026-11 external review (Astra Cyber, v0.7.6): F1 and F2.
let app: TestApp;
beforeAll(async () => { app = await boot(); });
afterAll(async () => { await app.close(); });

const spaced = (secret: string) => secret.replace(/(.{4})/g, '$1 ').trim();

describe('TOTP enrolment and a stolen session cookie', () => {
  it('shows the pending secret only in the answer to the request that created it', async () => {
    const s = await app.adminLogin();
    const begin = await adminPost(app, s, '/admin/security/totp/begin');
    expect(begin.status).toBe(200);
    const secret = pendingTotpSecret(app.ctx.db, findAdminByUsername(app.ctx.db, ADMIN_USER)!.id)!;
    expect(await begin.text()).toContain(spaced(secret));

    // A later page view (the owner's or a cookie thief's) never sees it again.
    const page = await (await fetch(`${app.base}/admin/security`, { headers: { cookie: s.cookie } })).text();
    expect(page).not.toContain(spaced(secret));
    expect(page).not.toContain(secret);

    // A wrong code keeps it on screen so the owner can retry.
    const wrong = await adminPost(app, s, '/admin/security/totp/confirm', { code: '000000' });
    expect(wrong.status).toBe(400);
    expect(await wrong.text()).toContain(spaced(secret));
  });

  it('refuses to finish enrolment once the confirmation window has passed', async () => {
    const s = await app.adminLogin();
    await adminPost(app, s, '/admin/security/totp/begin');
    const admin = findAdminByUsername(app.ctx.db, ADMIN_USER)!;
    const secret = pendingTotpSecret(app.ctx.db, admin.id)!;
    app.ctx.db.prepare('UPDATE sessions SET confirmed_until = ?').run(new Date(Date.now() - 1000).toISOString());

    const late = await adminPost(app, s, '/admin/security/totp/confirm', { code: totp(secret) });
    expect(late.status).toBe(303);
    expect(late.headers.get('location')).toBe('/admin/confirm?next=%2Fadmin%2Fsecurity');
    expect(findAdminByUsername(app.ctx.db, ADMIN_USER)!.totp_enabled).toBe(false);
  });

  it('verifies only the enrolling session, never a pending one of the same account', () => {
    const admin = findAdminByUsername(app.ctx.db, ADMIN_USER)!;
    // Both sessions start pending, as they would for an account that already has a passkey.
    const enrolling = createSession(app.ctx.db, { ...admin, passkeys: 1 }, 3600_000);
    const pending = createSession(app.ctx.db, { ...admin, passkeys: 1 }, 3600_000);
    const { secret } = beginTotpEnrolment(app.ctx.db, admin.id);
    expect(confirmTotpEnrolment(app.ctx.db, admin.id, enrolling.sessionId, totp(secret))).not.toBeNull();

    expect(getSession(app.ctx.db, enrolling.sessionId)!.totpVerified).toBe(true);
    expect(getSession(app.ctx.db, pending.sessionId)!.totpVerified).toBe(false);
    forceDisableTotp(app.ctx.db, admin.id);
  });
});
