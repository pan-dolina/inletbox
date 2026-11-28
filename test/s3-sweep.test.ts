import { Readable } from 'node:stream';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { boot, USE_S3, type TestApp } from './helpers.js';

// Regression test for the 2026-11 external review (Astra Cyber, v0.7.6): F3. The S3 orphan
// sweep must leave a shared bucket's other objects alone, exactly like the local backend.
describe.skipIf(!USE_S3)('S3 orphan sweep', () => {
  let app: TestApp;
  beforeAll(async () => { app = await boot(); });
  afterAll(async () => { await app.close(); });

  const put = (key: string, body: string) => app.ctx.storage.put(key, Readable.from([Buffer.from(body)]), { maxBytes: 1024 });

  it('removes only its own unreferenced keys', async () => {
    const live = 'f_aaaaaaaaaaaaaaaa';
    const dead = 'f_bbbbbbbbbbbbbbbb';
    await put(live, 'keep me');
    await put(dead, 'sweep me');
    await put('otherapp_report', 'not ours');
    await put('f_short', 'not ours either');

    // A negative age puts the cutoff in the future: everything counts as old enough.
    const { removed } = await app.ctx.storage.cleanupOrphans({ olderThanMs: -60_000, isLive: (key) => key === live });
    expect(removed).toBe(1);
    expect(await app.ctx.storage.stat(live)).not.toBeNull();
    expect(await app.ctx.storage.stat(dead)).toBeNull();
    expect(await app.ctx.storage.stat('otherapp_report')).not.toBeNull();
    expect(await app.ctx.storage.stat('f_short')).not.toBeNull();
    for (const key of [live, 'otherapp_report', 'f_short']) await app.ctx.storage.delete(key);
  });
});
