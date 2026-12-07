// A404: approving a device code without a signed-in session.
//
// The approval is what turns a code into a credential. An approval route
// that trusted a session object from the request, a revoked or expired
// session, or one that only claims a user id, would let anyone approve a
// login into any account. A stolen session that is still live but not fresh
// must not be enough either.
//
// Stopped by: plugins/device-code/runtime.ts (`liveSession` reads the session
//   from the store and needs it live and the same user's, before the
//   throttle and the code), plugins/device-code/approve.ts (fresh
//   authentication on that live copy, then the second factor; with the
//   api-key credential, `authorizeCreation` does the same).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import type { StoredSession } from '../../src';
import { deviceApp, meta } from '../device-code/setup';

type Session = StoredSession<Record<string, never>>;

describe('A404: approving without a signed-in session', () => {
  for (const credential of ['api-key', 'session'] as const)
    it(`refuses a hand-built, revoked, expired or relabelled session (${credential})`, async () => {
      const t = deviceApp({ credential });
      const owner = await t.user();
      const victim = await t.user();
      const { deviceCode, userCode } = await t.start();

      const forged = { ...owner.session, id: 'forged-session-id' } as Session;
      const relabelled = { ...owner.session, userId: victim.userId } as Session;

      for (const session of [forged, relabelled, null, undefined, {} as Session])
        expect(await t.approve({ session: session as Session }, userCode)).toMatchObject({
          ok: false,
          code: 'session_expired',
        });

      await t.auth.logout({ token: owner.token, meta: meta() });
      expect(await t.approve(owner, userCode)).toMatchObject({ code: 'session_expired' });

      const later = await t.user();

      t.clock.advance(31 * 86_400_000);
      expect(await t.approve(later, userCode)).toMatchObject({ code: 'session_expired' });

      expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'expired_token' });
    });

  it('spends no guesses for a caller without a session', async () => {
    const t = deviceApp({ plugin: { approvalsPerIp: { limit: 1, window: '15m' } } });
    const owner = await t.user();
    const { userCode } = await t.start();
    const forged = { ...owner.session, id: 'forged' } as Session;

    for (let i = 0; i < 5; i++) await t.approve({ session: forged }, userCode);

    expect(await t.approve(owner, userCode)).toMatchObject({ ok: true });
  });

  it('refuses a live session whose authentication is not fresh', async () => {
    for (const credential of ['api-key', 'session'] as const) {
      const t = deviceApp({ credential });
      const stolen = await t.user();

      t.clock.advance(11 * 60_000);

      const { deviceCode, userCode } = await t.start();

      expect(await t.approve(stolen, userCode)).toMatchObject({ code: 'fresh_auth_required' });
      expect(await t.poll(deviceCode)).toMatchObject({ error: 'authorization_pending' });
    }
  });
});
