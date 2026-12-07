// A174: a device login outliving the owner taking the account back.
//
// A thief in a fresh session approves a login for their own CLI. The owner
// notices and resets the password, reverts the email change or signs out
// everywhere. If the approval still paid out at the next poll, or the
// credential it produced survived, the recovery would leave the thief a
// way in.
//
// Stopped by: plugins/device-code/poll.ts (the credential is minted only if
//   the approving session is still live: a session re-issued from it, fenced
//   by its epoch, or a key from a grant `createFromGrant` refuses once that
//   session ended), the core's `revokeAllSessions` (a session handed to a
//   CLI is a session like any other), plugins/api-keys/index.ts (keys made
//   through a device login are revoked by `revokeWithSessions`, whose
//   defaults cover a reset, an email revert and a raced provider link).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { deviceApp, meta } from '../device-code/setup';

const REASONS = ['password-reset', 'email-reverted', 'revoke-all', 'password-change'] as const;

describe('A174: a device login outliving the owner taking the account back', () => {
  for (const credential of ['api-key', 'session'] as const)
    it(`mints nothing once the approving session ended (${credential})`, async () => {
      for (const reason of [...REASONS, 'logout'] as const) {
        const t = deviceApp({ credential });
        const thief = await t.user();
        const { deviceCode, userCode } = await t.start();

        await t.approve(thief, userCode);

        if (reason === 'logout') await t.auth.logout({ token: thief.token, meta: meta() });
        else await t.auth.context.revokeAllSessions(thief.userId, reason);

        expect(await t.poll(deviceCode)).toMatchObject({ ok: false, error: 'access_denied' });
        expect(await t.keyStore.listByUser(thief.userId)).toEqual([]);
        expect(await t.auth.sessions.list(thief.session)).toEqual([]);
      }
    });

  it('ends a session handed to a CLI with every securing revocation', async () => {
    for (const reason of REASONS) {
      const t = deviceApp({ credential: 'session' });
      const thief = await t.user();
      const { deviceCode, userCode } = await t.start();

      await t.approve(thief, userCode);

      const polled = await t.poll(deviceCode);

      if (!polled.ok) throw new Error(polled.reason);

      expect(await t.sessionOf(polled.value.token)).not.toBeNull();

      await t.auth.context.revokeAllSessions(thief.userId, reason);
      expect(await t.sessionOf(polled.value.token)).toBeNull();
    }
  });

  it('revokes a key handed to a CLI with the reasons revokeWithSessions lists', async () => {
    for (const reason of REASONS) {
      const t = deviceApp();
      const thief = await t.user();
      const { deviceCode, userCode } = await t.start();

      await t.approve(thief, userCode);

      const polled = await t.poll(deviceCode);

      if (!polled.ok) throw new Error(polled.reason);

      await t.auth.context.revokeAllSessions(thief.userId, reason);

      const kept = await t.keyStore.listByUser(thief.userId);

      // The API keys defaults: a reset and an email revert end keys; a
      // password change and sign out everywhere keep them unless listed.
      expect(kept).toHaveLength(reason === 'password-reset' || reason === 'email-reverted' ? 0 : 1);
    }
  });
});
