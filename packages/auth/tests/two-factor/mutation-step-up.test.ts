// verifyProof: the reasons and audit rows of its refusals, and that guesses for users
// without a factor are counted per user, not on one shared key.
import { describe, expect, it } from 'vitest';

import { meta, twoFactorApp } from './setup';

const wrong = { kind: 'totp', code: '000000' } as const;

describe('verifyProof refusals', () => {
  it('names the action when a guarded user sends no proof', async () => {
    const t = twoFactorApp();
    const { userId } = await t.enrolled();

    expect(
      await t.auth.twoFactor.verifyProof({ userId, action: 'invite', meta: meta() }),
    ).toMatchObject({
      ok: false,
      code: 'second_factor_required',
      reason: 'invite_second_factor_missing',
    });
  });

  it('writes a two_factor.failed audit row for a wrong code', async () => {
    const t = twoFactorApp();
    const { userId } = await t.enrolled();

    await t.auth.twoFactor.verifyProof({ userId, proof: wrong, action: 'invite', meta: meta() });

    expect(t.audit.types()).toContain('two_factor.failed');
  });

  it('counts guesses for users without a factor per user', async () => {
    const t = twoFactorApp({
      attempts: { limit: 2, window: '15m' },
      perIp: { limit: 1000, window: '1m' },
    });

    const first = (await t.signedIn('first@example.com')).session.userId;
    const second = (await t.signedIn('second@example.com')).session.userId;

    const guess = (userId: string) =>
      t.auth.twoFactor.verifyProof({ userId, proof: wrong, action: 'invite', meta: meta() });

    for (let i = 0; i < 4; i++) await guess(first);

    expect(await guess(second)).toMatchObject({
      ok: false,
      reason: 'invite_second_factor_no_factor',
    });
  });
});
