// Challenge corners: no remember-me unless asked, and no "imported code spent" report
// for a challenge passed by a trusted device or by enrolling.
import { describe, expect, it } from 'vitest';

import { EMAIL, meta, PASSWORD, twoFactorApp } from './setup';

describe('startChallenge', () => {
  it('mints a session without remember-me when the app did not ask for it', async () => {
    const t = twoFactorApp();
    const { secret, userId } = await t.enrolled();

    const started = await t.auth.twoFactor.challenge({ userId, meta: meta() });

    if (!started.ok || started.value === null) throw new Error('expected a challenge');

    const done = await t.auth.twoFactor.verifyChallenge({
      challenge: started.value.challenge,
      proof: { kind: 'totp', code: t.codeFor(secret) },
      meta: meta(),
    });

    if (!done.ok) throw new Error(done.reason);

    expect(done.value.session.session.rememberMe).toBe(false);
  });
});

describe('a passed challenge that spent no imported code', () => {
  it('reports no spent recovery code after a trusted device or after enrolling', async () => {
    const t = twoFactorApp({
      required: ({ user }) => user.email === 'new@example.com',
      importedRecoveryCodes: { hash: () => null },
    });

    const { secret } = await t.enrolled();
    const first = await t.challenged();

    const remembered = await t.auth.twoFactor.verifyChallenge({
      challenge: first.challenge,
      proof: { kind: 'totp', code: t.codeFor(secret) },
      rememberDevice: true,
      meta: meta(),
    });

    if (!remembered.ok) throw new Error(remembered.reason);

    const second = await t.challenged();

    const skipped = await t.auth.twoFactor.verifyChallenge({
      challenge: second.challenge,
      proof: { kind: 'trusted-device', token: remembered.value.trustedDevice?.token },
      meta: meta(),
    });

    expect(skipped.ok).toBe(true);
    expect(skipped.ok && skipped.value.recoveryCodes).toBeNull();

    await t.auth.register({ email: 'new@example.com', password: PASSWORD, meta: meta() });

    const enrolling = await t.challenged('new@example.com');
    const started = await t.auth.twoFactor.enroll({ challenge: enrolling.challenge, meta: meta() });

    if (!started.ok) throw new Error(started.reason);

    const done = await t.auth.twoFactor.verifyChallenge({
      challenge: enrolling.challenge,
      proof: { kind: 'totp', code: t.codeFor(started.value.secret) },
      meta: meta(),
    });

    expect(done.ok).toBe(true);

    await Promise.resolve();

    expect(t.audit.types()).not.toContain('two_factor.recovery_code_used');
    expect(t.mailer.last('recovery-code-used')).toBeUndefined();
  });
});

describe('factor lockout escalation', () => {
  it('does not escalate again on attempts made while the factor is already locked', async () => {
    const t = twoFactorApp(
      { attempts: { limit: 1, window: '15m' } },
      { throttle: { lockout: { permanent: { afterLocks: 1 } } } },
    );

    const { userId } = await t.enrolled();

    const first = await t.challenged();

    // First wrong code uses the single attempt; second locks the factor (escalation 1).
    await t.auth.twoFactor.verifyChallenge({
      challenge: first.challenge,
      proof: { kind: 'totp', code: '000000' },
      meta: meta(),
    });

    await t.auth.twoFactor.verifyChallenge({
      challenge: first.challenge,
      proof: { kind: 'totp', code: '000000' },
      meta: meta(),
    });

    // Already locked: retrying again must not count as a second lock toward permanent lockout.
    await t.auth.twoFactor.verifyChallenge({
      challenge: first.challenge,
      proof: { kind: 'totp', code: '000000' },
      meta: meta(),
    });

    expect(await t.auth.context.throttle.isPermanentlyLocked(userId)).toBe(false);
  });
});

void EMAIL;
