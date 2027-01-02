import { afterEach, describe, expect, it, vi } from 'vitest';

import { authenticatorCode, testCaptcha, testUser } from '../../src/testing-entry';
import { meta, setup } from '../flows/setup';
import { twoFactorApp } from '../two-factor/setup';

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('testUser', () => {
  it('signs up through the real flow: the address normalized, unverified, no session left, a random password', async () => {
    const { auth, stores } = setup();
    const user = await testUser({ auth, email: '  Ada@Example.com ' });

    expect(user).toMatchObject({
      email: 'ada@example.com',
      totpSecret: null,
      recoveryCodes: null,
      user: { id: user.id, email: 'ada@example.com', emailVerified: false },
    });

    expect(user.password).toMatch(/^test-[A-Za-z0-9_-]{24}$/u);
    expect(await stores.sessions.listByUser(user.id)).toEqual([]);

    const login = await auth.login({ email: user.email, password: user.password, meta: meta() });

    expect(login).toMatchObject({ ok: true, value: { kind: 'session' } });

    const other = await testUser({ auth, email: 'bob@example.com' });

    expect(other.password).not.toBe(user.password);
  });

  it('verified: the address is verified through the link flow, and the sessions it made are gone', async () => {
    const { auth, stores } = setup();

    const user = await testUser({
      auth,
      email: 'ada@example.com',
      password: 'a long test password',
      verified: true,
    });

    expect(user.user.emailVerified).toBe(true);
    expect(user.password).toBe('a long test password');
    expect(await stores.sessions.listByUser(user.id)).toEqual([]);
  });

  it('twoFactor: enrolls a factor and returns the secret and the recovery codes; the current code still signs in', async () => {
    const t = twoFactorApp();

    const user = await testUser({
      auth: t.auth,
      email: 'ada@example.com',
      twoFactor: true,
      verified: true,
    });

    expect(user.totpSecret).toMatch(/^[A-Z2-7]{32}$/u);
    expect(user.recoveryCodes).toHaveLength(10);
    expect(user.user.emailVerified).toBe(true);
    expect(await t.stores.sessions.listByUser(user.id)).toEqual([]);

    const login = await t.auth.login({ email: user.email, password: user.password, meta: meta() });

    if (!login.ok || login.value.kind !== 'challenge') throw new Error('expected a challenge');

    expect(
      await t.auth.twoFactor.verifyChallenge({
        challenge: login.value.challenge,
        proof: { kind: 'totp', code: authenticatorCode(user.totpSecret ?? '', t.clock.now()) },
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });
  });

  it('twoFactor where the app requires a factor: the login enrolls it through its challenge', async () => {
    const t = twoFactorApp({ required: () => true });
    const user = await testUser({ auth: t.auth, email: 'ada@example.com', twoFactor: true });

    expect(user.totpSecret).toMatch(/^[A-Z2-7]{32}$/u);
    expect(user.recoveryCodes).toHaveLength(10);
    expect(await t.stores.sessions.listByUser(user.id)).toEqual([]);

    // Without twoFactor the sign-in the verification needs is a challenge it cannot pass.
    await expect(
      testUser({ auth: t.auth, email: 'bob@example.com', verified: true }),
    ).rejects.toThrow('testUser: the sign-in of bob@example.com asked for enroll');
  });

  it('passes the captcha token to sign-up and sign-in', async () => {
    const captcha = testCaptcha();
    const { auth } = setup({ captcha });

    await expect(testUser({ auth, email: 'ada@example.com' })).rejects.toThrow(
      'testUser: the sign-up was refused with captcha_failed (captcha_rejected)',
    );

    const user = await testUser({
      auth,
      email: 'ada@example.com',
      verified: true,
      captchaToken: captcha.token,
    });

    expect(user.user.emailVerified).toBe(true);

    expect(captcha.checks.map((check) => `${check.door}:${check.verdict}`)).toEqual([
      'register:reject',
      'register:pass',
      'login:pass',
    ]);
  });

  it('with autoLogin, verifies and enrolls on the session sign-up returned, and signs it out', async () => {
    const t = twoFactorApp({}, { registration: { revealExisting: true, autoLogin: true } });
    const login = vi.spyOn(t.auth, 'login');

    const user = await testUser({
      auth: t.auth,
      email: 'ada@example.com',
      verified: true,
      twoFactor: true,
    });

    expect(login).not.toHaveBeenCalled();
    expect(user.user.emailVerified).toBe(true);
    expect(user.totpSecret).not.toBeNull();
    expect(await t.stores.sessions.listByUser(user.id)).toEqual([]);
  });

  it('refuses an address that already has an account, one the auth does not accept, and twoFactor without the plugin', async () => {
    const { auth } = setup();

    await testUser({ auth, email: 'ada@example.com' });

    await expect(testUser({ auth, email: 'ADA@example.com' })).rejects.toThrow(
      'testUser: ada@example.com already has an account',
    );

    await expect(testUser({ auth, email: 'not an address' })).rejects.toThrow(
      'testUser: email is not an address the auth accepts',
    );

    await expect(testUser({ auth, email: 'bob@example.com', twoFactor: true })).rejects.toThrow(
      'testUser: twoFactor needs the two-factor plugin in the auth',
    );
  });

  it('throws the refusal of each step it takes', async () => {
    const t = twoFactorApp();

    await expect(
      testUser({ auth: t.auth, email: 'short@example.com', password: 'short' }),
    ).rejects.toThrow('testUser: the sign-up was refused with weak_password');

    const login = vi.spyOn(t.auth, 'login');

    login.mockResolvedValueOnce({ ok: false, code: 'rate_limited', reason: 'too_many' } as never);

    await expect(
      testUser({ auth: t.auth, email: 'a@example.com', verified: true }),
    ).rejects.toThrow('testUser: the sign-in was refused with rate_limited (too_many)');

    const verify = vi.spyOn(t.auth, 'verifyEmailLink');

    verify.mockResolvedValueOnce({ ok: false, code: 'invalid_token', reason: 'x' } as never);

    await expect(
      testUser({ auth: t.auth, email: 'b@example.com', verified: true }),
    ).rejects.toThrow('testUser: the email verification was refused with invalid_token (x)');

    verify.mockResolvedValueOnce({ ok: true, value: { session: null } } as never);

    await expect(
      testUser({ auth: t.auth, email: 'c@example.com', verified: true }),
    ).rejects.toThrow('testUser: the verification of c@example.com re-issued no session');

    const enroll = vi.spyOn(t.auth.twoFactor, 'enroll');

    enroll.mockResolvedValueOnce({ ok: false, code: 'rate_limited', reason: 'e' } as never);

    await expect(
      testUser({ auth: t.auth, email: 'd@example.com', twoFactor: true }),
    ).rejects.toThrow('testUser: the enrollment was refused with rate_limited (e)');

    const confirm = vi.spyOn(t.auth.twoFactor, 'confirmEnrollment');

    confirm.mockResolvedValueOnce({ ok: false, code: 'invalid_code', reason: 'c' } as never);

    await expect(
      testUser({ auth: t.auth, email: 'e@example.com', twoFactor: true }),
    ).rejects.toThrow('testUser: the enrollment confirmation was refused with invalid_code (c)');
  });

  it('throws the refusal of the enrollment challenge steps, where the app requires a factor', async () => {
    const t = twoFactorApp({ required: () => true });
    const enroll = vi.spyOn(t.auth.twoFactor, 'enroll');

    enroll.mockResolvedValueOnce({ ok: false, code: 'rate_limited', reason: 'e' } as never);

    await expect(
      testUser({ auth: t.auth, email: 'a@example.com', twoFactor: true }),
    ).rejects.toThrow('testUser: the enrollment was refused with rate_limited (e)');

    const verify = vi.spyOn(t.auth.twoFactor, 'verifyChallenge');

    verify.mockResolvedValueOnce({ ok: false, code: 'invalid_code', reason: 'v' } as never);

    await expect(
      testUser({ auth: t.auth, email: 'b@example.com', twoFactor: true }),
    ).rejects.toThrow('testUser: the enrollment challenge was refused with invalid_code (v)');

    verify.mockImplementationOnce(async (input) => {
      const passed = await t.auth.twoFactor.verifyChallenge(input);

      return passed.ok ? { ...passed, value: { ...passed.value, recoveryCodes: null } } : passed;
    });

    const user = await testUser({ auth: t.auth, email: 'c@example.com', twoFactor: true });

    expect(user.recoveryCodes).toEqual([]);
  });

  it('says so when sign-up made no account, or the account is gone before it returns', async () => {
    const { auth, stores } = setup();
    const register = vi.spyOn(auth, 'register');

    register.mockResolvedValueOnce({ ok: true, value: { session: null } });

    await expect(testUser({ auth, email: 'ada@example.com' })).rejects.toThrow(
      'testUser: the sign-up of ada@example.com made no account',
    );

    const findById = vi.spyOn(stores.users, 'findById');

    findById.mockResolvedValueOnce(null);

    await expect(testUser({ auth, email: 'bob@example.com' })).rejects.toThrow(
      'testUser: the account of bob@example.com is gone',
    );
  });
});
