import { afterEach, describe, expect, expectTypeOf, it, vi } from 'vitest';

import { parseCookieHeader } from '../../src/http/cookie';
import {
  csrfRequestAllowed,
  readCsrfCookies,
  resolveCsrfSettings,
} from '../../src/http/csrf-adapter';
import { authenticatorCode, testSession, testUser } from '../../src/testing-entry';
import { meta, setup } from '../flows/setup';
import { twoFactorApp } from '../two-factor/setup';

afterEach(() => {
  vi.unstubAllEnvs();
});

const CSRF = {
  secrets: ['csrf-secret-that-is-at-least-32-bytes!'],
  allowedOrigins: ['https://app.example'],
};

describe('testSession', () => {
  it('mints a session through the issue path: the store holds it, a request with the cookie validates, the audit has it', async () => {
    const { auth, audit } = setup();
    const user = await testUser({ auth, email: 'ada@example.com' });
    const signed = await testSession({ auth, userId: user.id });

    expect(signed.session.userId).toBe(user.id);
    expect(signed.csrfToken).toBeNull();
    expect(signed.enrollment).toBeNull();

    const cookies = parseCookieHeader(signed.cookieHeader);

    expect(cookies.get('__Host-session')).toBe(signed.token);
    expect(cookies.has('__Host-device')).toBe(true);

    const validated = await auth.validateRequest({ token: signed.token, meta: meta() });

    expect(validated).toMatchObject({ ok: true });

    expect(audit.events.filter((event) => event.type === 'session.created').at(-1)).toMatchObject({
      userId: user.id,
      data: { via: 'password' },
      meta: { userAgent: 'noctcore-auth-testing' },
    });

    // Its request address is in the documentation range, a new /64 each time.
    const other = await testSession({ auth, userId: user.id });

    expect(signed.session.ip).toMatch(/^2001:db8:[0-9a-f]{4}:[0-9a-f]{4}::1$/u);
    expect(other.session.ip).not.toBe(signed.session.ip);
  });

  it('takes the request it acts as, and a remembered session gets a persistent cookie', async () => {
    const { auth } = setup();
    const user = await testUser({ auth, email: 'ada@example.com' });

    const signed = await testSession({
      auth,
      userId: user.id,
      rememberMe: true,
      meta: { ip: '198.51.100.9', userAgent: 'e2e' },
    });

    expect(signed.session).toMatchObject({
      ip: '198.51.100.9',
      userAgent: 'e2e',
      rememberMe: true,
    });

    const session = signed.cookies[0];

    expect(session?.attributes.maxAge).toBeGreaterThan(0);

    const state = signed.storageState('http://localhost:3100');
    const [stored] = state.cookies;

    expect(state.origins).toEqual([]);

    expect(stored).toMatchObject({
      name: '__Host-session',
      value: signed.token,
      domain: 'localhost',
      path: '/',
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
    });

    expect(stored?.expires).toBeGreaterThan(Math.floor(Date.now() / 1000));

    // Playwright's `storageState` option, which takes no readonly list.
    interface PlaywrightStorageState {
      cookies: {
        name: string;
        value: string;
        domain: string;
        path: string;
        expires: number;
        httpOnly: boolean;
        secure: boolean;
        sameSite: 'Strict' | 'Lax' | 'None';
      }[];
      origins: { origin: string; localStorage: { name: string; value: string }[] }[];
    }

    expectTypeOf(state).toExtend<PlaywrightStorageState>();
  });

  it('a browser-session cookie expires with the browser in the storage state', async () => {
    const { auth } = setup();
    const user = await testUser({ auth, email: 'ada@example.com' });
    const signed = await testSession({ auth, userId: user.id, rememberMe: false });

    expect(signed.storageState('https://app.example').cookies[0]?.expires).toBe(-1);
  });

  it('starts from the attributes given; the hooks win on a key both set, and the schema checks the result', async () => {
    const parse = (value: unknown) => {
      const record = value as Record<string, unknown>;

      if (typeof record['tenant'] !== 'string') throw new Error('tenant is required');

      return record;
    };

    const { auth } = setup({
      session: { attributes: { parse } } as never,
      hooks: { sessionAttributes: () => ({ plan: 'hook' }) } as never,
    });

    const user = await testUser({ auth, email: 'ada@example.com' });

    const signed = await testSession({
      auth: auth as never,
      userId: user.id,
      attributes: { tenant: 't-1', plan: 'given' } as never,
    });

    expect(signed.session.attributes).toEqual({ tenant: 't-1', plan: 'hook' });

    await expect(
      testSession({ auth: auth as never, userId: user.id, attributes: { plan: 'x' } as never }),
    ).rejects.toThrow(
      'testSession: the sign-in was refused with invalid_credentials (invalid_session_attributes)',
    );
  });

  it('binds a CSRF token to the session, one the adapter check accepts', async () => {
    const { auth } = setup();
    const user = await testUser({ auth, email: 'ada@example.com' });
    const signed = await testSession({ auth, userId: user.id, csrf: CSRF });
    const csrf = resolveCsrfSettings(CSRF, true);

    expect(signed.csrfToken).toEqual(expect.any(String));

    expect(signed.cookies.map((cookie) => cookie.name)).toEqual([
      '__Host-session',
      '__Host-device',
      '__Host-csrf',
    ]);

    const request = {
      session: signed.session,
      cookies: readCsrfCookies(csrf, signed.cookieHeader),
      origin: 'https://app.example',
      secFetchSite: 'same-origin',
    };

    expect(csrfRequestAllowed(csrf, { ...request, headerToken: signed.csrfToken ?? '' })).toBe(
      true,
    );

    // Bound to this session: another session's request with the same token is refused.
    const other = await testSession({ auth, userId: user.id });

    expect(
      csrfRequestAllowed(csrf, {
        ...request,
        session: other.session,
        headerToken: signed.csrfToken ?? '',
      }),
    ).toBe(false);
  });

  it('refuses a user id nobody has and a secondFactor it does not know', async () => {
    const { auth } = setup();

    await expect(testSession({ auth, userId: 'nobody' })).rejects.toThrow(
      'testSession: no user has the id nobody',
    );

    await expect(
      testSession({ auth, userId: 'nobody', secondFactor: 'skipped' as never }),
    ).rejects.toThrow('testSession: secondFactor must be one of none, verified, pending');
  });

  it('throws the refusal for a disabled account, and mints nothing', async () => {
    const { auth, stores } = setup();
    const user = await testUser({ auth, email: 'ada@example.com' });

    await auth.accounts.disable({ userId: user.id, reason: 'fraud_hold' });

    await expect(testSession({ auth, userId: user.id })).rejects.toThrow(
      'testSession: the sign-in was refused with invalid_credentials (disabled_account)',
    );

    expect(await stores.sessions.listByUser(user.id)).toEqual([]);
  });

  it('is fenced by a revocation that lands after the issue read the epoch, and leaves no session', async () => {
    const { auth, stores } = setup();
    const user = await testUser({ auth, email: 'ada@example.com' });
    const create = stores.sessions.create.bind(stores.sessions);

    // A sign-out everywhere lands while the session is written.
    stores.sessions.create = async (...args) => {
      await stores.sessions.bumpEpoch(user.id);

      return create(...args);
    };

    await expect(testSession({ auth, userId: user.id })).rejects.toThrow(
      'testSession: the sign-in was refused with session_expired (epoch_fence)',
    );

    expect(await stores.sessions.listByUser(user.id)).toEqual([]);
  });

  it("'none' is a password sign-in: the two-factor plugin refuses it for a user with a confirmed factor", async () => {
    const t = twoFactorApp();
    const user = await testUser({ auth: t.auth, email: 'ada@example.com', twoFactor: true });

    await expect(testSession({ auth: t.auth, userId: user.id })).rejects.toThrow(
      /testSession: the sign-in was refused with /u,
    );
  });

  it("'verified' is the session a passed challenge issues, for a user with a confirmed factor only", async () => {
    const t = twoFactorApp();
    const user = await testUser({ auth: t.auth, email: 'ada@example.com', twoFactor: true });
    const plain = await testUser({ auth: t.auth, email: 'bob@example.com' });

    const signed = await testSession({ auth: t.auth, userId: user.id, secondFactor: 'verified' });

    expect(await t.auth.validateRequest({ token: signed.token, meta: meta() })).toMatchObject({
      ok: true,
    });

    await expect(
      testSession({ auth: t.auth, userId: plain.id, secondFactor: 'verified' }),
    ).rejects.toThrow("testSession: secondFactor 'verified' needs a user with a confirmed factor");

    const { auth } = setup();
    const noPlugin = await testUser({ auth, email: 'cy@example.com' });

    await expect(
      testSession({ auth, userId: noPlugin.id, secondFactor: 'verified' }),
    ).rejects.toThrow("secondFactor 'verified' needs a user with a confirmed factor");
  });

  it("'pending' signs in and starts an enrollment the test confirms with a code", async () => {
    const t = twoFactorApp();
    const user = await testUser({ auth: t.auth, email: 'ada@example.com' });
    const signed = await testSession({ auth: t.auth, userId: user.id, secondFactor: 'pending' });

    expect(signed.enrollment?.uri).toMatch(/^otpauth:\/\/totp\//u);

    const confirmed = await t.auth.twoFactor.confirmEnrollment({
      session: signed.session as never,
      code: authenticatorCode(signed.enrollment?.secret ?? '', t.clock.now()),
      meta: meta(),
    });

    expect(confirmed).toMatchObject({ ok: true });

    const { auth } = setup();
    const noPlugin = await testUser({ auth, email: 'cy@example.com' });

    await expect(
      testSession({ auth, userId: noPlugin.id, secondFactor: 'pending' }),
    ).rejects.toThrow(
      "testSession: secondFactor 'pending' needs the two-factor plugin in the auth",
    );
  });

  it("'pending' throws the enrollment's refusal", async () => {
    const t = twoFactorApp();
    const user = await testUser({ auth: t.auth, email: 'ada@example.com' });
    const enroll = vi.spyOn(t.auth.twoFactor, 'enroll');

    enroll.mockResolvedValueOnce({ ok: false, code: 'rate_limited', reason: 'too_many' } as never);

    await expect(
      testSession({ auth: t.auth, userId: user.id, secondFactor: 'pending' }),
    ).rejects.toThrow('testSession: the enrollment was refused with rate_limited (too_many)');
  });

  it('reads only a two-factor plugin that has the three flows', async () => {
    const { auth } = setup();
    const user = await testUser({ auth, email: 'ada@example.com' });

    for (const twoFactor of [null, 'x', { enroll: () => null }]) {
      const shaped = Object.assign(Object.create(auth) as typeof auth, { twoFactor });

      Object.defineProperties(shaped, Object.getOwnPropertyDescriptors(auth));
      Object.defineProperty(shaped, 'twoFactor', { value: twoFactor });

      await expect(
        testSession({ auth: shaped, userId: user.id, secondFactor: 'pending' }),
      ).rejects.toThrow("secondFactor 'pending' needs the two-factor plugin");
    }
  });
});

describe('authenticatorCode', () => {
  it('reads the secret in any case and with spaces, as an authenticator app takes it', () => {
    const secret = 'JBSWY3DPEHPK3PXP';
    const at = Date.UTC(2026, 0, 1);

    expect(authenticatorCode(secret, at)).toMatch(/^\d{6}$/u);
    expect(authenticatorCode('jbsw y3dp ehpk 3pxp', at)).toBe(authenticatorCode(secret, at));
    expect(authenticatorCode(secret)).toBe(authenticatorCode(secret, Date.now()));
  });

  it('refuses to run under NODE_ENV production', () => {
    vi.stubEnv('NODE_ENV', 'production');

    expect(() => authenticatorCode('JBSWY3DPEHPK3PXP')).toThrow(
      /authenticatorCode refused to run/u,
    );
  });
});
