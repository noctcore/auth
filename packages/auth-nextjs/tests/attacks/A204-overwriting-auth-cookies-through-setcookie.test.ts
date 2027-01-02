// A204: overwriting the session, device, two-factor device or CSRF cookie
// through setCookie, or injecting Set-Cookie attributes via name, path or value.
//
// `setCookie(spec)` lets a guarded Server Action or Route Handler write a
// core `CookieSpec` (such as an OAuth state cookie) with the core's exact
// attributes. As a guard rail against app mistakes, it refuses to write the
// cookies `setSession` and `signOut` own (the session, trusted-device,
// two-factor remembered-device, CSRF and pre-session cookies), so a caller
// cannot accidentally overwrite the session or CSRF cookie without running
// `setSession` or `signOut`'s atomic CSRF rebinding. It also refuses
// malformed cookie names, paths or values (such as
// `__Host-session=evil; Path=/; Secure; HttpOnly; SameSite=Lax; x`,
// `__Host-csrf=evil; x`, `/; Domain=evil.example`, or CR/LF and `;` in a
// value) that would otherwise smuggle a reserved cookie name or inject
// Set-Cookie attributes through `serializeCookie` or `ResponseCookies`.
//
// Stopped by: auth-nextjs src/writers.ts (`sessionWriter`'s `setCookie`
//   validates `spec.name` as a cookie-name token of letters, digits, `_` and
//   `-` only, checks it against the configured session cookie, core
//   `deviceCookieName`, two-factor `trustedDeviceCookieName`, CSRF cookie
//   and pre-session cookie, and rejects any `path` not starting with `/` or
//   containing `;` or control characters and any `value` containing `;` or
//   control characters, throwing `AuthConfigError` before calling
//   `scope.setCookie`).
// Learn: CSRF (/auth/learn/csrf/), Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { AuthConfigError, createAuth, type CookieSpec } from '@noctcore/auth';
import {
  manualClock,
  memoryStores,
  MemoryTwoFactorStore,
  plainHasher,
  recordingMailer,
} from '@noctcore/auth/testing';
import { twoFactor } from '@noctcore/auth/two-factor';
import { describe, expect, it } from 'vitest';
import { createNextAuth } from '../../src';
import { written } from '../next-request';
import { AUTH_SECRET, Browser, CSRF_SECRET, issue, ORIGIN, setup } from '../support';

function crafted(name: string, secure: boolean, path = '/', value = 'forged-value'): CookieSpec {
  return {
    name,
    value,
    attributes: { httpOnly: true, secure, sameSite: 'lax', path, maxAge: 600 },
  };
}

describe('A204: overwriting auth cookies or injecting Set-Cookie attributes through setCookie', () => {
  it.each([
    {
      label: 'secure (__Host-) cookies',
      cookie: { secure: true },
      reserved: [
        '__Host-session',
        '__Host-device',
        '__Host-two-factor-device',
        '__Host-csrf',
        '__Host-presession',
      ],
    },
    {
      label: 'plain-HTTP (unprefixed) cookies',
      cookie: { secure: false },
      reserved: ['session', 'device', 'two-factor-device', 'csrf', 'presession'],
    },
    {
      label: 'a custom session cookie name',
      cookie: { secure: true, name: 'app_session' },
      reserved: [
        '__Host-app_session',
        '__Host-device',
        '__Host-two-factor-device',
        '__Host-csrf',
        '__Host-presession',
      ],
    },
  ])(
    'refuses $label in both Server Actions and Route Handlers without writing any cookie',
    async ({ cookie, reserved }) => {
      const { auth, next } = setup({}, cookie);
      const issued = await issue(auth);
      const browser = new Browser();

      browser.hold(issued);
      await browser.fetch(next.route(() => new Response('page')));

      const beforeSession = browser.cookies.get(issued.cookie.name);
      const beforeCsrf = browser.cookie('csrf');

      for (const name of reserved) {
        for (const candidate of [name, ` ${name}`, `${name} `, ` ${name} `]) {
          const spec = crafted(candidate, cookie.secure);

          const action = next.action(async ({ setCookie }, _form: FormData) => {
            setCookie(spec);

            return 'written';
          });

          await expect(browser.act(action, [browser.form()] as const)).rejects.toThrow(
            AuthConfigError,
          );

          expect(written()).toEqual([]);

          const route = next.route((_request, { setCookie }) => {
            setCookie(spec);

            return new Response('written');
          });

          await expect(
            browser.fetch(route, 'POST', { 'x-csrf-token': browser.cookie('csrf') ?? '' }),
          ).rejects.toThrow(AuthConfigError);
        }
      }

      // The browser's existing session and CSRF cookies are untouched.
      expect(browser.cookies.get(issued.cookie.name)).toBe(beforeSession);
      expect(browser.cookie('csrf')).toBe(beforeCsrf);
    },
  );

  it('refuses Set-Cookie name, path and value injection payloads in both actions and routes', async () => {
    const { auth, next } = setup({}, { secure: true });
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const malicious: readonly CookieSpec[] = [
      // Smuggling a reserved cookie name via `=` and `;` in `spec.name`.
      crafted('__Host-session=evil; Path=/; Secure; HttpOnly; SameSite=Lax; x', true),
      crafted('__Host-csrf=evil; x', true),
      crafted('__Host-two-factor-device=evil; x', true),
      crafted('', true),
      crafted('oauth state', true),
      crafted('oauth,state', true),
      crafted('oauth(state', true),
      crafted('oauth"state', true),
      crafted('oauth\r\nSet-Cookie: __Host-session=evil', true),
      // Injecting Set-Cookie attributes or non-ASCII bytes via `attributes.path`.
      crafted('__Host-oauth-state', true, '/; Domain=evil.example'),
      crafted('__Host-oauth-state', true, '/\r\nSet-Cookie: __Host-session=evil'),
      crafted('__Host-oauth-state', true, '/\nSet-Cookie: __Host-session=evil'),
      crafted('__Host-oauth-state', true, '/\x00'),
      crafted('__Host-oauth-state', true, '/\x7f'),
      crafted('__Host-oauth-state', true, '/\u0080'),
      crafted('__Host-oauth-state', true, '/\u0100'),
      crafted('__Host-oauth-state', true, 'no-leading-slash'),
      // Injecting attributes via cast `sameSite` or non-integer `maxAge` at runtime.
      {
        name: '__Host-oauth-state',
        value: 'ok',
        attributes: {
          httpOnly: true,
          secure: true,
          sameSite: 'lax; Domain=evil.example' as unknown as 'lax',
          path: '/',
          maxAge: 600,
        },
      },
      {
        name: '__Host-oauth-state',
        value: 'ok',
        attributes: {
          httpOnly: true,
          secure: true,
          sameSite: 'lax',
          path: '/',
          maxAge: '600; Domain=evil.example' as unknown as number,
        },
      },
      {
        name: '__Host-oauth-state',
        value: 'ok',
        attributes: {
          httpOnly: true,
          secure: true,
          sameSite: 'lax',
          path: '/',
          maxAge: Number.POSITIVE_INFINITY,
        },
      },
      {
        name: '__Host-oauth-state',
        value: 'ok',
        attributes: {
          httpOnly: true,
          secure: true,
          sameSite: 'lax',
          path: '/',
          maxAge: 1.5,
        },
      },
      // Integers too large to serialize as digits (`1e+21` is no valid Max-Age).
      {
        name: '__Host-oauth-state',
        value: 'ok',
        attributes: {
          httpOnly: true,
          secure: true,
          sameSite: 'lax',
          path: '/',
          maxAge: 1e21,
        },
      },
      // Injecting attributes or headers via `spec.value`.
      crafted('__Host-oauth-state', true, '/', 'ok; Domain=evil.example'),
      crafted('__Host-oauth-state', true, '/', 'ok\r\nSet-Cookie: __Host-session=evil'),
      crafted('__Host-oauth-state', true, '/', 'ok\nSet-Cookie: __Host-session=evil'),
      crafted('__Host-oauth-state', true, '/', 'ok\x00'),
    ];

    for (const spec of malicious) {
      const action = next.action(async ({ setCookie }, _form: FormData) => {
        setCookie(spec);

        return 'written';
      });

      await expect(browser.act(action, [browser.form()] as const)).rejects.toThrow(AuthConfigError);
      expect(written()).toEqual([]);

      const route = next.route((_request, { setCookie }) => {
        setCookie(spec);

        return new Response('written');
      });

      await expect(
        browser.fetch(route, 'POST', { 'x-csrf-token': browser.cookie('csrf') ?? '' }),
      ).rejects.toThrow(AuthConfigError);
    }
  });

  it('refuses the two-factor plugin trustedDeviceCookieName and hand-made stand-ins without deviceCookieName', async () => {
    const clock = manualClock();
    const stores = memoryStores(clock);

    const auth = createAuth({
      allowTestHelpers: true,
      stores,
      clock,
      password: { hasher: plainHasher(), breachCheck: false },
      session: { cookie: { secure: true } },
      secret: AUTH_SECRET,
      urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
      mailer: recordingMailer(),
      plugins: [
        twoFactor({
          store: new MemoryTwoFactorStore(),
          cipher: {
            encrypt: async (bytes) => Buffer.from(bytes).toString('base64'),
            decrypt: async (text) => new Uint8Array(Buffer.from(text, 'base64')),
          },
          issuer: 'Test',
          trustedDevices: { ttl: '30d' },
        }),
      ],
    });

    const next = createNextAuth({
      auth,
      trustedHops: 0,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    });

    const browser = new Browser();

    await browser.fetch(next.route(() => new Response('page'), { session: 'optional' }));

    const writeTwoFactor = next.action(
      async ({ setCookie }, _form: FormData) => {
        setCookie(crafted(auth.twoFactor.trustedDeviceCookieName, true));

        return 'written';
      },
      { session: 'optional' },
    );

    await expect(browser.act(writeTwoFactor, [browser.form()] as const)).rejects.toThrow(
      AuthConfigError,
    );

    expect(written()).toEqual([]);

    // Stand-in core that omits deviceCookieName still refuses the default device cookie.
    const standIn = {
      cookieName: auth.cookieName,
      readSessionToken: auth.readSessionToken,
      readDeviceToken: auth.readDeviceToken,
      validateRequest: auth.validateRequest,
      requireFreshAuth: auth.requireFreshAuth,
      logout: auth.logout,
      context: auth.context,
    };

    const nextStandIn = createNextAuth({
      auth: standIn,
      trustedHops: 0,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    });

    const writeDevice = nextStandIn.action(
      async ({ setCookie }, _form: FormData) => {
        setCookie(crafted('__Host-device', true));

        return 'written';
      },
      { session: 'optional' },
    );

    await expect(browser.act(writeDevice, [browser.form()] as const)).rejects.toThrow(
      AuthConfigError,
    );

    // Refused as a reserved name, not because the writer failed to start.
    await expect(browser.act(writeDevice, [browser.form()] as const)).rejects.toThrow(
      'setCookie cannot write __Host-device:',
    );

    expect(written()).toEqual([]);
  });

  it('refuses a real IssuedSession cookie or deviceCookie passed to setCookie instead of setSession', async () => {
    const { auth, next } = setup({}, { secure: true });
    const first = await issue(auth, 'alice@example.com');
    const second = await issue(auth, 'bob@example.com');
    const browser = new Browser();

    browser.hold(first);
    await browser.fetch(next.route(() => new Response('page')));

    const swapSession = next.action(async ({ setCookie }, _form: FormData) => {
      setCookie(second.cookie);

      return 'swapped';
    });

    await expect(browser.act(swapSession, [browser.form()] as const)).rejects.toThrow(
      AuthConfigError,
    );

    expect(written()).toEqual([]);

    const swapDevice = next.action(async ({ setCookie }, _form: FormData) => {
      setCookie(second.deviceCookie);

      return 'swapped';
    });

    await expect(browser.act(swapDevice, [browser.form()] as const)).rejects.toThrow(
      AuthConfigError,
    );

    expect(written()).toEqual([]);
    expect(browser.cookies.get(first.cookie.name)).toBe(first.token);
  });
});
