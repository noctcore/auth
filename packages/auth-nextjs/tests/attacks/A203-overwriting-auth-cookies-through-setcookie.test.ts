// A203: overwriting the session, device or CSRF cookie through setCookie.
//
// `setCookie(spec)` lets a guarded Server Action or Route Handler write a
// core `CookieSpec` (such as an OAuth state cookie) with the core's exact
// attributes. If it accepted any cookie name, a caller could write the
// session cookie directly (skipping `setSession`'s atomic CSRF rebinding or
// `signOut`'s logout and fresh pre-session), plant or clear the trusted
// device cookie, or forge and fixate the double-submit CSRF or pre-session
// cookies, breaking the one-write invariant.
//
// Stopped by: auth-nextjs src/writers.ts (`sessionWriter`'s `setCookie`
//   checks `spec.name.trim()` against the four adapter-managed auth cookie
//   names: the configured session cookie, the trusted-device cookie, the
//   CSRF cookie and the pre-session cookie, throwing `AuthConfigError`
//   before calling `scope.setCookie`).
// Learn: CSRF (/auth/learn/csrf/), Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { AuthConfigError, type CookieSpec } from '@noctcore/auth';
import { describe, expect, it } from 'vitest';
import { written } from '../next-request';
import { Browser, issue, setup } from '../support';

function crafted(name: string, secure: boolean): CookieSpec {
  return {
    name,
    value: 'forged-value',
    attributes: { httpOnly: true, secure, sameSite: 'lax', path: '/', maxAge: 600 },
  };
}

describe('A203: overwriting auth cookies through setCookie', () => {
  it.each([
    {
      label: 'secure (__Host-) cookies',
      cookie: { secure: true },
      reserved: ['__Host-session', '__Host-device', '__Host-csrf', '__Host-presession'],
    },
    {
      label: 'plain-HTTP (unprefixed) cookies',
      cookie: { secure: false },
      reserved: ['session', 'device', 'csrf', 'presession'],
    },
    {
      label: 'a custom session cookie name',
      cookie: { secure: true, name: 'app_session' },
      reserved: ['__Host-app_session', '__Host-device', '__Host-csrf', '__Host-presession'],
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
