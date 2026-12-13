// The `__Host-` cookies as a browser gets them from Next.js: what an action
// passes to `cookies().set`, serialized by Next's own `ResponseCookies` (the
// object a Server Action's `cookies()` writes to), with secure cookies on.
// The prefix only holds with `Secure`, `Path=/` and no `Domain`; a browser
// drops a `__Host-` cookie that lacks any of them.
import type { CookieSpec } from '@noctcore/auth';
import { describe, expect, it } from 'vitest';
import { writtenByNext } from './next-request';
import { Browser, EMAIL, META, PASSWORD, setup } from './support';

/** A `Set-Cookie` line's name and its attributes, lower-cased, without values. */
function parse(line: string): { name: string; attributes: Map<string, string> } {
  const [pair = '', ...rest] = line.split(';');
  const attributes = new Map<string, string>();

  for (const part of rest) {
    const [key = '', ...value] = part.trim().split('=');

    attributes.set(key.toLowerCase(), value.join('=').toLowerCase());
  }

  return { name: pair.slice(0, pair.indexOf('=')), attributes };
}

/** Asserts every line is a valid `__Host-` cookie, and returns them by name. */
function hostCookies(lines: readonly string[]): Map<string, Map<string, string>> {
  const byName = new Map<string, Map<string, string>>();

  for (const line of lines) {
    const { name, attributes } = parse(line);

    expect(name, line).toMatch(/^__Host-/u);
    expect(attributes.has('secure'), line).toBe(true);
    expect(attributes.get('path'), line).toBe('/');
    expect(attributes.has('domain'), line).toBe(false);
    expect(attributes.get('samesite'), line).toBe('lax');
    byName.set(name, attributes);
  }

  return byName;
}

describe('secure cookies through the Next.js serializer', () => {
  it('writes the session, device and CSRF cookies of a sign-in as valid __Host- cookies', async () => {
    const { auth, next } = setup({}, { secure: true });

    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const visitor = new Browser();

    await visitor.fetch(next.route(() => new Response('page'), { session: 'optional' }));

    const login = next.action(
      async (ctx, _form: FormData) => {
        const result = await auth.login({ email: EMAIL, password: PASSWORD, meta: ctx.meta });

        if (!result.ok || result.value.kind !== 'session') throw new Error('sign-in failed');

        return ctx.setSession(result.value.session);
      },
      { session: 'optional' },
    );

    await visitor.act(login, [visitor.form()] as const);

    const cookies = hostCookies(writtenByNext());

    expect([...cookies.keys()].sort()).toEqual(['__Host-csrf', '__Host-device', '__Host-session']);
    expect(cookies.get('__Host-session')?.has('httponly')).toBe(true);
    expect(cookies.get('__Host-device')?.has('httponly')).toBe(true);
    expect(Number(cookies.get('__Host-device')?.get('max-age'))).toBeGreaterThan(0);
    // The page reads the CSRF token to echo it, so this one is not HttpOnly.
    expect(cookies.get('__Host-csrf')?.has('httponly')).toBe(false);

    // Signing out clears the session and starts a pre-session, still __Host-.
    await visitor.act(
      next.action(async (ctx, _form: FormData) => ctx.signOut()),
      [visitor.form()] as const,
    );

    const after = hostCookies(writtenByNext());

    expect(after.get('__Host-session')?.get('max-age')).toBe('0');
    expect(after.get('__Host-presession')?.has('httponly')).toBe(true);
    expect(after.has('__Host-csrf')).toBe(true);
  });

  it('hands out the pre-session and CSRF cookies from a route as valid __Host- cookies', async () => {
    const { next } = setup({}, { secure: true });

    const response = await new Browser().fetch(
      next.route(() => new Response('page'), { session: 'optional' }),
    );

    const cookies = hostCookies(response.headers.getSetCookie());

    expect([...cookies.keys()].sort()).toEqual(['__Host-csrf', '__Host-presession']);
  });

  it('writes every CookieSpec field through setCookie as the core specified', async () => {
    const { next } = setup({}, { secure: true });

    const specs: readonly CookieSpec[] = [
      // OAuth state cookie: __Host-, HttpOnly, Secure, SameSite=Lax, Path=/, Max-Age=600.
      {
        name: '__Host-oauth-state',
        value: 'state.verifier.nonce',
        attributes: { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 600 },
      },
      // __Secure- prefix with custom path: accepted with all attributes intact.
      {
        name: '__Secure-oauth-state',
        value: 'secure.verifier.nonce',
        attributes: {
          httpOnly: true,
          secure: true,
          sameSite: 'lax',
          path: '/auth',
          maxAge: 300,
        },
      },
      // Clearing a cookie: Max-Age=0.
      {
        name: '__Host-oauth-clear',
        value: '',
        attributes: { httpOnly: true, secure: true, sameSite: 'strict', path: '/', maxAge: 0 },
      },
      // Browser-session cookie: no maxAge, so neither Max-Age nor Expires is emitted.
      {
        name: '__Host-browser-only',
        value: 'ephemeral',
        attributes: { httpOnly: false, secure: true, sameSite: 'none', path: '/' },
      },
      // Unprefixed non-secure cookie with a narrower path.
      {
        name: 'oauth-state',
        value: 'dev-token',
        attributes: {
          httpOnly: true,
          secure: false,
          sameSite: 'lax',
          path: '/auth/callback',
          maxAge: 120,
        },
      },
    ];

    const writeAll = next.action(
      async ({ setCookie }, _form: FormData) => {
        for (const spec of specs) setCookie(spec);

        return { ok: true as const };
      },
      { session: 'optional' },
    );

    const visitor = new Browser();

    await visitor.fetch(next.route(() => new Response('page'), { session: 'optional' }));
    await visitor.act(writeAll, [visitor.form()] as const);

    const lines = writtenByNext();
    const byName = new Map(lines.map((line) => [parse(line).name, { line, ...parse(line) }]));

    expect([...byName.keys()].sort()).toEqual([
      '__Host-browser-only',
      '__Host-oauth-clear',
      '__Host-oauth-state',
      '__Secure-oauth-state',
      'oauth-state',
    ]);

    const state = byName.get('__Host-oauth-state');

    expect(state?.line).toContain('__Host-oauth-state=state.verifier.nonce');
    expect(state?.attributes.has('httponly')).toBe(true);
    expect(state?.attributes.has('secure')).toBe(true);
    expect(state?.attributes.get('samesite')).toBe('lax');
    expect(state?.attributes.get('path')).toBe('/');
    expect(state?.attributes.get('max-age')).toBe('600');
    expect(state?.attributes.has('domain')).toBe(false);

    const securePrefixed = byName.get('__Secure-oauth-state');

    expect(securePrefixed?.line).toContain('__Secure-oauth-state=secure.verifier.nonce');
    expect(securePrefixed?.attributes.has('httponly')).toBe(true);
    expect(securePrefixed?.attributes.has('secure')).toBe(true);
    expect(securePrefixed?.attributes.get('samesite')).toBe('lax');
    expect(securePrefixed?.attributes.get('path')).toBe('/auth');
    expect(securePrefixed?.attributes.get('max-age')).toBe('300');
    expect(securePrefixed?.attributes.has('domain')).toBe(false);

    const cleared = byName.get('__Host-oauth-clear');

    expect(cleared?.attributes.has('httponly')).toBe(true);
    expect(cleared?.attributes.has('secure')).toBe(true);
    expect(cleared?.attributes.get('samesite')).toBe('strict');
    expect(cleared?.attributes.get('path')).toBe('/');
    expect(cleared?.attributes.get('max-age')).toBe('0');
    expect(cleared?.attributes.has('domain')).toBe(false);

    const ephemeral = byName.get('__Host-browser-only');

    expect(ephemeral?.line).toContain('__Host-browser-only=ephemeral');
    expect(ephemeral?.attributes.has('httponly')).toBe(false);
    expect(ephemeral?.attributes.has('secure')).toBe(true);
    expect(ephemeral?.attributes.get('samesite')).toBe('none');
    expect(ephemeral?.attributes.get('path')).toBe('/');
    expect(ephemeral?.attributes.has('max-age')).toBe(false);
    expect(ephemeral?.attributes.has('expires')).toBe(false);
    expect(ephemeral?.attributes.has('domain')).toBe(false);

    const dev = byName.get('oauth-state');

    expect(dev?.line).toContain('oauth-state=dev-token');
    expect(dev?.attributes.has('httponly')).toBe(true);
    expect(dev?.attributes.has('secure')).toBe(false);
    expect(dev?.attributes.get('samesite')).toBe('lax');
    expect(dev?.attributes.get('path')).toBe('/auth/callback');
    expect(dev?.attributes.get('max-age')).toBe('120');
    expect(dev?.attributes.has('domain')).toBe(false);
  });
});
