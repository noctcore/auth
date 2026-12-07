// The `__Host-` cookies as a browser gets them from Next.js: what an action
// passes to `cookies().set`, serialized by Next's own `ResponseCookies` (the
// object a Server Action's `cookies()` writes to), with secure cookies on.
// The prefix only holds with `Secure`, `Path=/` and no `Domain`; a browser
// drops a `__Host-` cookie that lacks any of them.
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
});
