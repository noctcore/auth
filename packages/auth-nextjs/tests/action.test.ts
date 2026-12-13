// Server Actions through `action()`: the CSRF check, the session guard, the
// cookie writers and the answers, over the request `next/headers` sees.
import { AuthConfigError } from '@noctcore/auth';
import { describe, expect, it, vi } from 'vitest';
import { viewFromNextHeaders, toNextCookie } from '../src/scope';
import { onRequest, written } from './next-request';
import { Browser, EMAIL, issue, META, PASSWORD, roles, setup } from './support';

/** A browser holding the pre-session and the CSRF cookie the proxy hands out. */
async function visited(next: ReturnType<typeof setup>['next']): Promise<Browser> {
  const browser = new Browser();

  await browser.fetch(next.route(() => new Response('page'), { session: 'optional' }));

  return browser;
}

describe('action()', () => {
  it('signs in from a form, writing the session, device and CSRF cookies with the core attributes', async () => {
    const { auth, next } = setup({}, { secure: true });

    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const login = next.action(
      async (ctx, _state: unknown, form: FormData) => {
        const result = await auth.login({
          email: form.get('email') as string,
          password: form.get('password') as string,
          deviceToken: ctx.readDeviceToken(),
          meta: ctx.meta,
        });

        if (!result.ok || result.value.kind !== 'session') return { ok: false as const };

        return { ok: true as const, ...ctx.setSession(result.value.session) };
      },
      { session: 'optional' },
    );

    const browser = await visited(next);
    const preSessionToken = browser.cookie('csrf');

    const result = await browser.act(login, [
      null,
      browser.form({ email: EMAIL, password: PASSWORD }),
    ] as const);

    expect(result).toMatchObject({ ok: true });

    const lines = written();
    const session = lines.find((line) => line.startsWith('__Host-session='));

    expect(session).toMatch(/; Path=\/; HttpOnly; Secure; SameSite=Lax$/u);
    expect(lines.find((line) => line.startsWith('__Host-device='))).toMatch(/HttpOnly; Secure/u);

    expect(lines.find((line) => line.startsWith('__Host-csrf='))).toMatch(
      /; Path=\/; Secure; SameSite=Lax$/u,
    );

    // The token is bound to the new session, not the pre-session.
    expect(browser.cookie('csrf')).not.toBe(preSessionToken);
    expect((result as { csrfToken: string }).csrfToken).toBe(browser.cookie('csrf'));

    // Signed in: a guarded action now runs.
    const whoami = next.action(async (ctx, _form: FormData) => ctx.signedIn.user.email);

    expect(await browser.act(whoami, [browser.form()] as const)).toBe(EMAIL);
  });

  it('refuses a form without the token, with a token from another browser, or from a foreign origin', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    let ran = 0;

    const change = next.action(async (_ctx, _form: FormData) => {
      ran += 1;

      return 'ran';
    });

    const browser = await visited(next);

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const other = await visited(next);

    expect(await browser.act(change, [new FormData()] as const)).toEqual({
      ok: false,
      code: 'forbidden',
    });

    expect(await browser.act(change, [other.form()] as const)).toEqual({
      ok: false,
      code: 'forbidden',
    });

    expect(
      await browser.act(change, [browser.form()] as const, {
        origin: 'https://evil.example',
        'sec-fetch-site': 'cross-site',
      }),
    ).toEqual({ ok: false, code: 'forbidden' });

    expect(ran).toBe(0);

    expect(await browser.act(change, [browser.form()] as const)).toBe('ran');
    expect(ran).toBe(1);
  });

  it('checks only the Origin and Sec-Fetch-Site with csrf: origin, for an action called with plain arguments', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    const rename = next.action(async (ctx, name: string) => `${ctx.signedIn.user.id}:${name}`, {
      csrf: 'origin',
    });

    expect(await browser.act(rename, ['x'] as const)).toBe(`${issued.session.userId}:x`);

    expect(await browser.act(rename, ['x'] as const, { 'sec-fetch-site': 'cross-site' })).toEqual({
      ok: false,
      code: 'forbidden',
    });

    expect(await browser.act(rename, ['x'] as const, { origin: null })).toEqual({
      ok: false,
      code: 'forbidden',
    });
  });

  it('answers session_expired without a session, and lets an optional action through with signedIn null', async () => {
    const { next } = setup();
    const browser = await visited(next);

    const guarded = next.action(async (_ctx, _form: FormData) => 'ran');
    const open = next.action(async (ctx, _form: FormData) => ctx.signedIn, { session: 'optional' });

    expect(await browser.act(guarded, [browser.form()] as const)).toEqual({
      ok: false,
      code: 'session_expired',
    });

    expect(await browser.act(open, [browser.form()] as const)).toBeNull();
  });

  it('reads the trusted-device token through readDeviceToken, destructured or not, and null without the cookie', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = await visited(next);

    const read = next.action(async ({ readDeviceToken }, _form: FormData) => readDeviceToken(), {
      session: 'optional',
    });

    expect(await browser.act(read, [browser.form()] as const)).toBeNull();

    browser.cookies.set(issued.deviceCookie.name, issued.deviceCookie.value);

    expect(await browser.act(read, [browser.form()] as const)).toBe(issued.deviceCookie.value);
  });

  it('runs the guards: a role, fresh auth', async () => {
    const { auth, clock, next } = setup();
    const issued = await issue(auth);
    const browser = await visited(next);

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const admin = next.action(async (_ctx, _form: FormData) => 'admin', { role: 'admin' });
    const fresh = next.action(async (_ctx, _form: FormData) => 'fresh', { freshAuth: '5m' });

    expect(await browser.act(admin, [browser.form()] as const)).toEqual({
      ok: false,
      code: 'forbidden',
    });

    roles.set(issued.session.userId, ['admin']);
    expect(await browser.act(admin, [browser.form()] as const)).toBe('admin');

    expect(await browser.act(fresh, [browser.form()] as const)).toBe('fresh');
    clock.advance(10 * 60 * 1000);

    expect(await browser.act(fresh, [browser.form()] as const)).toEqual({
      ok: false,
      code: 'fresh_auth_required',
    });
  });

  it('signs out through the core, clears the cookie and starts a pre-session', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = await visited(next);

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const logout = next.action(async (ctx, _form: FormData) => ctx.signOut());
    const result = await browser.act(logout, [browser.form()] as const);

    expect(result).toEqual({ csrfToken: browser.cookie('csrf') });
    expect(browser.cookies.has(auth.cookieName)).toBe(false);
    expect(browser.cookie('presession')).toMatch(/^[0-9a-f]{32}$/u);
    expect((await auth.validateRequest({ token: issued.token, meta: META })).ok).toBe(false);
  });

  it('signs out when the store cannot delete the session: the core fences it', async () => {
    const { auth, next, stores } = setup();
    const issued = await issue(auth);
    const browser = await visited(next);

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const failing = vi.spyOn(stores.sessions, 'delete').mockRejectedValue(new Error('down'));
    const logout = next.action(async (ctx, _form: FormData) => ctx.signOut());
    const result = await browser.act(logout, [browser.form()] as const);

    expect(result).toEqual({ csrfToken: browser.cookie('csrf') });
    expect(browser.cookies.has(auth.cookieName)).toBe(false);
    expect((await auth.validateRequest({ token: issued.token, meta: META })).ok).toBe(false);

    failing.mockRestore();
    expect((await auth.validateRequest({ token: issued.token, meta: META })).ok).toBe(false);
  });

  it('clears the session and CSRF cookies when the sign-out fails, and answers internal', async () => {
    const { auth, next, stores } = setup();
    const issued = await issue(auth);
    const browser = await visited(next);

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const before = { presession: browser.cookie('presession'), csrf: browser.cookie('csrf') };
    const error = vi.spyOn(auth.context.logger, 'error');

    vi.spyOn(stores.sessions, 'delete').mockRejectedValue(new Error('down'));
    vi.spyOn(stores.sessions, 'bumpEpoch').mockRejectedValue(new Error('down'));

    const after = vi.fn();

    const logout = next.action(async (ctx, _form: FormData) => {
      const out = await ctx.signOut();

      after();

      return out;
    });

    expect(await browser.act(logout, [browser.form()] as const)).toEqual({
      ok: false,
      code: 'internal',
    });

    expect(after).not.toHaveBeenCalled();
    expect(browser.cookies.has(auth.cookieName)).toBe(false);
    expect(browser.cookie('presession')).not.toBe(before.presession);
    expect(browser.cookie('csrf')).not.toBe(before.csrf);

    expect(error).toHaveBeenCalledWith('Could not sign out; the cookies were cleared', {
      error: 'Error',
    });

    // Documented: with the fence failed too, the session itself stays valid.
    expect((await auth.validateRequest({ token: issued.token, meta: META })).ok).toBe(true);
  });

  it('lets an action catch a failed sign-out itself, and passes its other errors through', async () => {
    const { auth, next, stores } = setup();
    const issued = await issue(auth);
    const browser = await visited(next);

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    vi.spyOn(stores.sessions, 'delete').mockRejectedValue(new Error('down'));
    vi.spyOn(stores.sessions, 'bumpEpoch').mockRejectedValue(new Error('down'));

    const caught = next.action(async (ctx, _form: FormData) =>
      ctx.signOut().then(
        () => 'signed out',
        () => 'kept trying',
      ),
    );

    expect(await browser.act(caught, [browser.form()] as const)).toBe('kept trying');
    expect(browser.cookies.has(auth.cookieName)).toBe(false);

    const other = next.action(
      async (_ctx, _form: FormData) => {
        throw new Error('the body failed');
      },
      { session: 'optional' },
    );

    await expect(browser.act(other, [browser.form()] as const)).rejects.toThrow('the body failed');
  });

  it('clears a session cookie the core refused for good, even when refusing', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = await visited(next);

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));
    await auth.logout({ token: issued.token, meta: META });

    const guarded = next.action(async (_ctx, _form: FormData) => 'ran');

    expect(await browser.act(guarded, [browser.form()] as const)).toEqual({
      ok: false,
      code: 'session_expired',
    });

    expect(browser.cookies.has(auth.cookieName)).toBe(false);
  });

  it('answers internal when the store fails, logging only the error name', async () => {
    const errors: unknown[] = [];
    const { auth } = setup();
    const issued = await issue(auth);

    const { next } = setup({
      auth: {
        ...auth,
        validateRequest: () => Promise.reject(new RangeError(issued.token)),
        context: {
          ...auth.context,
          logger: { error: (_message: string, context?: unknown) => errors.push(context) },
        },
      },
    });

    const browser = new Browser();

    browser.hold(issued);

    const guarded = next.action(async () => 'ran', { csrf: 'origin' });

    expect(await browser.act(guarded, [] as const)).toEqual({ ok: false, code: 'internal' });
    expect(errors.at(-1)).toEqual({ error: 'RangeError' });
    expect(JSON.stringify(errors)).not.toContain(issued.token);

    const odd = setup({
      auth: {
        ...auth,
        validateRequest: vi.fn().mockRejectedValue(42),
        context: {
          ...auth.context,
          logger: { error: (_message: string, context?: unknown) => errors.push(context) },
        },
      },
    }).next;

    expect(
      await browser.act(
        odd.action(async () => 'ran', { csrf: 'origin' }),
        [] as const,
      ),
    ).toEqual({
      ok: false,
      code: 'internal',
    });

    expect(errors.at(-1)).toEqual({ error: 'number' });
  });

  it('lets errors from the action body (redirect included) through untouched', async () => {
    const { next } = setup();
    const browser = await visited(next);
    const boom = new Error('NEXT_REDIRECT');

    const redirecting = next.action(
      async (_ctx, _form: FormData) => {
        throw boom;
      },
      { session: 'optional' },
    );

    await expect(browser.act(redirecting, [browser.form()] as const)).rejects.toBe(boom);
  });

  it('throws an AuthConfigError where an action asks for a role without the roles option', () => {
    const { auth } = setup();
    const { next } = setup({ auth, roles: undefined } as never);

    expect(() => next.action(async () => 'x', { role: 'admin' })).toThrow(AuthConfigError);
  });

  it('throws an AuthConfigError for an own or inherited apiKey option without invoking prototype getters', async () => {
    const { next } = setup();
    const browser = await visited(next);

    // An own `apiKey: undefined` counts as unset, matching route().
    const unset = next.action(async (_ctx, _form: FormData) => 'ok', {
      session: 'optional',
      apiKey: undefined,
    });

    expect(await browser.act(unset, [browser.form()] as const)).toBe('ok');

    expect(() => next.action(async () => 'x', { apiKey: { scope: 'repo:read' } } as never)).toThrow(
      AuthConfigError,
    );

    expect(() =>
      next.action(async () => 'x', Object.create({ apiKey: { scope: 'repo:read' } }) as never),
    ).toThrow(AuthConfigError);

    expect(() =>
      next.action(async () => 'x', Object.create({ apiKey: undefined }) as never),
    ).toThrow(AuthConfigError);

    const getter = vi.fn(() => ({ scope: 'repo:read' }));
    const proto = Object.defineProperty({}, 'apiKey', { get: getter, configurable: true });

    expect(() => next.action(async () => 'x', Object.create(proto) as never)).toThrow(
      AuthConfigError,
    );

    expect(getter).not.toHaveBeenCalled();

    // Polluted Object.prototype fails loudly at definition; a pre-defined action stays unaffected.
    const preexisting = next.action(async (_ctx, _form: FormData) => 'preexisting', {
      session: 'optional',
    });

    Reflect.set(Object.prototype, 'apiKey', { scope: 'repo:read' });

    try {
      expect(() => next.action(async () => 'x')).toThrow(AuthConfigError);
      expect(await browser.act(preexisting, [browser.form()] as const)).toBe('preexisting');
    } finally {
      Reflect.deleteProperty(Object.prototype, 'apiKey');
    }
  });

  it('writes a core CookieSpec through setCookie and keeps it when the body redirects', async () => {
    const { auth, next } = setup({}, { secure: true });
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const redirectSignal = new Error('NEXT_REDIRECT');

    const startLink = next.action(async ({ setCookie }, _form: FormData) => {
      setCookie({
        name: '__Host-oauth-state',
        value: 'abc.def.ghi',
        attributes: { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 600 },
      });

      throw redirectSignal;
    });

    await expect(browser.act(startLink, [browser.form()] as const)).rejects.toBe(redirectSignal);

    expect(written()).toEqual([
      '__Host-oauth-state=abc.def.ghi; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax',
    ]);
  });
});

describe('the Server Component scope', () => {
  it('gives a Server Component a read-only view, with no cookie writer to lose a write', async () => {
    onRequest({ cookie: 'a=1', origin: 'http://app.test' });

    const view = await viewFromNextHeaders();

    expect(Object.keys(view).sort()).toEqual(['cookieHeader', 'header']);
    expect(view.cookieHeader).toBe('a=1');
    expect(view.header('origin')).toBe('http://app.test');
    expect(view.header('referer')).toBeUndefined();
  });

  it('passes Max-Age through to cookies().set only when the core set one', () => {
    const base = { httpOnly: true, secure: true, sameSite: 'lax', path: '/' } as const;

    expect(toNextCookie({ name: 'a', value: '', attributes: base })).toEqual(base);

    expect(toNextCookie({ name: 'a', value: '', attributes: { ...base, maxAge: 0 } })).toEqual({
      ...base,
      maxAge: 0,
    });
  });
});
