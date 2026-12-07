// Route Handlers through `route()`: real `Request` and `Response` objects.
import { AuthConfigError } from '@noctcore/auth';
import { describe, expect, it, vi } from 'vitest';
import { NO_STORE } from '../src';
import { Browser, issue, META, setup } from './support';

describe('route()', () => {
  it('hands out a pre-session and a CSRF cookie on a first GET, then keeps them', async () => {
    const { next } = setup();
    const browser = new Browser();
    const page = next.route(() => new Response('page'), { session: 'optional' });

    const first = await browser.fetch(page);

    expect(first.headers.getSetCookie().map((line) => line.split('=')[0])).toEqual([
      'presession',
      'csrf',
    ]);

    const second = await browser.fetch(page);

    expect(second.headers.getSetCookie()).toEqual([]);
  });

  it('runs a POST only with the CSRF header matching the cookie, from the allowed origin', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const change = next.route((_request, ctx) => Response.json({ user: ctx.signedIn.user.id }));
    const token = browser.cookie('csrf') ?? '';

    const ok = await browser.fetch(change, 'POST', { 'x-csrf-token': token });

    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ user: issued.session.userId });

    for (const overrides of [
      {},
      { 'x-csrf-token': 'nope' },
      { 'x-csrf-token': token, origin: 'https://evil.example' },
      { 'x-csrf-token': token, 'sec-fetch-site': 'cross-site' },
    ]) {
      const refused = await browser.fetch(change, 'POST', overrides);

      expect(refused.status).toBe(403);
      expect(await refused.json()).toEqual({ error: { code: 'forbidden' } });
      expect(refused.headers.get('cache-control')).toBe(NO_STORE);
    }

    for (const method of ['PUT', 'PATCH', 'DELETE']) {
      expect((await browser.fetch(change, method)).status).toBe(403);
      expect((await browser.fetch(change, method, { 'x-csrf-token': token })).status).toBe(200);
    }
  });

  it('accepts a JSON route without the token with csrf: origin', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    const change = next.route(() => new Response('ok'), { csrf: 'origin' });

    expect((await browser.fetch(change, 'POST')).status).toBe(200);
    expect((await browser.fetch(change, 'POST', { origin: null })).status).toBe(403);
  });

  it('answers 401 without a session and 403 with the guard code, never running the handler', async () => {
    const { auth, next } = setup();
    let ran = 0;

    const handler = () => {
      ran += 1;

      return new Response('ran');
    };

    const browser = new Browser();
    const expired = await browser.fetch(next.route(handler));

    expect(expired.status).toBe(401);
    expect(await expired.json()).toEqual({ error: { code: 'session_expired' } });

    browser.hold(await issue(auth));

    const forbidden = await browser.fetch(next.route(handler, { role: 'admin' }));

    expect(forbidden.status).toBe(403);
    expect(await forbidden.json()).toEqual({ error: { code: 'forbidden' } });
    expect(ran).toBe(0);
  });

  it('marks every response private, no-store, over a handler that tried to cache it', async () => {
    const { auth, next } = setup();
    const browser = new Browser();

    browser.hold(await issue(auth));

    const cached = next.route(
      () => new Response('mine', { headers: { 'cache-control': 'public, max-age=3600' } }),
    );

    expect((await browser.fetch(cached)).headers.get('cache-control')).toBe(NO_STORE);
  });

  it('writes cookies onto a response whose headers are immutable (Response.redirect)', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const logout = next.route(async (_request, ctx) => {
      await ctx.signOut();

      return Response.redirect('http://app.test/login', 303);
    });

    const response = await browser.fetch(logout, 'POST', {
      'x-csrf-token': browser.cookie('csrf') ?? '',
    });

    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('http://app.test/login');
    expect(browser.cookies.has(auth.cookieName)).toBe(false);
    expect((await auth.validateRequest({ token: issued.token, meta: META })).ok).toBe(false);
  });

  it('answers a failed sign-out with internal and the cleared session and CSRF cookies', async () => {
    const { auth, next, stores } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const before = { presession: browser.cookie('presession'), csrf: browser.cookie('csrf') };

    vi.spyOn(stores.sessions, 'delete').mockRejectedValue(new Error('down'));
    vi.spyOn(stores.sessions, 'bumpEpoch').mockRejectedValue(new Error('down'));

    const logout = next.route(async (_request, ctx) => {
      await ctx.signOut();

      return Response.redirect('http://app.test/login', 303);
    });

    const response = await browser.fetch(logout, 'POST', {
      'x-csrf-token': browser.cookie('csrf') ?? '',
    });

    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: { code: 'internal' } });
    expect(response.headers.get('cache-control')).toBe(NO_STORE);
    expect(browser.cookies.has(auth.cookieName)).toBe(false);
    expect(browser.cookie('presession')).not.toBe(before.presession);
    expect(browser.cookie('csrf')).not.toBe(before.csrf);
    // Documented: with the fence failed too, the session itself stays valid.
    expect((await auth.validateRequest({ token: issued.token, meta: META })).ok).toBe(true);
  });

  it('signs out through a route when the store cannot delete the session: the core fences it', async () => {
    const { auth, next, stores } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));
    vi.spyOn(stores.sessions, 'delete').mockRejectedValue(new Error('down'));

    const logout = next.route(async (_request, ctx) => Response.json(await ctx.signOut()));

    const response = await browser.fetch(logout, 'POST', {
      'x-csrf-token': browser.cookie('csrf') ?? '',
    });

    expect(response.status).toBe(200);
    expect(browser.cookies.has(auth.cookieName)).toBe(false);
    expect((await auth.validateRequest({ token: issued.token, meta: META })).ok).toBe(false);
  });

  it('logs a failed sign-out that threw something other than an Error by its type', async () => {
    const { auth, next } = setup();
    const browser = new Browser();

    browser.hold(await issue(auth));
    await browser.fetch(next.route(() => new Response('page')));

    const error = vi.spyOn(auth.context.logger, 'error');

    vi.spyOn(auth, 'logout').mockRejectedValue('store down');

    const logout = next.route(async (_request, ctx) => Response.json(await ctx.signOut()));

    const response = await browser.fetch(logout, 'POST', {
      'x-csrf-token': browser.cookie('csrf') ?? '',
    });

    expect(response.status).toBe(500);
    expect(browser.cookies.has(auth.cookieName)).toBe(false);

    expect(error).toHaveBeenCalledWith('Could not sign out; the cookies were cleared', {
      error: 'string',
    });
  });

  it('passes a handler error that is not a failed sign-out through', async () => {
    const { next } = setup();
    const browser = new Browser();

    const failing = next.route(
      () => {
        throw new Error('the handler failed');
      },
      { session: 'optional' },
    );

    await expect(browser.fetch(failing)).rejects.toThrow('the handler failed');
  });

  it('clears a refused session cookie and hands out as signed out on a GET', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await auth.logout({ token: issued.token, meta: META });

    const page = next.route(() => new Response('page'), { session: 'optional' });
    const response = await browser.fetch(page);

    expect(response.headers.getSetCookie().map((line) => line.split('=')[0])).toEqual([
      auth.cookieName,
      'presession',
      'csrf',
    ]);

    expect(browser.cookies.has(auth.cookieName)).toBe(false);
  });

  it('answers 500 internal on a store failure', async () => {
    const { auth } = setup();
    const issued = await issue(auth);

    const { next } = setup({
      auth: {
        ...auth,
        validateRequest: () => Promise.reject(new Error('down')),
        context: { ...auth.context, logger: { error: () => undefined } },
      },
    });

    const browser = new Browser();

    browser.hold(issued);

    const response = await browser.fetch(next.route(() => new Response('ran')));

    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: { code: 'internal' } });
  });

  it('passes the route segment through to the handler', async () => {
    const { next } = setup();

    const route = next.route(
      async (_request, _ctx, segment: { params: Promise<{ id: string }> }) =>
        new Response((await segment.params).id),
      { session: 'optional' },
    );

    const response = await route(new Request('http://app.test/x'), {
      params: Promise.resolve({ id: '42' }),
    });

    expect(await response.text()).toBe('42');
  });

  it('throws an AuthConfigError where a route asks for a role without the roles option', () => {
    const { auth } = setup();
    const { next } = setup({ auth, roles: undefined } as never);

    expect(() => next.route(() => new Response(), { role: 'admin' })).toThrow(AuthConfigError);
  });
});
