// Route Handlers through `route()`: real `Request` and `Response` objects.
import { AuthConfigError } from '@noctcore/auth';
import { describe, expect, it, vi } from 'vitest';
import { NO_STORE } from '../src';
import { Browser, EMAIL, issue, keySetup, META, ORIGIN, setup } from './support';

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

  it('passes on another error a handler throws after it caught a failed sign-out', async () => {
    const { auth, next, stores } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    vi.spyOn(stores.sessions, 'delete').mockRejectedValue(new Error('down'));
    vi.spyOn(stores.sessions, 'bumpEpoch').mockRejectedValue(new Error('down'));

    let signOut: unknown;

    const failing = next.route(async (_request, ctx) => {
      signOut = await ctx.signOut().catch((error: unknown) => error);

      throw new Error('the handler failed');
    });

    await expect(
      browser.fetch(failing, 'POST', { 'x-csrf-token': browser.cookie('csrf') ?? '' }),
    ).rejects.toThrow('the handler failed');

    // The sign-out did fail first, with the store's error.
    expect(signOut).toMatchObject({ message: 'down' });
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

/** Calls a route the way a script does: no Origin, no fetch metadata, no cookies unless given. */
function call(
  handler: (request: Request, segment: undefined) => Promise<Response>,
  headers: Record<string, string> = {},
  { method = 'POST', url = 'http://app.test/api/repos' }: { method?: string; url?: string } = {},
): Promise<Response> {
  return handler(new Request(url, { method, headers }), undefined);
}

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

async function expectInvalidToken(response: Response): Promise<void> {
  expect(response.status).toBe(401);
  expect(await response.json()).toEqual({ error: { code: 'invalid_token' } });
  expect(response.headers.get('www-authenticate')).toBe('Bearer');
  expect(response.headers.get('retry-after')).toBeNull();
  expect(response.headers.get('cache-control')).toBe(NO_STORE);
  expect(response.headers.getSetCookie()).toEqual([]);
}

describe('route() with an API key', () => {
  it('serves a caller with no Origin that holds a valid key, on every method', async () => {
    const { next, keyFor } = keySetup();
    const { issued, token, keyId } = await keyFor();

    const repos = next.route(
      (_request, ctx) =>
        Response.json(
          { user: ctx.apiKey.user.id, key: ctx.apiKey.keyId, ip: ctx.meta.ip },
          { headers: { 'cache-control': 'public, max-age=600' } },
        ),
      { apiKey: { scope: 'repo:read' } },
    );

    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'GET']) {
      const response = await call(repos, bearer(token), { method });

      expect(response.status).toBe(200);

      expect(await response.json()).toEqual({
        user: issued.session.userId,
        key: keyId,
        ip: 'unknown',
      });

      expect(response.headers.get('cache-control')).toBe(NO_STORE);
      expect(response.headers.getSetCookie()).toEqual([]);
    }
  });

  it('hands the body the client IP through the trusted hops and the user agent', async () => {
    const { next, keyFor } = keySetup({ trustedHops: 1 });
    const { token } = await keyFor();

    const meta = next.route((_request, ctx) => Response.json(ctx.meta), {
      apiKey: { scope: 'repo:read' },
    });

    const response = await call(meta, {
      ...bearer(token),
      'x-forwarded-for': '198.51.100.7, 203.0.113.9',
      'user-agent': 'acme-cli/1.0',
    });

    expect(await response.json()).toEqual({ ip: '203.0.113.9', userAgent: 'acme-cli/1.0' });
  });

  it('refuses every method without a key, HEAD and OPTIONS included, never running the handler', async () => {
    const { next } = keySetup();
    let ran = 0;

    const repos = next.route(
      () => {
        ran += 1;

        return new Response('ran');
      },
      { apiKey: { scope: 'repo:read' } },
    );

    for (const method of ['GET', 'HEAD', 'OPTIONS', 'POST', 'DELETE'])
      expect((await call(repos, {}, { method })).status).toBe(401);

    expect(ran).toBe(0);
  });

  it('answers one fixed refusal for a missing, malformed, unknown, wrong, expired or revoked key', async () => {
    const { auth, clock, next, keyFor } = keySetup();
    const { issued, token, keyId } = await keyFor();
    const repos = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });
    const wrongSecret = `${token.slice(0, -64)}${'0'.repeat(64)}`;
    const unknownId = `acme_${'0'.repeat(24)}_${token.slice(-64)}`;

    for (const headers of [
      {},
      { authorization: token },
      { authorization: `Basic ${token}` },
      bearer('not-a-key'),
      bearer(wrongSecret),
      bearer(unknownId),
      { ...bearer(token), cookie: `stash=${token}` },
    ])
      await expectInvalidToken(await call(repos, headers));

    // A key in the URL refuses the request, valid header or not.
    await expectInvalidToken(
      await call(repos, bearer(token), { url: `http://app.test/api/repos?key=${token}` }),
    );

    expect((await call(repos, bearer(token))).status).toBe(200);

    await auth.apiKeys.revoke({ session: issued.session, id: keyId, meta: META });
    await expectInvalidToken(await call(repos, bearer(token)));

    const expiring = await keyFor('grace@example.com', ['repo:read'], '1h');

    expect((await call(repos, bearer(expiring.token))).status).toBe(200);

    clock.advance(61 * 60 * 1000);
    await expectInvalidToken(await call(repos, bearer(expiring.token)));
  });

  it('refuses with 403 a key that lacks the scope, or whose owner lost it', async () => {
    const { next, keyFor, keyRights } = keySetup();
    const { issued, token } = await keyFor(EMAIL, ['repo:read']);
    const read = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });
    const write = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:write' } });

    const lacking = await call(write, bearer(token));

    expect(lacking.status).toBe(403);
    expect(await lacking.json()).toEqual({ error: { code: 'forbidden' } });
    expect(lacking.headers.get('www-authenticate')).toBeNull();
    expect(lacking.headers.get('cache-control')).toBe(NO_STORE);

    expect((await call(read, bearer(token))).status).toBe(200);

    keyRights.set(issued.session.userId, []);
    expect((await call(read, bearer(token))).status).toBe(403);
  });

  it('hands the body the verified key itself, so requireScope takes it for a further scope', async () => {
    const { auth, next, keyFor } = keySetup();
    const { token } = await keyFor(EMAIL, ['repo:read', 'repo:write']);

    const both = next.route(
      async (_request, ctx) => {
        const further = await auth.apiKeys.requireScope(ctx.apiKey, 'repo:write', ctx.meta);

        return Response.json({ further: further.ok, keys: Object.keys(ctx).sort() });
      },
      { apiKey: { scope: 'repo:read' } },
    );

    const response = await call(both, bearer(token));

    expect(await response.json()).toEqual({ further: true, keys: ['apiKey', 'meta'] });
  });

  it('never reads the session cookie: a valid session alone is refused, from any origin', async () => {
    const { auth, next, keyFor } = keySetup();
    const { issued } = await keyFor();
    const readSession = vi.spyOn(auth, 'readSessionToken');
    const readDevice = vi.spyOn(auth, 'readDeviceToken');
    const validate = vi.spyOn(auth, 'validateRequest');
    const repos = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });
    const cookie = `${issued.cookie.name}=${issued.cookie.value}`;

    for (const extra of [
      {},
      { origin: ORIGIN, 'sec-fetch-site': 'same-origin' },
      { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' },
    ])
      await expectInvalidToken(await call(repos, { cookie, ...extra }));

    expect(readSession).not.toHaveBeenCalled();
    expect(readDevice).not.toHaveBeenCalled();
    expect(validate).not.toHaveBeenCalled();
  });

  it("acts for the key's owner when a session cookie of another user comes with the key", async () => {
    const { auth, next, keyFor } = keySetup();
    const owner = await keyFor('owner@example.com');
    const other = await keyFor('other@example.com');
    const readSession = vi.spyOn(auth, 'readSessionToken');
    const validate = vi.spyOn(auth, 'validateRequest');

    const whoami = next.route((_request, ctx) => Response.json({ user: ctx.apiKey.user.id }), {
      apiKey: { scope: 'repo:read' },
    });

    const response = await call(whoami, {
      ...bearer(owner.token),
      cookie: `${other.issued.cookie.name}=${other.issued.cookie.value}`,
    });

    expect(await response.json()).toEqual({ user: owner.issued.session.userId });
    expect(response.headers.getSetCookie()).toEqual([]);
    expect(readSession).not.toHaveBeenCalled();
    expect(validate).not.toHaveBeenCalled();
  });

  it('answers 429 with Retry-After once the address failed too often, even for the right key', async () => {
    const { next, keyFor } = keySetup();
    const { token } = await keyFor();
    const repos = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });
    const wrong = bearer(`${token.slice(0, -64)}${'0'.repeat(64)}`);

    // The key's window fills after 10 (wrong secrets answer 429 from then on), the address's after 20.
    for (let i = 0; i < 20; i += 1)
      expect((await call(repos, wrong)).status).toBe(i < 10 ? 401 : 429);

    const limited = await call(repos, bearer(token));

    expect(limited.status).toBe(429);
    expect(await limited.json()).toEqual({ error: { code: 'rate_limited' } });
    expect(Number(limited.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(limited.headers.get('www-authenticate')).toBeNull();
    expect(limited.headers.get('cache-control')).toBe(NO_STORE);
  });

  it('sends no Retry-After on a rate_limited refusal that names no wait', async () => {
    const { auth, next } = keySetup();

    vi.spyOn(auth.apiKeys, 'verify').mockResolvedValue({
      ok: false,
      code: 'rate_limited',
      reason: 'test',
    } as never);

    const repos = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });
    const response = await call(repos, bearer('x'));

    expect(response.status).toBe(429);
    expect(response.headers.get('retry-after')).toBeNull();
  });

  it('answers any other refusal code as invalid_token, never passing the code or reason on', async () => {
    const { auth, next } = keySetup();

    // A wait on another code is not passed on either: only rate_limited sends Retry-After.
    vi.spyOn(auth.apiKeys, 'verify')
      .mockResolvedValueOnce({
        ok: false,
        code: 'captcha_failed',
        reason: 'secret reason',
      } as never)
      .mockResolvedValueOnce({
        ok: false,
        code: 'account_locked',
        reason: 'secret reason',
        retryAfterSeconds: 60,
      } as never)
      .mockResolvedValueOnce({ ok: false, code: 'toString', reason: 'not a code' } as never);

    const repos = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });

    for (let i = 0; i < 3; i += 1) await expectInvalidToken(await call(repos, bearer('x')));
  });

  it('answers 500 internal when the key check throws, logged by the error name only', async () => {
    const { auth, next, keyFor } = keySetup();
    const { token } = await keyFor();
    const logged = vi.spyOn(auth.context.logger, 'error').mockImplementation(() => undefined);
    const repos = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });

    vi.spyOn(auth.apiKeys, 'verify').mockRejectedValueOnce(new TypeError('acme_secret'));
    vi.spyOn(auth.apiKeys, 'requireScope').mockRejectedValueOnce('down');

    for (const name of ['TypeError', 'string']) {
      const response = await call(repos, bearer(token));

      expect(response.status).toBe(500);
      expect(await response.json()).toEqual({ error: { code: 'internal' } });
      expect(response.headers.get('cache-control')).toBe(NO_STORE);
      expect(logged).toHaveBeenLastCalledWith('Could not check the API key', { error: name });
    }
  });

  it('passes the segment through and a handler error through', async () => {
    const { next, keyFor } = keySetup();
    const { token } = await keyFor();

    const segment = next.route(
      (_request, _ctx, { params }: { params: { id: string } }) => Response.json(params),
      { apiKey: { scope: 'repo:read' } },
    );

    const response = await segment(
      new Request('http://app.test/api/repos/7', { headers: bearer(token) }),
      { params: { id: '7' } },
    );

    expect(await response.json()).toEqual({ id: '7' });

    const broken = next.route(
      () => {
        throw new RangeError('handler bug');
      },
      { apiKey: { scope: 'repo:read' } },
    );

    await expect(call(broken, bearer(token))).rejects.toThrow('handler bug');
  });

  it('throws an AuthConfigError where a key route is defined without a scope', () => {
    const { next } = keySetup();
    const handler = () => new Response();

    for (const apiKey of [{}, { scope: '' }, { scope: 7 }, null, true])
      expect(() => next.route(handler, { apiKey } as never)).toThrow(
        new AuthConfigError('apiKey needs the scope every request must hold: { scope: string }'),
      );
  });

  it('throws an AuthConfigError for a session option next to apiKey', () => {
    const { next } = keySetup({ roles: () => [] });
    const handler = () => new Response();

    for (const extra of [
      { session: 'optional' },
      { session: 'required' },
      { csrf: 'origin' },
      { csrf: 'token' },
      { role: 'admin' },
      { freshAuth: true },
      { allowEnrollment: false },
      { allowActions: ['*'] },
    ]) {
      expect(() =>
        next.route(handler, { apiKey: { scope: 'repo:read' }, ...extra } as never),
      ).toThrow(/cannot take/u);
    }
  });

  it('throws an AuthConfigError for a key route on an auth without the API keys plugin', () => {
    const { auth, next } = setup();

    expect(() => next.route(() => new Response(), { apiKey: { scope: 'repo:read' } })).toThrow(
      /needs the apiKeys plugin/u,
    );

    const half = setup({
      auth: Object.assign(Object.create(auth) as typeof auth, {
        apiKeys: { verify: async () => ({ ok: true }) } as never,
      }),
    }).next;

    expect(() => half.route(() => new Response(), { apiKey: { scope: 'repo:read' } })).toThrow(
      /needs the apiKeys plugin/u,
    );
  });

  it('throws an AuthConfigError for apiKey on a Server Action, and treats apiKey: undefined as unset', async () => {
    const { next } = keySetup();

    expect(() =>
      next.action(async () => 'ran', { apiKey: { scope: 'repo:read' } } as never),
    ).toThrow(/route\(\) option/u);

    // Not the key mode: the session route, with its CSRF check.
    const plain = next.route(() => new Response('ran'), { apiKey: undefined } as never);

    expect((await call(plain, {})).status).toBe(403);
  });

  it('treats a session option set to undefined beside apiKey as unset', () => {
    const { next } = keySetup({ roles: () => [] });

    expect(() =>
      next.route(() => new Response(), {
        apiKey: { scope: 'repo:read' },
        session: undefined,
        csrf: undefined,
        role: undefined,
        freshAuth: undefined,
        allowEnrollment: undefined,
        allowActions: undefined,
      } as never),
    ).not.toThrow();
  });

  it('refuses at definition a scope the API keys plugin does not list', () => {
    const { next } = keySetup();

    expect(() => next.route(() => new Response(), { apiKey: { scope: 'repo:delete' } })).toThrow(
      new AuthConfigError(
        'apiKey scope "repo:delete" is not in the apiKeys plugin\'s scopes, so every request would be refused with 403',
      ),
    );

    for (const scope of ['repo:read', 'repo:write'])
      expect(() => next.route(() => new Response(), { apiKey: { scope } })).not.toThrow();
  });

  it('checks the scope only when the auth exposes the plugin allowlist', () => {
    const { auth } = keySetup();

    const bare = setup({
      auth: Object.assign(Object.create(auth) as typeof auth, {
        apiKeys: { verify: auth.apiKeys.verify, requireScope: auth.apiKeys.requireScope },
      }),
    }).next;

    expect(() => bare.route(() => new Response(), { apiKey: { scope: 'anything' } })).not.toThrow();
  });

  it('reads apiKey and its scope from own properties: a polluted prototype turns no route into a key route', async () => {
    const { next, keyFor } = keySetup();
    const { token } = await keyFor();

    const pollute = (name: string, value: unknown) => Reflect.set(Object.prototype, name, value);

    const clean = () =>
      ['apiKey', 'scope', 'csrf', 'role'].forEach((n) =>
        Reflect.deleteProperty(Object.prototype, n),
      );

    try {
      // A plain route defined before pollution stays a session route: no Origin, no key accepted.
      const plain = next.route(() => new Response('ran'));

      pollute('apiKey', { scope: 'repo:read' });

      expect((await call(plain, bearer(token))).status).toBe(403);

      // Defining a route while Object.prototype carries apiKey fails loudly instead of becoming a key route.
      expect(() => next.route(() => new Response('ran'))).toThrow(AuthConfigError);

      clean();
      pollute('scope', 'repo:read');

      // The scope is not inherited from the prototype either.
      expect(() => next.route(() => new Response(), { apiKey: {} } as never)).toThrow(
        /needs the scope every request must hold/u,
      );

      clean();
      pollute('csrf', 'token');
      pollute('role', 'admin');

      // A session option on the prototype is not an option of this route.
      const key = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });

      expect(await (await call(key, bearer(token))).text()).toBe('ran');
    } finally {
      clean();
    }
  });

  it('throws an AuthConfigError when apiKey is inherited rather than an own property', async () => {
    const { next, keyFor } = keySetup();
    const { token } = await keyFor();
    const handler = () => new Response('ran');

    const inherited = Object.create({ apiKey: { scope: 'repo:read' } }) as object;
    const inheritedUndefined = Object.create({ apiKey: undefined }) as object;

    // The message too: the session route's own guard throws the same class for an action.
    expect(() => next.route(handler, inherited as never)).toThrow(
      'apiKey must be an own property of the route options, not inherited from a prototype',
    );

    expect(() => next.route(handler, inherited as never)).toThrow(AuthConfigError);
    expect(() => next.route(handler, inheritedUndefined as never)).toThrow(AuthConfigError);

    const getter = vi.fn(() => ({ scope: 'repo:read' }));
    const getterProto = Object.defineProperty({}, 'apiKey', { get: getter, configurable: true });
    const fromGetter = Object.create(getterProto) as object;

    expect(() => next.route(handler, fromGetter as never)).toThrow(AuthConfigError);
    expect(getter).not.toHaveBeenCalled();

    const classGetter = vi.fn(() => ({ scope: 'repo:read' }));

    class InheritedOptions {
      get apiKey() {
        return classGetter();
      }
    }

    expect(() => next.route(handler, new InheritedOptions() as never)).toThrow(AuthConfigError);
    expect(classGetter).not.toHaveBeenCalled();

    // Null-prototype objects still work cleanly in both modes.
    const plainNullProto = next.route(handler, Object.create(null) as never);

    expect((await call(plainNullProto, bearer(token))).status).toBe(403);

    const keyNullProto = next.route(
      handler,
      Object.assign(Object.create(null) as object, { apiKey: { scope: 'repo:read' } }) as never,
    );

    expect(await (await call(keyNullProto, bearer(token))).text()).toBe('ran');
  });

  it('copies the scope at definition: changing the options object later has no effect', async () => {
    const { next, keyFor } = keySetup();
    const { token } = await keyFor('ada@example.com', ['repo:read']);
    const options = { apiKey: { scope: 'repo:read' } };
    const repos = next.route(() => new Response('ran'), options);

    options.apiKey.scope = 'repo:write';

    expect(await (await call(repos, bearer(token))).text()).toBe('ran');

    options.apiKey = { scope: 'repo:delete' };

    expect(await (await call(repos, bearer(token))).text()).toBe('ran');

    // A key without the defined scope is still refused, so the copy is the scope checked.
    const write = next.route(() => new Response('ran'), { apiKey: { scope: 'repo:write' } });

    expect((await call(write, bearer(token))).status).toBe(403);
  });
});

describe('route() setCookie', () => {
  it('appends a core CookieSpec written through setCookie onto the response', async () => {
    const { auth, next } = setup({}, { secure: true });
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await browser.fetch(next.route(() => new Response('page')));

    const link = next.route((_request, { setCookie }) => {
      setCookie({
        name: '__Host-oauth-state',
        value: 'state.verifier.nonce',
        attributes: { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 600 },
      });

      return Response.json({ url: 'https://provider.example/authorize' });
    });

    const response = await browser.fetch(link, 'POST', {
      'x-csrf-token': browser.cookie('csrf') ?? '',
    });

    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('private, no-store');

    expect(response.headers.getSetCookie()).toEqual([
      '__Host-oauth-state=state.verifier.nonce; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax',
    ]);
  });
});
