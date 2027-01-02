// Unit tests: the boot checks, the request adapters, the error formatter, the
// middleware bodies alone, and the schema walker's corners.
import {
  adoptLegacySessions,
  AuthConfigError,
  createAuth,
  generateToken,
  rateLimitIpKey,
  resolveSameSite,
  sha256Hex,
  type Duration,
  type LegacySession,
  type NormalizedEmail,
  type SessionCookieConfig,
  type SessionStore,
} from '@noctcore/auth';
import { manualClock, memoryStores, plainHasher, recordingMailer } from '@noctcore/auth/testing';
import { initTRPC, TRPCError } from '@trpc/server';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import {
  AUTH_ERROR_TRPC_CODES,
  AuthedMiddleware,
  authErrorFormatter,
  createAuthContext,
  createAuthMiddlewares,
  CsrfMiddleware,
  findSecretQueries,
  inspectPasswordResetInput,
  MAX_TRUSTED_HOPS,
  RateLimitMiddleware,
  resendEmailVerificationInput,
  resetInspectionOutput,
  toTRPCError,
  type AuthContextOptions,
  type AuthState,
  type AuthWriter,
  WritesCookiesMiddleware,
} from '../src';
import { isStreamedRequest } from '../src/context';
import { resolveOptions } from '../src/options';
import { secretKeys } from '../src/secret-queries';
import { CSRF_SECRET, EMAIL, makeAuth, ORIGIN, PASSWORD } from './support';

function options(overrides: Partial<AuthContextOptions> = {}): AuthContextOptions {
  return {
    auth: makeAuth().auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    ...overrides,
  };
}

const csrf = (overrides: Partial<AuthContextOptions['csrf']>) => ({
  csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN], ...overrides },
});

/**
 * A mutation context whose request passed the CSRF checks, as a page sends
 * it: a first visit hands out the pre-session and CSRF cookies, then a
 * same-origin POST carries them and echoes the token. `writesCookies` runs
 * the CSRF check itself, so a cookie writer needs one.
 */
async function trustedContext(headers: Record<string, string> = {}, resHeaders = new Headers()) {
  const authContext = createAuthContext(options());
  const visit = new Headers();

  await authContext.fetch({ req: new Request(ORIGIN), resHeaders: visit });

  const cookies = visit.getSetCookie().map((line) => line.split(';')[0] ?? '');
  const token = cookies.find((pair) => pair.startsWith('csrf='))?.slice('csrf='.length) ?? '';

  return authContext.fetch({
    req: new Request(ORIGIN, {
      method: 'POST',
      headers: {
        origin: ORIGIN,
        'sec-fetch-site': 'same-origin',
        'x-csrf-token': decodeURIComponent(token),
        cookie: cookies.join('; '),
        ...headers,
      },
    }),
    resHeaders,
  });
}

describe('createAuthContext boot checks', () => {
  it('refuses a missing auth, a bad hop count, and weak CSRF settings', () => {
    expect(() => createAuthContext(options({ auth: undefined as never }))).toThrow(AuthConfigError);

    for (const hops of [-1, 1.5, Number.NaN, MAX_TRUSTED_HOPS + 1, 2 ** 53]) {
      expect(() => createAuthContext(options({ trustedHops: hops }))).toThrow(/trustedHops/u);
    }

    expect(() => createAuthContext(options(csrf({ secrets: [] })))).toThrow(/at least one/u);
    expect(() => createAuthContext(options(csrf({ allowedOrigins: [] })))).toThrow(/empty/u);
    expect(() => createAuthContext(options(csrf({ secrets: ['short'] })))).toThrow();
    expect(() => createAuthContext(options(csrf({ headerName: 'x csrf' })))).toThrow(/header/u);
  });

  it('refuses CSRF options of the wrong type, as the environment gives them', () => {
    for (const [bad, message] of [
      [{ allowSameSite: 'false' }, 'csrf.allowSameSite must be true or false'],
      [{ allowSameSite: 1 }, 'csrf.allowSameSite must be true or false'],
      [{ secrets: CSRF_SECRET }, 'csrf.secrets must be a list'],
      [{ secrets: [undefined] }, 'csrf.secrets must hold strings or bytes'],
      [{ allowedOrigins: 'https://app.test' }, 'csrf.allowedOrigins must be a list'],
      [{ crossSiteOrigins: 'app://desktop' }, 'csrf.crossSiteOrigins must be a list'],
      [{ headerName: 42 }, 'csrf.headerName must be a string'],
    ] as const) {
      const create = () => createAuthContext(options(csrf(bad as never)));

      expect(create).toThrow(AuthConfigError);
      expect(create).toThrow(message);
    }

    for (const given of [{ allowSameSite: true }, { allowSameSite: false }, {}]) {
      expect(() => createAuthContext(options(csrf(given)))).not.toThrow();
    }
  });

  it('refuses a missing csrf, a missing required list and lists with an empty slot', () => {
    for (const [given, message] of [
      [{ csrf: undefined }, 'csrf is required'],
      [csrf({ secrets: undefined as never }), 'csrf.secrets is required'],
      [csrf({ allowedOrigins: null as never }), 'csrf.allowedOrigins is required'],
      // eslint-disable-next-line no-sparse-arrays
      [csrf({ secrets: [, CSRF_SECRET] as never }), 'csrf.secrets must not have empty slots'],
      [
        // eslint-disable-next-line no-sparse-arrays
        csrf({ allowedOrigins: [, ORIGIN] as never }),
        'csrf.allowedOrigins must not have empty slots',
      ],
    ] as const) {
      const create = () => createAuthContext(options(given as never));

      expect(create).toThrow(AuthConfigError);
      expect(create).toThrow(message);
    }
  });

  it('refuses a roles option that is not a function, and takes null as left out', () => {
    for (const roles of ['admin', ['admin'], true])
      expect(() => createAuthContext(options({ roles: roles as never }))).toThrow(
        'roles must be a function of the user',
      );

    expect(resolveOptions(options({ roles: null as never })).roles).toBeNull();
    expect(resolveOptions(options({ roles: () => ['admin'] })).roles).toBeTypeOf('function');
  });

  it('accepts byte secrets, a custom header, and the hop cap', () => {
    expect(() =>
      createAuthContext(
        options({
          trustedHops: MAX_TRUSTED_HOPS,
          ...csrf({ secrets: [new TextEncoder().encode(CSRF_SECRET)], headerName: 'X-Token' }),
        }),
      ),
    ).not.toThrow();
  });

  it('falls back to Lax cookies for a stand-in auth with no cookie config', () => {
    const real = makeAuth().auth;
    const { cookie, ...context } = real.context;
    const standIn = { ...real, context };

    expect(cookie).toEqual({ secure: false });

    expect(resolveOptions(options({ auth: standIn })).cookie).toEqual({ secure: false });
  });

  it('refuses SameSite=None when the adapter cookies are not Secure, whatever the config claims', () => {
    const real = makeAuth().auth;

    const claims = (sameSite: NonNullable<SessionCookieConfig['sameSite']>) => ({
      ...real,
      context: { ...real.context, cookie: { secure: true, sameSite } },
    });

    expect(() => resolveOptions(options({ auth: claims('none') }))).toThrow(AuthConfigError);

    const resolved = resolveOptions(options({ auth: claims(() => 'none') }));

    expect(resolved.cookie.secure).toBe(false);
    expect(() => resolveSameSite(resolved.cookie, 'app://desktop')).toThrow(AuthConfigError);
  });

  it('accepts a desktop-only allowlist, with crossSiteOrigins and no allowedOrigins', () => {
    const resolved = resolveOptions(
      options({
        csrf: { secrets: [CSRF_SECRET], allowedOrigins: [], crossSiteOrigins: ['app://desktop'] },
      }),
    );

    expect(resolved.csrf.allowedOrigins).toEqual(['app://desktop']);
    expect(resolved.csrf.crossSiteOrigins).toEqual(['app://desktop']);
  });

  it('names the CSRF cookies __Host- when the session cookie is secure', async () => {
    const clock = manualClock();

    const auth = createAuth({
      allowTestHelpers: true,
      stores: memoryStores(clock),
      clock,
      password: { hasher: plainHasher(), breachCheck: false },
      secret: 'auth-secret-that-is-at-least-32-bytes-long',
      urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
      mailer: recordingMailer(),
    });

    const resHeaders = new Headers();

    await createAuthContext(options({ auth })).fetch({
      req: new Request(ORIGIN),
      resHeaders,
    });

    const names = resHeaders.getSetCookie().map((line) => line.split('=')[0]);

    expect(names).toEqual(['__Host-presession', '__Host-csrf']);
    expect(resHeaders.getSetCookie().every((line) => line.includes('Secure'))).toBe(true);
  });
});

describe('the request adapters', () => {
  it('reads a fetch request without a peer address as the unknown IP', async () => {
    const { auth } = await createAuthContext(options()).fetch({
      req: new Request(ORIGIN, { headers: { 'user-agent': 'ua' } }),
      resHeaders: new Headers(),
    });

    expect(auth.meta).toEqual({ ip: 'unknown', userAgent: 'ua' });
  });

  it('reads a Node request with repeated headers and keeps a cookie already set', async () => {
    const headers = new Map<string, unknown>([['set-cookie', 'theme=dark']]);

    const res = {
      getHeader: (name: string) => headers.get(name) as string | undefined,
      setHeader: (name: string, value: unknown) => headers.set(name, value),
    };

    const { auth } = await createAuthContext(options({ trustedHops: 1 })).node({
      req: {
        headers: { 'x-forwarded-for': ['203.0.113.9'], origin: [ORIGIN, 'x'] as never },
      },
      res,
    });

    expect(auth.meta).toEqual({ ip: '203.0.113.9', userAgent: '', origin: ORIGIN });
    expect((headers.get('set-cookie') as string[])[0]).toBe('theme=dark');
    expect(headers.get('set-cookie')).toHaveLength(3);
  });

  it('answers internal when resolving throws something that is not an Error', async () => {
    const env = options();
    const logged = vi.spyOn(env.auth.context.logger, 'error');

    vi.spyOn(env.auth, 'validateRequest').mockRejectedValue('down');

    await expect(
      createAuthContext(env).fetch({
        req: new Request(ORIGIN, { headers: { cookie: 'session=abc' } }),
        resHeaders: new Headers(),
      }),
    ).rejects.toThrow('internal');

    expect(logged).toHaveBeenCalledWith('auth-trpc could not resolve the request', {
      error: 'string',
    });
  });
});

describe('the auth state', () => {
  it('has no user when signed out, and loads the user once per request', async () => {
    const env = makeAuth();

    const signedOut = await createAuthContext(options({ auth: env.auth })).fetch({
      req: new Request(ORIGIN),
      resHeaders: new Headers(),
    });

    await expect(signedOut.auth.user()).resolves.toBeNull();

    await env.auth.register({ email: EMAIL, password: PASSWORD, meta: { ip: '::1' } });

    const login = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: { ip: '::1' } });

    if (!login.ok || login.value.kind !== 'session') throw new Error('no session');

    const find = vi.spyOn(env.stores.users, 'findById');

    const signedIn = await createAuthContext(options({ auth: env.auth })).fetch({
      req: new Request(ORIGIN, { headers: { cookie: `session=${login.value.session.token}` } }),
      resHeaders: new Headers(),
    });

    await signedIn.auth.user();
    await signedIn.auth.user();
    expect(find).toHaveBeenCalledTimes(1);
  });
});

describe('the cookie writers', () => {
  const issued = { cookie: {}, deviceCookie: {}, session: { id: 's' } } as never;

  it('refuse on ctx.auth itself, before writing anything or signing out', async () => {
    const env = makeAuth();
    const logout = vi.spyOn(env.auth, 'logout');
    const resHeaders = new Headers();

    const { auth } = await createAuthContext(options({ auth: env.auth })).fetch({
      req: new Request(ORIGIN, { method: 'POST' }),
      resHeaders,
    });

    // Not on the type: untyped code (or a cast) reaches the refusals.
    const untyped = auth as unknown as AuthWriter;

    expect(() => untyped.setSession(issued)).toThrow(AuthConfigError);
    expect(() => untyped.clearSession({} as never)).toThrow(/marked writesCookies/u);
    expect(() => untyped.signOut()).toThrow(AuthConfigError);
    expect(logout).not.toHaveBeenCalled();
    expect(resHeaders.getSetCookie()).toEqual([]);
  });

  it('come only through writesCookies, as a view that leaves ctx.auth unchanged', async () => {
    const middleware = new WritesCookiesMiddleware();
    const resHeaders = new Headers();
    const ctx = await trustedContext({}, resHeaders);
    let handed: { auth: AuthWriter } | undefined;

    await middleware.use({
      ctx,
      type: 'mutation',
      next: async (opts) => {
        handed = opts?.ctx as { auth: AuthWriter };

        return Promise.resolve('ran');
      },
    });

    expect(handed?.auth.meta).toBe(ctx.auth.meta);

    const cleared = handed?.auth.clearSession({
      name: 'session',
      value: '',
      attributes: { httpOnly: true, secure: false, sameSite: 'lax', path: '/', maxAge: 0 },
    });

    // The blank session cookie, a fresh pre-session and a CSRF cookie bound to it.
    const written = resHeaders.getSetCookie().map((line) => line.split('=')[0]);

    expect(written).toEqual(['session', 'presession', 'csrf']);
    expect(resHeaders.getSetCookie()[2]).toContain(`csrf=${cleared?.csrfToken ?? 'missing'}`);
    expect(() => (ctx.auth as unknown as AuthWriter).setSession(issued)).toThrow(AuthConfigError);

    // On a streamed batch the procedure never runs.
    const next = vi.fn(async () => Promise.resolve('ran'));

    await expect(
      middleware.use({
        ctx: await trustedContext({ 'trpc-accept': 'application/jsonl' }),
        type: 'mutation',
        next,
      }),
    ).rejects.toThrow(/httpBatchLink or httpLink/u);

    // Nor on a subscription, whose response is a stream as well.
    await expect(middleware.use({ ctx, type: 'subscription', next })).rejects.toThrow(
      /cannot mark a procedure of type subscription: its response is a stream/u,
    );

    // Nor on a query, which skips the CSRF check (A104), nor on any type tRPC
    // might add that is not a mutation.
    await expect(middleware.use({ ctx, type: 'query', next })).rejects.toThrow(
      /cannot mark a procedure of type query: a query skips the CSRF check/u,
    );

    await expect(middleware.use({ ctx, type: 'unknown', next })).rejects.toThrow(
      /cannot mark a procedure of type unknown: only a mutation passes the CSRF check/u,
    );

    expect(next).not.toHaveBeenCalled();
  });

  it('let one procedure per request write, and only once', async () => {
    const resHeaders = new Headers();
    const ctx = await trustedContext({}, resHeaders);

    const middleware = new WritesCookiesMiddleware();
    let writer: AuthWriter | undefined;

    await middleware.use({
      ctx,
      type: 'mutation',
      next: async (opts) => {
        writer = (opts?.ctx as { auth: AuthWriter }).auth;

        return Promise.resolve('ran');
      },
    });

    // A second marked procedure in the same request is refused before it runs.
    const next = vi.fn(async () => Promise.resolve('ran'));

    await expect(middleware.use({ ctx, type: 'mutation', next })).rejects.toThrow(
      /already has one/u,
    );

    expect(next).not.toHaveBeenCalled();

    // And the writers themselves write once: a second call throws before writing.
    const blank = {
      name: 'session',
      value: '',
      attributes: { httpOnly: true, secure: false, sameSite: 'lax', path: '/', maxAge: 0 },
    } as const;

    writer?.clearSession(blank);

    const written = resHeaders.getSetCookie().length;

    expect(() => writer?.clearSession(blank)).toThrow(/already wrote/u);
    expect(() => writer?.setSession(issued)).toThrow(AuthConfigError);
    await expect(writer?.signOut()).rejects.toThrow(AuthConfigError);
    expect(resHeaders.getSetCookie()).toHaveLength(written);
  });

  it('decides streaming exactly as tRPC does', () => {
    const cases: [Record<string, string>, boolean][] = [
      [{ 'trpc-accept': 'application/jsonl' }, true],
      [{ accept: 'application/jsonl' }, true],
      [{ accept: 'text/html, application/jsonl' }, true],
      [{ accept: 'text/html,  application/jsonl ,*/*' }, true],
      // trpc-accept wins whenever present, whatever its value.
      [{ 'trpc-accept': 'application/json', accept: 'application/jsonl' }, false],
      [{ 'trpc-accept': '', accept: 'application/jsonl' }, false],
      // Case-sensitive, as in tRPC.
      [{ 'trpc-accept': 'Application/JSONL' }, false],
      [{ accept: 'Application/JSONL' }, false],
      [{ accept: 'application/jsonl;q=0.9' }, false],
      [{ accept: 'application/json' }, false],
      [{}, false],
    ];

    for (const [headers, streamed] of cases) {
      expect(
        isStreamedRequest((name) => headers[name]),
        JSON.stringify(headers),
      ).toBe(streamed);
    }
  });
});

describe('authErrorFormatter', () => {
  const shape = (stack?: string) => ({
    message: 'That name is taken',
    code: -32009,
    data: { code: 'CONFLICT', httpStatus: 409, stack },
  });

  it('keeps an app error of its own and its message, never its stack', () => {
    const error = new TRPCError({ code: 'CONFLICT', message: 'That name is taken' });

    expect(authErrorFormatter({ shape: shape('/srv/app/dist/router.js:12:7'), error })).toEqual({
      message: 'That name is taken',
      code: -32009,
      data: { code: 'CONFLICT', httpStatus: 409, auth: null, input: null },
    });
  });

  it('gives the request errors tRPC raises a fixed message, never the parser text', () => {
    for (const [code, message] of [
      ['BAD_REQUEST', 'bad_request'],
      ['PARSE_ERROR', 'parse_error'],
      ['METHOD_NOT_SUPPORTED', 'method_not_supported'],
      ['UNSUPPORTED_MEDIA_TYPE', 'unsupported_media_type'],
      ['PAYLOAD_TOO_LARGE', 'payload_too_large'],
      ['NOT_FOUND', 'not_found'],
    ] as const) {
      const error = new TRPCError({ code, message: `Unexpected token 'S', "SECRETTOKE"...` });
      const formatted = authErrorFormatter({ shape: shape('trace'), error });

      expect(formatted.message).toBe(message);
      expect(JSON.stringify(formatted)).not.toContain('SECRET');
      expect(formatted.data).not.toHaveProperty('stack');
    }
  });

  it('maps email_unverified to FORBIDDEN, matching forbidden', () => {
    expect(AUTH_ERROR_TRPC_CODES.email_unverified).toBe(AUTH_ERROR_TRPC_CODES.forbidden);
    expect(AUTH_ERROR_TRPC_CODES.email_unverified).toBe('FORBIDDEN');

    const error = toTRPCError({ code: 'email_unverified' });

    expect(error.code).toBe('FORBIDDEN');
    expect(error.message).toBe('email_unverified');
    expect(error.auth).toEqual({ code: 'email_unverified' });
  });
});

describe('the middleware bodies', () => {
  const t = initTRPC.context<{ auth: AuthState }>().create();
  const { csrf, role, rateLimited } = createAuthMiddlewares(t);

  async function contextFor(env: AuthContextOptions, method: string, headers: HeadersInit) {
    return createAuthContext(env).fetch({
      req: new Request(ORIGIN, { method, headers }),
      resHeaders: new Headers(),
    });
  }

  it('lets a query through csrf, and refuses a forged mutation', async () => {
    const router = t.router({
      read: t.procedure.use(csrf).query(() => 'read'),
      write: t.procedure.use(csrf).mutation(() => 'wrote'),
    });

    const caller = t.createCallerFactory(router)(
      await contextFor(options(), 'POST', { origin: 'https://evil.example' }),
    );

    await expect(caller.read()).resolves.toBe('read');
    await expect(caller.write()).rejects.toThrow('forbidden');
  });

  it('refuses a context it did not build, and a role check without the roles option', async () => {
    const router = t.router({
      write: t.procedure.use(csrf).mutation(() => 'wrote'),
      admin: t.procedure.use(role('admin')).query(() => 'admin'),
    });

    await expect(
      t
        .createCallerFactory(router)({ auth: null as never })
        .write(),
    ).rejects.toThrow(/createAuthContext/u);

    const env = makeAuth();

    await env.auth.register({ email: EMAIL, password: PASSWORD, meta: { ip: '::1' } });

    const login = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: { ip: '::1' } });

    if (!login.ok || login.value.kind !== 'session') throw new Error('no session');

    const ctx = await contextFor(options({ auth: env.auth }), 'GET', {
      cookie: `session=${login.value.session.token}`,
    });

    await expect(t.createCallerFactory(router)(ctx).admin()).rejects.toThrow(/roles` option/u);
  });

  it('refuses bad arguments when a middleware is made', () => {
    expect(() => role()).toThrow(/at least one role/u);
    expect(() => rateLimited('bad name')).toThrow(/Invalid rate limit name/u);
    expect(() => rateLimited('ok', { limit: 1, window: 'soon' as never })).toThrow();
  });

  it('refuses bad tiers, an unknown tier and a bad keyBy when the middlewares are made', () => {
    const tiers = (rateLimits: Record<string, unknown>) => () =>
      createAuthMiddlewares(t, { rateLimits: rateLimits as never });

    expect(tiers({ 'bad tier': { limit: 1, window: '1m' } })).toThrow(/Invalid rate limit tier/u);
    expect(tiers({ ok: { limit: 1, window: 'soon' } })).toThrow();
    expect(tiers({ ok: { limit: 1, window: '1m', keyBy: 'email' } })).toThrow(/keyBy must be/u);

    const made = createAuthMiddlewares(t, { rateLimits: { strict: { limit: 1, window: '1m' } } });

    expect(() => made.rateLimited('x', 'lax' as never)).toThrow(/Unknown rate limit tier: lax/u);
    expect(() => made.rateLimited('x', 'constructor' as never)).toThrow(/Unknown rate limit tier/u);

    expect(() => rateLimited('x', { limit: 1, window: '1m', keyBy: 'device' as never })).toThrow(
      /keyBy must be/u,
    );

    expect(() => RateLimitMiddleware('bad name')).toThrow(/Invalid rate limit name/u);
  });

  it('refuses a tier or rule whose limit or window would refuse every call or never count', () => {
    const tiers = (rateLimits: unknown) => () =>
      createAuthMiddlewares(t, { rateLimits: rateLimits as never });

    // `Number(undefined)` from the environment, zero, a fraction, a string.
    for (const limit of [Number.NaN, 0, -1, 1.5, '5', undefined]) {
      expect(tiers({ ok: { limit, window: '1m' } })).toThrow(
        'Rate limit tier ok: limit must be a whole number of at least 1',
      );

      expect(() => rateLimited('x', { limit, window: '1m' } as never)).toThrow(
        'Rate limit x: limit must be a whole number of at least 1',
      );
    }

    for (const window of [0, 'soon', Number.NaN, undefined])
      expect(tiers({ ok: { limit: 1, window } })).toThrow(
        'Rate limit tier ok: window must be a duration longer than zero',
      );

    for (const rule of [5, 'strict', null])
      expect(tiers({ ok: rule })).toThrow('Rate limit tier ok must be a { limit, window } rule');

    expect(tiers('strict')).toThrow('rateLimits must be an object of named rules');
    expect(tiers(null)).not.toThrow();
    expect(() => createAuthMiddlewares(t, null as never)).not.toThrow();
  });

  it('picks the named tier, then the tier named like the limit, then default, then 10 a minute', async () => {
    const env = options();
    const hit = vi.spyOn(env.auth.context.throttle, 'hit');

    const made = createAuthMiddlewares(t, {
      rateLimits: {
        default: { limit: 5, window: '1m' },
        search: { limit: 30, window: '1m' },
        strict: { limit: 2, window: '1h', keyBy: 'user' },
      },
    });

    const router = t.router({
      named: t.procedure.use(made.rateLimited('export', 'strict')).query(() => 1),
      byName: t.procedure.use(made.rateLimited('search')).query(() => 1),
      fallback: t.procedure.use(made.rateLimited('other')).query(() => 1),
      own: t.procedure.use(made.rateLimited('search', { limit: 7, window: '1m' })).query(() => 1),
      plain: t.procedure.use(rateLimited('plain')).query(() => 1),
    });

    const caller = t.createCallerFactory(router)(await contextFor(env, 'GET', {}));

    for (const call of [caller.named, caller.byName, caller.fallback, caller.own, caller.plain]) {
      await call();
    }

    // No address resolved: the caller is keyed on the core's key for `unknown`.
    const unknown = rateLimitIpKey('unknown');

    // The counter store sees the window and limit only, never `keyBy`.
    expect(hit.mock.calls).toEqual([
      [`trpc:export:${unknown}`, { limit: 2, window: '1h' }],
      [`trpc:search:${unknown}`, { limit: 30, window: '1m' }],
      [`trpc:other:${unknown}`, { limit: 5, window: '1m' }],
      [`trpc:search:${unknown}`, { limit: 7, window: '1m' }],
      [`trpc:plain:${unknown}`, { limit: 10, window: '1m' }],
    ]);
  });

  it('keys an anonymous caller on the canonical address and its IPv6 /64', async () => {
    const env = options({ trustedHops: 1 });
    const hit = vi.spyOn(env.auth.context.throttle, 'hit');
    const router = t.router({ q: t.procedure.use(rateLimited('q')).query(() => 1) });
    const sent = ['2001:DB8:1:2::a', '2001:db8:1:2:ffff::b', '::ffff:203.0.113.9', '203.0.113.9'];

    for (const ip of sent) {
      const ctx = await contextFor(env, 'GET', { 'x-forwarded-for': ip });

      await t.createCallerFactory(router)(ctx).q();
    }

    expect(hit.mock.calls.map(([key]) => key)).toEqual([
      'trpc:q:2001:db8:1:2::/64',
      'trpc:q:2001:db8:1:2::/64',
      'trpc:q:203.0.113.9',
      'trpc:q:203.0.113.9',
    ]);
  });

  it('keys an anonymous caller with the default /64 when a stand-in throttle has no ipKey', async () => {
    const real = options({ trustedHops: 1 });

    const hit = vi.fn(async (_scope: string) => ({
      allowed: true,
      count: 1,
      retryAfterSeconds: 0,
      firstRefusal: false,
    }));

    const auth = { ...real.auth, context: { ...real.auth.context, throttle: { hit } } };
    const env = { ...real, auth } as AuthContextOptions;
    const router = t.router({ q: t.procedure.use(rateLimited('q')).query(() => 1) });
    const ctx = await contextFor(env, 'GET', { 'x-forwarded-for': '2001:db8:1:2::a' });

    await t.createCallerFactory(router)(ctx).q();

    expect(hit.mock.calls.map(([key]) => key)).toEqual(['trpc:q:2001:db8:1:2::/64']);
  });

  it('skips an exempt procedure in the nestjs-trpc class too, and counts the rest', async () => {
    const env = options();
    const ctx = await contextFor(env, 'GET', {});
    const next = () => Promise.resolve('ran');
    const Limited = RateLimitMiddleware('nest-exempt', { limit: 1, window: '1m', keyBy: 'user' });
    const exempt = { ctx, type: 'query', meta: { rateLimit: 'exempt' }, next };

    for (let i = 0; i < 3; i += 1) await expect(new Limited().use(exempt)).resolves.toBe('ran');

    await expect(new Limited().use({ ctx, type: 'query', next })).resolves.toBe('ran');
    await expect(new Limited().use({ ctx, type: 'query', next })).rejects.toThrow('rate_limited');
  });

  it('logs a non-Error from the counter store by its type', async () => {
    const env = options();
    const logged = vi.spyOn(env.auth.context.logger, 'error');

    vi.spyOn(env.auth.context.throttle, 'hit').mockRejectedValue('down');

    const router = t.router({ ping: t.procedure.use(rateLimited('ping')).query(() => 'pong') });
    const caller = t.createCallerFactory(router)(await contextFor(env, 'GET', {}));

    await expect(caller.ping()).rejects.toThrow('internal');

    expect(logged).toHaveBeenCalledWith('auth-trpc rate limit could not count the call', {
      limit: 'ping',
      error: 'string',
    });
  });

  it('runs the same bodies as nestjs-trpc classes', async () => {
    const ctx = await contextFor(options(), 'POST', {});
    const next = () => Promise.resolve('ran');

    await expect(new CsrfMiddleware().use({ ctx, type: 'query', next })).resolves.toBe('ran');

    await expect(new CsrfMiddleware().use({ ctx, type: 'mutation', next })).rejects.toThrow(
      'forbidden',
    );

    await expect(new AuthedMiddleware().use({ ctx, type: 'query', next })).rejects.toThrow(
      'session_expired',
    );
  });
});

describe('the schema walker', () => {
  it('walks a recursive schema once', () => {
    interface Node {
      token?: string | undefined;
      children: Node[];
    }

    const node: z.ZodType<Node> = z.lazy(() =>
      z.object({ token: z.string().optional(), children: z.array(node) }),
    );

    expect(secretKeys(node)).toEqual(['token']);
  });

  it('gives up on a child it cannot read', () => {
    const schema = { _zod: { def: { type: 'object', shape: { inner: { not: 'zod' } } } } };

    expect(secretKeys(schema)).toBeNull();
  });
});

describe('trusted proxies by address and the client IP header', () => {
  const nodeMeta = async (
    overrides: Partial<AuthContextOptions>,
    remoteAddress: string,
    headers: Record<string, string>,
  ) => {
    const res = { getHeader: () => undefined, setHeader: () => undefined };

    const { auth } = await createAuthContext(options(overrides)).node({
      req: { headers, socket: { remoteAddress } },
      res,
    });

    return auth.meta.ip;
  };

  it('refuses an unknown preset and X-Forwarded-For as the header at boot', () => {
    expect(() => createAuthContext(options({ trustedHops: ['localhost'] }))).toThrow(
      AuthConfigError,
    );

    expect(() =>
      createAuthContext(options({ trustedHops: ['loopback'], clientIpHeader: 'X-Forwarded-For' })),
    ).toThrow(AuthConfigError);

    // A hop count never checks the socket, so a direct client could set the header.
    expect(() =>
      createAuthContext(options({ trustedHops: 1, clientIpHeader: 'cf-connecting-ip' })),
    ).toThrow(/list of your edge/u);
  });

  it('reads the header on the Node adapters only through a trusted proxy', async () => {
    const trust = { trustedHops: ['uniquelocal'], clientIpHeader: 'CF-Connecting-IP' };

    expect(await nodeMeta(trust, '10.0.0.2', { 'cf-connecting-ip': '198.51.100.7' })).toBe(
      '198.51.100.7',
    );

    expect(await nodeMeta(trust, '203.0.113.50', { 'cf-connecting-ip': '198.51.100.7' })).toBe(
      '203.0.113.50',
    );

    expect(
      await nodeMeta(trust, '10.0.0.2', {
        'cf-connecting-ip': '198.51.100.7, 198.51.100.8',
        'x-forwarded-for': '203.0.113.9',
      }),
    ).toBe('203.0.113.9');
  });

  it('reads the header on the fetch adapter only from a trusted peer address', async () => {
    const context = createAuthContext(
      options({ trustedHops: ['loopback'], clientIpHeader: 'cf-connecting-ip' }),
    );

    const ip = async (remoteAddress: string) =>
      (
        await context.fetch(
          {
            req: new Request(ORIGIN, { headers: { 'cf-connecting-ip': '198.51.100.7' } }),
            resHeaders: new Headers(),
          },
          { remoteAddress },
        )
      ).auth.meta.ip;

    expect(await ip('127.0.0.1')).toBe('198.51.100.7');
    expect(await ip('203.0.113.50')).toBe('203.0.113.50');
  });
});

/**
 * Two app instances over shared stores behind `adoptLegacySessions`, as two
 * processes would be, with a session store whose writes land 300 ms later
 * (a slow database), longer than the wrapper's wait for a racing request.
 */
async function racingInstances() {
  const clock = manualClock();
  const stores = memoryStores(clock);

  // A user the store holds: validation refuses a session of a user that is not there.
  const user = await stores.users.create({
    email: 'legacy@example.com' as NormalizedEmail,
    passwordHash: null,
  });

  const userId = user?.id ?? '';
  const rows = new Map<string, LegacySession>();

  const take = async (id: string) => {
    const row = rows.get(id) ?? null;

    rows.delete(id);

    return row;
  };

  const slow: SessionStore = {
    create: async (session, ttlMs) => {
      await new Promise<void>((resolve) => setTimeout(resolve, 300));
      await stores.sessions.create(session, ttlMs);
    },
    get: (id) => stores.sessions.get(id),
    touch: (session) => stores.sessions.touch(session),
    delete: (userId, ids) => stores.sessions.delete(userId, ids),
    listByUser: (userId) => stores.sessions.listByUser(userId),
    getEpoch: (userId) => stores.sessions.getEpoch(userId),
    bumpEpoch: (userId) => stores.sessions.bumpEpoch(userId),
  };

  const instance = () =>
    createAuth({
      allowTestHelpers: true,
      stores: { ...stores, sessions: adoptLegacySessions(slow, { take, maxTtl: '30d', clock }) },
      clock,
      password: { hasher: plainHasher(), breachCheck: false },
      secret: 'auth-secret-that-is-at-least-32-bytes-long',
      urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
      mailer: recordingMailer(),
    });

  /** A legacy row for a new cookie token; `expired` makes it one the wrapper drops. */
  const legacyToken = (expired = false) => {
    const token = generateToken();
    const now = clock.now();

    rows.set(sha256Hex(token), {
      userId,
      createdAt: now - 60_000,
      authenticatedAt: now - 60_000,
      lastActiveAt: now - 60_000,
      expiresAt: expired ? now : now + 86_400_000,
      idleTimeoutMs: 86_400_000,
      rememberMe: true,
    });

    return token;
  };

  return { first: instance(), second: instance(), legacyToken };
}

type RacingAuth = Awaited<ReturnType<typeof racingInstances>>['first'];

describe('a session another instance is still adopting', () => {
  async function get(auth: RacingAuth, token: string) {
    const resHeaders = new Headers();

    await createAuthContext(options({ auth })).fetch({
      req: new Request(ORIGIN, { headers: { cookie: `${auth.cookieName}=${token}` } }),
      resHeaders,
    });

    return resHeaders.getSetCookie().some((line) => line.startsWith(`${auth.cookieName}=;`));
  }

  it('keeps the cookie of the request that lost the race, and clears a dead one', async () => {
    const { first, second, legacyToken } = await racingInstances();
    const token = legacyToken();
    const validate = vi.spyOn(second, 'validateRequest');

    // The loser is refused (its wait is shorter than the winner's write) but keeps its cookie.
    const [wonCleared, lostCleared] = await Promise.all([get(first, token), get(second, token)]);

    expect(await validate.mock.results[0]?.value).toMatchObject({
      ok: false,
      reason: 'session_adopting',
    });

    expect(await second.validateRequest({ token })).toMatchObject({ ok: true });
    expect([wonCleared, lostCleared]).toEqual([false, false]);

    // A malformed token, and a legacy record the wrapper drops, still clear it.
    expect(await get(second, 'not-a-token')).toBe(true);
    expect(await get(second, legacyToken(true))).toBe(true);
  });
});

describe('subscription revalidation', () => {
  it('refuses a revalidateSubscriptions that is not a duration or false at boot', () => {
    for (const bad of ['30 seconds', -1, Number.NaN] as never[]) {
      expect(() => createAuthContext(options({ revalidateSubscriptions: bad }))).toThrow(
        /revalidateSubscriptions must be a duration/u,
      );
    }
  });

  async function signedIn(
    revalidateSubscriptions: Duration,
    beforeContext?: (env: ReturnType<typeof makeAuth>) => void,
  ) {
    const env = makeAuth();

    await env.auth.register({ email: EMAIL, password: PASSWORD, meta: { ip: '203.0.113.1' } });

    const login = await env.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: { ip: '203.0.113.1' },
    });

    if (!login.ok || login.value.kind !== 'session') throw new Error('could not sign in');

    const { cookie } = login.value.session;

    beforeContext?.(env);

    const ctx = await createAuthContext(options({ auth: env.auth, revalidateSubscriptions })).fetch(
      {
        req: new Request(`${ORIGIN}/trpc/ticks`, {
          headers: { cookie: `${cookie.name}=${cookie.value}` },
        }),
        resHeaders: new Headers(),
      },
    );

    return { env, ctx, token: cookie.value };
  }

  it('reads an observable without a signal (a guard: tRPC and nestjs-trpc pass one) and ends it on revocation', async () => {
    const { env, ctx, token } = await signedIn(0);
    const { observable } = await import('@trpc/server/observable');
    let emit: ((value: number) => void) | undefined;

    const source = observable<number>((observer) => {
      emit = (value) => observer.next(value);
    });

    const result = await new AuthedMiddleware().use({
      ctx,
      type: 'subscription',
      next: async () => ({ ok: true as const, data: source }),
    });

    const iterator = (result.data as unknown as AsyncIterable<number>)[Symbol.asyncIterator]();

    emit?.(1);
    expect(await iterator.next()).toEqual({ value: 1, done: false });

    await env.auth.logout({ token, meta: { ip: '203.0.113.1' } });
    emit?.(2);
    await expect(iterator.next()).rejects.toThrow('session_expired');
  });

  it('counts each check from when it started, so a slow check never stretches the bound', async () => {
    const SECOND = 1000;
    let token = '';

    // Every validation takes five seconds on the fake clock, the context's too.
    const { env, ctx } = await signedIn('30s', ({ auth, clock }) => {
      const validate = auth.validateRequest.bind(auth);

      vi.spyOn(auth, 'validateRequest').mockImplementation(async (input) => {
        token = input.token ?? '';

        const result = await validate(input);

        clock.advance(5 * SECOND);

        return result;
      });
    });

    const validate = vi.mocked(env.auth.validateRequest);
    const start = env.clock.now() - 5 * SECOND;
    const at = (seconds: number) => env.clock.set(start + seconds * SECOND);
    const feed: number[] = [];
    let wake: (() => void) | undefined;

    async function* ticks() {
      for (;;) {
        const next = feed.shift();

        if (next !== undefined) yield next;
        else await new Promise<void>((resolve) => (wake = resolve));
      }
    }

    const push = (value: number) => {
      feed.push(value);
      wake?.();
    };

    const result = await new AuthedMiddleware().use({
      ctx,
      type: 'subscription',
      next: async () => ({ ok: true as const, data: ticks() }),
    });

    const iterator = (result.data as AsyncIterable<number>)[Symbol.asyncIterator]();

    // The context's check started at 0 and ended at 5: at 30 the bound has passed.
    at(30);
    push(1);
    expect(await iterator.next()).toEqual({ value: 1, done: false });
    expect(validate).toHaveBeenCalledTimes(2);

    // That check started at 30 and ended at 35; the session is revoked at 32.
    at(32);
    validate.mockRestore();
    await env.auth.logout({ token, meta: { ip: '203.0.113.1' } });

    // 34 seconds after the last check that saw the session live started.
    at(64);
    push(2);
    await expect(iterator.next()).rejects.toThrow('session_expired');
  });

  it('passes a refused call and a non-stream value through as they are', async () => {
    const { ctx } = await signedIn('30s');
    const refused = { ok: false as const, error: new Error('refused') };
    const plain = { ok: true as const, data: 42 };

    for (const value of [refused, plain]) {
      await expect(
        new AuthedMiddleware().use({ ctx, type: 'subscription', next: async () => value }),
      ).resolves.toBe(value);
    }
  });

  it('logs the type of a store failure that is not an Error', async () => {
    const { env, ctx } = await signedIn(0);
    const logged = vi.spyOn(env.auth.context.logger, 'error');

    async function* ticks() {
      yield 1;
    }

    const result = await new AuthedMiddleware().use({
      ctx,
      type: 'subscription',
      next: async () => ({ ok: true as const, data: ticks() }),
    });

    vi.spyOn(env.auth, 'validateRequest').mockRejectedValue('down');

    const iterator = (result.data as AsyncIterable<number>)[Symbol.asyncIterator]();

    await expect(iterator.next()).rejects.toThrow('internal');

    expect(logged).toHaveBeenCalledWith('auth-trpc could not revalidate a subscription', {
      error: 'string',
    });
  });
});

describe('the reset inspection schemas', () => {
  it('keeps the link token out of a query', () => {
    const t = initTRPC.create();

    const router = t.router({
      inspect: t.procedure.input(inspectPasswordResetInput).query(() => null),
    });

    expect(findSecretQueries(router)).toEqual([
      { path: 'inspect', problem: 'secret_in_query', keys: ['token'] },
    ]);
  });

  it('parses an inspection and drops anything extra', () => {
    const parsed = resetInspectionOutput.parse({
      userId: 'u1',
      email: EMAIL,
      tenantId: 't1',
      expiresAt: 1,
      secondFactorRequired: true,
    });

    expect(parsed).toEqual({
      userId: 'u1',
      email: EMAIL,
      expiresAt: 1,
      secondFactorRequired: true,
    });
  });
});

describe('resendEmailVerificationInput', () => {
  it('takes an address and an optional captcha token, and caps the address', () => {
    expect(resendEmailVerificationInput.parse({ email: EMAIL, extra: 1 })).toEqual({
      email: EMAIL,
    });

    expect(
      resendEmailVerificationInput.safeParse({ email: EMAIL, captchaToken: 'token' }).success,
    ).toBe(true);

    expect(resendEmailVerificationInput.safeParse({ email: 'a'.repeat(321) }).success).toBe(false);
  });
});
