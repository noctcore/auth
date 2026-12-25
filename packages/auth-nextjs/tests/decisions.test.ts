// The edges of each decision the adapter makes, one by one: the exact
// errors a misconfiguration gets, the boundaries of the guards, the cookies
// and headers on every answer, and what the proxy forwards. The mutation
// run (`bun run test:mutation`) holds these to account.
import { AuthConfigError, type CookieSpec, type SessionCookieConfig } from '@noctcore/auth';
import { NextRequest } from 'next/server';
import { describe, expect, it, vi } from 'vitest';
import { createNextAuth, type NextAuthOptions } from '../src';
import { requestMeta, toNextCookie } from '../src/scope';
import {
  Browser,
  CSRF_SECRET,
  issue,
  makeAuth,
  ORIGIN,
  roles,
  setup,
  type TestAuth,
} from './support';

const csrf = { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] };

const boot = (overrides: Record<string, unknown>, auth: TestAuth = makeAuth().auth) =>
  createNextAuth({ auth, trustedHops: 0, csrf, ...overrides } as unknown as NextAuthOptions);

/** A browser holding a valid pre-session and CSRF cookie. */
async function visited(next: ReturnType<typeof setup>['next']): Promise<Browser> {
  const browser = new Browser();

  await browser.fetch(next.route(() => new Response('page'), { session: 'optional' }));

  return browser;
}

describe('startup errors say what to fix', () => {
  it('names each bad option', () => {
    expect(() => boot({ auth: {} })).toThrow(
      'createNextAuth needs the createAuth(...) result as `auth`',
    );

    expect(() => boot({ roles: 'admin' })).toThrow('roles must be a function of the user');

    expect(() => boot({ trustedHops: 1.5 })).toThrow(
      'trustedHops must be a whole number of proxies from 0 to 16',
    );

    expect(() => boot({ csrf: { ...csrf, fieldName: 'a b' } })).toThrow(
      'csrf.fieldName must be letters, digits, `_` and `-`',
    );
  });

  it('never calls an app SameSite function at startup', () => {
    const sameSite = vi.fn(() => 'lax' as const);
    const { auth } = makeAuth({ secure: false, sameSite } as SessionCookieConfig);

    boot({}, auth);
    expect(sameSite).not.toHaveBeenCalled();
  });

  it('names each bad guard option where the action or route is defined', () => {
    const { next } = setup();
    const body = () => 'ran';
    const noRoles = boot({});

    for (const role of [5, [], ['admin', 3]]) {
      expect(() => next.action(body, { role } as never)).toThrow(
        'role must be a role name or a non-empty list of role names',
      );
    }

    expect(() => noRoles.action(body, { role: 'admin' })).toThrow(
      'A role check needs the `roles` option of createNextAuth',
    );

    for (const freshAuth of ['0s', 'soon', 0]) {
      expect(() => next.route(() => new Response(''), { freshAuth } as never)).toThrow(
        'freshAuth must be true or a duration longer than zero',
      );
    }
  });

  it('refuses an optional session with a role or a fresh-auth requirement', () => {
    const { next } = setup();

    const message =
      'An optional session cannot require a role or fresh authentication: a caller without one would get through';

    expect(() => next.action(() => 'ran', { session: 'optional', role: 'admin' })).toThrow(message);

    expect(() =>
      next.route(() => new Response(''), { session: 'optional', freshAuth: true }),
    ).toThrow(message);

    expect(() =>
      next.action(() => 'ran', { session: 'optional', allowEnrollment: true }),
    ).not.toThrow(AuthConfigError);
  });
});

describe('guards at their boundaries', () => {
  it('lets a password proof exactly as old as the window through, and not a millisecond older', async () => {
    const { auth, clock, next } = setup();
    const browser = new Browser();

    browser.hold(await issue(auth));
    clock.advance(5 * 60_000);

    expect(await browser.render(() => next.requireSession({ freshAuth: '5m' }))).toMatchObject({
      ok: true,
    });

    clock.advance(1);

    expect(await browser.render(() => next.requireSession({ freshAuth: '5m' }))).toEqual({
      ok: false,
      code: 'fresh_auth_required',
    });
  });

  it('gives an optional action the caller when there is one', async () => {
    const { auth, next } = setup();
    const browser = new Browser();

    // Signed in first, so the CSRF cookie the GET hands out is bound to the session.
    browser.hold(await issue(auth));
    await browser.fetch(next.route(() => new Response('page')));

    const whoami = next.action(({ signedIn }, _form: FormData) => signedIn?.user.email ?? null, {
      session: 'optional',
    });

    expect(await browser.act(whoami, [browser.form()])).toBe('ada@example.com');
  });

  it('accepts a role from a list', async () => {
    const { auth, next } = setup();
    const browser = new Browser();
    const issued = await issue(auth);

    browser.hold(issued);
    roles.set(issued.session.userId, ['editor']);

    expect(await browser.render(() => next.requireRole(['admin', 'editor']))).toMatchObject({
      ok: true,
    });
  });
});

describe('the CSRF token from a form', () => {
  it('refuses a file where the token should be, as forbidden', async () => {
    const { next } = setup();
    const browser = await visited(next);
    const form = new FormData();

    form.set('csrf_token', new File([browser.cookie('csrf') ?? ''], 'token.txt'));

    const guarded = next.action((_context, _form: FormData) => 'ran', { session: 'optional' });

    expect(await browser.act(guarded, [form])).toEqual({ ok: false, code: 'forbidden' });
  });
});

describe('what the logs say', () => {
  it('names the step that failed, and only the error type', async () => {
    const { auth } = setup();
    const issued = await issue(auth);
    const error = vi.fn();

    const broken = {
      ...auth,
      validateRequest: () => Promise.reject(new TypeError(issued.token)),
      context: { ...auth.context, logger: { error } },
    };

    const { next } = setup({ auth: broken } as Partial<NextAuthOptions>);
    const browser = new Browser();

    browser.hold(issued);

    await browser.act(
      next.action(() => 'ran', { csrf: 'origin' }),
      [],
    );

    await browser.render(() => next.getSession());

    expect(error.mock.calls).toEqual([
      ['Could not check the request', { error: 'TypeError' }],
      ['Could not read the session', { error: 'TypeError' }],
    ]);
  });
});

describe('route answers', () => {
  it('marks every answer private, no-store', async () => {
    const { next } = setup();

    const response = await new Browser().fetch(
      next.route(() => new Response('ok', { headers: { 'cache-control': 'public, max-age=60' } }), {
        session: 'optional',
      }),
    );

    expect(response.headers.get('cache-control')).toBe('private, no-store');
  });

  it('hands cookies out on a safe method only', async () => {
    const { next } = setup();
    const browser = new Browser();

    const response = await browser.fetch(
      next.route(() => new Response('ok'), { session: 'optional', csrf: 'origin' }),
      'POST',
    );

    expect(response.status).toBe(200);
    expect(response.headers.getSetCookie()).toEqual([]);
  });

  it('clears a refused session cookie with the core attributes and an empty value', async () => {
    const { next } = setup();
    const browser = new Browser();

    browser.cookies.set('session', 'not-a-live-session-token-at-all');

    const response = await browser.fetch(
      next.route(() => new Response('ok'), { session: 'optional' }),
    );

    const cleared = response.headers.getSetCookie().find((line) => line.startsWith('session='));

    expect(cleared?.split(';').map((part) => part.trim())).toEqual(
      expect.arrayContaining(['session=', 'Max-Age=0', 'Path=/', 'HttpOnly', 'SameSite=Lax']),
    );
  });
});

describe('request details', () => {
  it('leaves origin out of the meta when the request sent none', () => {
    const meta = requestMeta({ header: () => undefined, cookieHeader: null }, 0);

    expect(meta).toStrictEqual({ ip: 'unknown', userAgent: '' });
  });

  it('leaves Max-Age off a session cookie that has none', () => {
    const attributes = { httpOnly: true, secure: true, sameSite: 'lax', path: '/' } as const;

    expect(toNextCookie({ name: 'a', value: 'b', attributes })).toStrictEqual(attributes);
  });
});

describe('the presence proxy', () => {
  const get = (path: string, headers: Record<string, string> = {}, method = 'GET') =>
    new NextRequest(`${ORIGIN}${path}`, { method, headers });

  it('names a bad protect list or sign-in path', () => {
    const { next } = setup();

    expect(() => next.presenceProxy({ protect: ['account'], signIn: '/login' })).toThrow(
      'protect must be a list of paths starting with `/` and RegExps',
    );

    expect(() =>
      next.presenceProxy({ protect: ['/account'], signIn: ['/login'] as unknown as string }),
    ).toThrow('signIn must be a path on this site, such as `/login`');
  });

  it('refuses a RegExp rule whose g or y flag would carry lastIndex from one request to the next', () => {
    const { next } = setup();

    for (const rule of [/^\/account/gu, /\/account/uy])
      expect(() => next.presenceProxy({ protect: [rule], signIn: '/login' })).toThrow(
        'A protect RegExp cannot use the g or y flag: test() would resume from the last match',
      );

    // Without the check the second request on the same path would slip past the rule.
    const proxy = next.presenceProxy({ protect: [/^\/account/iu], signIn: '/login' });

    expect(proxy(get('/account')).status).toBe(307);
    expect(proxy(get('/account')).status).toBe(307);
  });

  it('sends a form post to the sign-in page as a GET, and keeps the redirect out of caches', () => {
    const { next } = setup();
    const proxy = next.presenceProxy({ protect: ['/account'], signIn: '/login' });
    const posted = proxy(get('/account', {}, 'POST'));
    const visited = proxy(get('/account'));

    expect(posted.status).toBe(303);
    expect(visited.status).toBe(307);
    expect(posted.headers.get('cache-control')).toBe('private, no-store');
    expect(visited.headers.get('cache-control')).toBe('private, no-store');
  });

  it('forwards the request cookies with the handed-out ones in place of stale copies', () => {
    const { next } = setup();
    const proxy = next.presenceProxy({ protect: [], signIn: '/login' });
    const response = proxy(get('/', { cookie: 'theme=dark; ; csrf=stale;presession=old ' }));
    const forwarded = (response.headers.get('x-middleware-request-cookie') ?? '').split('; ');

    expect(forwarded[0]).toBe('theme=dark');
    expect(forwarded).toHaveLength(3);
    expect(forwarded[1]).toMatch(/^presession=[0-9a-f]{32}$/u);
    expect(forwarded[2]).toMatch(/^csrf=\S+$/u);
    expect(forwarded).not.toContain('csrf=stale');

    const bare = proxy(get('/'));

    expect((bare.headers.get('x-middleware-request-cookie') ?? '').split('; ')).toHaveLength(2);
  });

  it('adds nothing to a request that already holds valid cookies', async () => {
    const { next } = setup();
    const browser = await visited(next);
    const proxy = next.presenceProxy({ protect: [], signIn: '/login' });
    const response = proxy(get('/', { cookie: browser.cookieHeader() }));

    expect(response.headers.get('cache-control')).toBeNull();
    expect(response.headers.getSetCookie()).toEqual([]);
  });

  it('sets the handed-out cookies with the SameSite the app picks for the request origin', () => {
    const sameSite = (origin: string | undefined) => (origin === ORIGIN ? 'strict' : 'lax');
    const { next } = setup({}, { secure: false, sameSite } as SessionCookieConfig);
    const proxy = next.presenceProxy({ protect: [], signIn: '/login' });

    const strict = proxy(get('/', { origin: ORIGIN })).headers.getSetCookie();
    const lax = proxy(get('/')).headers.getSetCookie();

    expect(strict.every((line) => line.includes('SameSite=Strict'))).toBe(true);
    expect(lax.every((line) => line.includes('SameSite=Lax'))).toBe(true);
  });
});

describe('what setCookie refuses, and what it lets through', () => {
  /** A GET through a route whose handler writes `spec`. */
  const write = (spec: CookieSpec) => {
    const { next } = setup();

    const route = next.route(
      (_request, { setCookie }) => {
        setCookie(spec);

        return new Response('written');
      },
      { session: 'optional' },
    );

    return new Browser().fetch(route);
  };

  const cookie = (
    name: string,
    value: string,
    attributes: Partial<Record<keyof CookieSpec['attributes'], unknown>> = {},
  ) =>
    ({
      name,
      value,
      attributes: {
        httpOnly: true,
        secure: false,
        sameSite: 'lax',
        path: '/',
        maxAge: 600,
        ...attributes,
      },
    }) as CookieSpec;

  it.each([
    [
      'a name',
      cookie('a b', 'v'),
      'setCookie cookie name must be letters, digits, `_` and `-` with an optional `__Host-` or `__Secure-` prefix',
    ],
    [
      'a reserved name',
      cookie('csrf', 'v'),
      'setCookie cannot write csrf: use setSession or signOut for the session, device and CSRF cookies',
    ],
    [
      'a path',
      cookie('pref', 'v', { path: 'relative' }),
      'setCookie cookie path must start with `/` and contain only printable ASCII characters without `;`',
    ],
    [
      'a sameSite',
      cookie('pref', 'v', { sameSite: 'loose' }),
      "setCookie sameSite must be 'lax', 'strict' or 'none'",
    ],
    ['a maxAge', cookie('pref', 'v', { maxAge: 1.5 }), 'setCookie maxAge must be a safe integer'],
    [
      'a value',
      cookie('pref', 'a;b'),
      'setCookie cookie value must contain no `;` or control characters',
    ],
    [
      'a DEL in the value',
      cookie('pref', 'a\u007fb'),
      'setCookie cookie value must contain no `;` or control characters',
    ],
  ])('says what is wrong with %s', async (_what, spec, message) => {
    await expect(write(spec)).rejects.toThrow(message);
  });

  it('takes a space in the value, and a space and a tilde in the path', async () => {
    const response = await write(cookie('pref', 'two words', { path: '/a b~' }));
    const line = response.headers.getSetCookie().find((header) => header.startsWith('pref='));

    expect(line).toContain('pref=two%20words');
    expect(line).toContain('Path=/a b~');
  });
});

describe('what the proxy forwards when it hands nothing out', () => {
  const proxy = () => setup().next.presenceProxy({ protect: [], signIn: '/login' });

  const post = (headers: Record<string, string> = {}) =>
    new NextRequest(`${ORIGIN}/`, { method: 'POST', headers });

  it('overrides no request header on a direct call', () => {
    const response = proxy()(post());

    expect(response.headers.get('x-middleware-override-headers')).toBeNull();
  });

  it('leaves the cookie header and the response alone when only adding headers', () => {
    const run = proxy();
    const response = run.forward(post({ cookie: 'a=1;b=2' }), { 'x-nonce': 'n' });

    expect(response.headers.get('x-middleware-request-x-nonce')).toBe('n');
    expect(response.headers.get('x-middleware-request-cookie')).toBe('a=1;b=2');
    expect(response.headers.get('cache-control')).toBeNull();

    const bare = run.forward(post(), { 'x-nonce': 'n' });

    expect(bare.headers.get('x-middleware-request-cookie')).toBeNull();
  });

  it('says what is wrong with the extra headers', () => {
    const run = proxy();

    expect(() => run.forward(post(), null as never)).toThrow(
      'requestHeaders must be a Headers instance, a record or a pair list',
    );

    expect(() => run.forward(post(), { 'bad header': '1' })).toThrow(
      'requestHeaders contains an invalid header name or value',
    );

    expect(() => run.forward(post(), { Cookie: 'x' })).toThrow(
      'presenceProxy cannot override the reserved request header "cookie"',
    );
  });
});
