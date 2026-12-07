// The edges of each decision the adapter makes, one by one: the exact
// errors a misconfiguration gets, the boundaries of the guards, the cookies
// and headers on every answer, and what the proxy forwards. The mutation
// run (`bun run test:mutation`) holds these to account.
import { AuthConfigError, type SessionCookieConfig } from '@noctcore/auth';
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
