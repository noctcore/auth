// Reading the session where a Server Component reads it: getSession,
// requireSession, requireRole and csrfToken, over the request `next/headers`
// sees.
import { AuthConfigError, type AuthUser } from '@noctcore/auth';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { connections, onRequest } from './next-request';
import { Browser, issue, ORIGIN, roles, setup } from './support';

describe('getSession and requireSession', () => {
  beforeEach(() => roles.clear());

  it('answers null and session_expired for a browser with no session', async () => {
    const { next } = setup();
    const browser = new Browser();

    expect(await browser.render(() => next.getSession())).toBeNull();

    expect(await browser.render(() => next.requireSession())).toEqual({
      ok: false,
      code: 'session_expired',
    });
  });

  it('names the signed-in user and session, loaded through the core', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    const signedIn = await browser.render(() => next.getSession());

    expect(signedIn?.user.email).toBe('ada@example.com');
    expect(signedIn?.session.userId).toBe(issued.session.userId);

    const required = await browser.render(() => next.requireSession());

    expect(required.ok && required.value.user.id).toBe(issued.session.userId);
  });

  it('awaits connection() on every read, so a page that reads the session is never prerendered', async () => {
    const { next } = setup();
    const browser = new Browser();
    const before = connections.count;

    await browser.render(() => next.getSession());
    await browser.render(() => next.csrfToken());

    expect(connections.count).toBe(before + 2);
  });

  it('keeps the session id off the enumerable properties, where the core flows still read it', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    const signedIn = await browser.render(() => next.getSession());

    expect(signedIn?.session.id).toBe(issued.session.id);
    expect(Object.keys(signedIn?.session ?? {})).not.toContain('id');
    expect(JSON.stringify(signedIn)).not.toContain(issued.session.id);
    expect(JSON.stringify(signedIn)).not.toContain(issued.token);
  });

  it('signs a deleted user out on the next request', async () => {
    const { auth } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    // The store no longer has the user the session names.
    const { next } = setup({
      auth: { ...auth, context: { ...auth.context, users: { findById: async () => null } } },
    });

    expect(await browser.render(() => next.getSession())).toBeNull();
  });

  it('refuses a session the core revoked (the epoch fence)', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    await auth.logout({ token: issued.token, meta: { ip: '192.0.2.1' } });

    expect(await browser.render(() => next.requireSession())).toEqual({
      ok: false,
      code: 'session_expired',
    });
  });

  it('answers internal when the store fails, logging only the error name', async () => {
    const errors: unknown[] = [];
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    const broken = setup({
      auth: {
        ...auth,
        validateRequest: () => Promise.reject(new TypeError(`store holds ${issued.token}`)),
        context: {
          ...auth.context,
          logger: { error: (_message: string, context?: unknown) => errors.push(context) },
        },
      },
    }).next;

    expect(await browser.render(() => broken.requireSession())).toEqual({
      ok: false,
      code: 'internal',
    });

    expect(await browser.render(() => broken.getSession())).toBeNull();
    expect(errors).toEqual([{ error: 'TypeError' }, { error: 'TypeError' }]);
    expect(JSON.stringify(errors)).not.toContain(issued.token);

    const odd = setup({
      auth: {
        ...auth,
        validateRequest: vi.fn().mockRejectedValue('not an error'),
        context: {
          ...auth.context,
          logger: { error: (_message: string, context?: unknown) => errors.push(context) },
        },
      },
    }).next;

    await browser.render(() => odd.getSession());
    expect(errors.at(-1)).toEqual({ error: 'string' });
    void next;
  });
});

describe('requireRole and the guard options', () => {
  beforeEach(() => roles.clear());

  it('checks the role on every request, so a role taken away is gone at once', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);
    roles.set(issued.session.userId, ['admin']);

    expect((await browser.render(() => next.requireRole('admin'))).ok).toBe(true);
    expect((await browser.render(() => next.requireRole(['owner', 'admin']))).ok).toBe(true);

    roles.set(issued.session.userId, []);

    expect(await browser.render(() => next.requireRole('admin'))).toEqual({
      ok: false,
      code: 'forbidden',
    });
  });

  it('refuses a stale proof with fresh_auth_required, by the core window and a narrower one', async () => {
    const { auth, clock, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    expect((await browser.render(() => next.requireSession({ freshAuth: '5m' }))).ok).toBe(true);
    expect((await browser.render(() => next.requireSession({ freshAuth: true }))).ok).toBe(true);

    clock.advance(10 * 60 * 1000);

    expect(await browser.render(() => next.requireSession({ freshAuth: '5m' }))).toEqual({
      ok: false,
      code: 'fresh_auth_required',
    });

    clock.advance(24 * 60 * 60 * 1000);

    expect(await browser.render(() => next.requireSession({ freshAuth: true }))).toMatchObject({
      ok: false,
    });
  });

  it('keeps an enrollment-only session to the pages that allow it', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const browser = new Browser();

    browser.hold(issued);

    const enrollmentOnly = setup({
      auth: {
        ...auth,
        validateRequest: async (input) => {
          const result = await auth.validateRequest(input);

          return result.ok
            ? { ok: true, value: { ...result.value, twoFactor: { state: 'enrollment-only' } } }
            : result;
        },
      },
    }).next;

    expect(await browser.render(() => enrollmentOnly.requireSession())).toEqual({
      ok: false,
      code: 'two_factor_enrollment_required',
    });

    expect(
      (await browser.render(() => enrollmentOnly.requireSession({ allowEnrollment: true }))).ok,
    ).toBe(true);

    void next;
  });

  it('throws an AuthConfigError for a role check without roles or a bad window', async () => {
    const { auth } = setup();
    const { next } = setup({ auth, roles: undefined } as never);
    const browser = new Browser();

    await expect(browser.render(() => next.requireRole('admin'))).rejects.toThrow(AuthConfigError);
    await expect(browser.render(() => next.requireRole([]))).rejects.toThrow(AuthConfigError);

    await expect(
      browser.render(() => next.requireSession({ role: [1] as unknown as string[] })),
    ).rejects.toThrow(AuthConfigError);

    await expect(
      browser.render(() => next.requireSession({ freshAuth: 'soon' as never })),
    ).rejects.toThrow(AuthConfigError);

    await expect(browser.render(() => next.requireSession({ freshAuth: '0s' }))).rejects.toThrow(
      AuthConfigError,
    );
  });

  it('hands the roles function the loaded user', async () => {
    const seen: AuthUser[] = [];
    const { auth } = setup();
    const issued = await issue(auth);

    const { next } = setup({
      auth,
      roles: (user: AuthUser) => {
        seen.push(user);

        return ['x'];
      },
    });

    const browser = new Browser();

    browser.hold(issued);
    await browser.render(() => next.requireRole('x'));

    expect(seen.map((user) => user.email)).toEqual(['ada@example.com']);
  });
});

describe('csrfToken', () => {
  it('returns the token the browser holds, and null when the proxy did not hand one out', async () => {
    const { next } = setup();
    const browser = new Browser();
    const handout = next.route(() => new Response('ok'), { session: 'optional' });

    expect(await browser.render(() => next.csrfToken())).toBeNull();

    await browser.fetch(handout);

    const token = await browser.render(() => next.csrfToken());

    expect(token).toBe(browser.cookie('csrf'));
    expect(next.csrfFieldName).toBe('csrf_token');
    expect(next.csrfHeaderName).toBe('x-csrf-token');
  });
});

describe('requestMeta', () => {
  it('awaits connection() so a Server Component reading meta is never prerendered', async () => {
    const { next } = setup();
    const browser = new Browser();
    const before = connections.count;

    await browser.render(() => next.requestMeta());

    expect(connections.count).toBe(before + 1);
  });

  it('matches action meta on spoofed X-Forwarded-For chains for trustedHops 0, 1 and 2', async () => {
    const cases: readonly {
      readonly trustedHops: number;
      readonly forwardedFor: string | null;
      readonly expectedIp: string;
    }[] = [
      // Spoofed left entries are ignored; with 0 or 1 hops, Next.js or the single
      // proxy wrote the rightmost entry.
      {
        trustedHops: 0,
        forwardedFor: '198.51.100.1, 203.0.113.50, 10.0.0.1',
        expectedIp: '10.0.0.1',
      },
      {
        trustedHops: 1,
        forwardedFor: '198.51.100.1, 203.0.113.50, 10.0.0.1',
        expectedIp: '10.0.0.1',
      },
      {
        trustedHops: 2,
        forwardedFor: '198.51.100.1, 203.0.113.50, 10.0.0.1',
        expectedIp: '203.0.113.50',
      },
      {
        trustedHops: 2,
        forwardedFor: '203.0.113.50, 10.0.0.1',
        expectedIp: '203.0.113.50',
      },
      {
        trustedHops: 1,
        forwardedFor: null,
        expectedIp: 'unknown',
      },
      {
        trustedHops: 2,
        forwardedFor: 'not-an-ip, 10.0.0.1',
        expectedIp: 'unknown',
      },
      // IPv6 chains follow the same right-to-left hop count.
      {
        trustedHops: 0,
        forwardedFor: '2001:db8::1, 2001:db8::2, ::1',
        expectedIp: '::1',
      },
      {
        trustedHops: 1,
        forwardedFor: '2001:db8::1, 2001:db8::2, ::1',
        expectedIp: '::1',
      },
      {
        trustedHops: 2,
        forwardedFor: '2001:db8::1, 2001:db8::2, ::1',
        expectedIp: '2001:db8::2',
      },
      // Large trustedHops (MAX_TRUSTED_HOPS = 16): exact chain and shorter chain.
      {
        trustedHops: 16,
        forwardedFor: Array.from({ length: 17 }, (_, i) => `198.51.100.${i + 1}`).join(', '),
        expectedIp: '198.51.100.2',
      },
      {
        trustedHops: 16,
        forwardedFor: '198.51.100.1, 203.0.113.50, 10.0.0.1',
        expectedIp: '198.51.100.1',
      },
    ];

    for (const { trustedHops, forwardedFor, expectedIp } of cases) {
      const { next } = setup({ trustedHops });
      const browser = new Browser();
      const action = next.action(({ meta }) => meta, { session: 'optional', csrf: 'origin' });

      const overrides = {
        'x-forwarded-for': forwardedFor,
        'user-agent': 'page-ua',
      };

      const pageMeta = await browser.render(() => next.requestMeta(), overrides);
      const actionMeta = await browser.act(action, [], overrides);

      expect(actionMeta).toMatchObject({ ip: expectedIp, userAgent: 'page-ua' });
      expect(pageMeta).toEqual({ ip: expectedIp, userAgent: 'page-ua' });
    }
  });

  it('matches action meta when X-Forwarded-For arrives as repeated headers', async () => {
    const { next } = setup({ trustedHops: 2 });
    const action = next.action(({ meta }) => meta, { session: 'optional', csrf: 'origin' });

    const pageRequest = onRequest({ 'x-forwarded-for': '198.51.100.1', 'user-agent': 'page-ua' });

    pageRequest.headers.append('x-forwarded-for', '203.0.113.50');
    pageRequest.headers.append('x-forwarded-for', '10.0.0.1');

    const pageMeta = await next.requestMeta();

    const actionRequest = onRequest({
      origin: ORIGIN,
      'sec-fetch-site': 'same-origin',
      'x-forwarded-for': '198.51.100.1',
      'user-agent': 'page-ua',
    });

    actionRequest.headers.append('x-forwarded-for', '203.0.113.50');
    actionRequest.headers.append('x-forwarded-for', '10.0.0.1');

    const actionMeta = await action();

    expect(actionMeta).toMatchObject({ ip: '203.0.113.50', userAgent: 'page-ua' });
    expect(pageMeta).toEqual({ ip: '203.0.113.50', userAgent: 'page-ua' });
  });

  it('includes origin when present and defaults missing user-agent to empty string', async () => {
    const { next } = setup({ trustedHops: 1 });
    const browser = new Browser();

    const withOrigin = await browser.render(() => next.requestMeta(), {
      'x-forwarded-for': '203.0.113.9',
      origin: 'http://app.test',
      'user-agent': null,
    });

    expect(withOrigin).toEqual({
      ip: '203.0.113.9',
      userAgent: '',
      origin: 'http://app.test',
    });

    const withoutOrigin = await browser.render(() => next.requestMeta(), {
      'x-forwarded-for': '203.0.113.9',
      origin: null,
      'user-agent': 'curl/8',
    });

    expect(withoutOrigin).toEqual({
      ip: '203.0.113.9',
      userAgent: 'curl/8',
    });
  });
});
