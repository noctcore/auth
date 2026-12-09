// The presence-only proxy, on real NextRequest and NextResponse objects.
import { AuthConfigError } from '@noctcore/auth';
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import { Browser, CSRF_SECRET, issue, ORIGIN, setup } from './support';

const request = (path: string, init: { method?: string; cookie?: string } = {}) =>
  new NextRequest(`${ORIGIN}${path}`, {
    method: init.method ?? 'GET',
    headers: init.cookie === undefined ? {} : { cookie: init.cookie },
  });

describe('presenceProxy', () => {
  const config = { protect: ['/account', /^\/admin\b/u], signIn: '/login' };

  it('sends a browser with no session cookie on a protected path to the sign-in page', () => {
    const { next } = setup();
    const proxy = next.presenceProxy(config);

    for (const path of ['/account', '/account/sessions?tab=devices', '/admin/users']) {
      const response = proxy(request(path));

      expect(response.status).toBe(307);
      // Absolute on the request's origin, as Next.js needs from a proxy, with the query dropped.
      expect(response.headers.get('location')).toBe(`${ORIGIN}/login`);
    }

    expect(proxy(request('/accounts')).headers.get('location')).toBeNull();
    expect(proxy(request('/')).headers.get('location')).toBeNull();
  });

  it('lets any session cookie through without reading the store: the page decides', () => {
    const { auth, next } = setup({
      auth: {
        ...setup().auth,
        validateRequest: () => Promise.reject(new Error('the proxy must not read the store')),
      },
    });

    const proxy = next.presenceProxy(config);

    expect(proxy(request('/account', { cookie: `${auth.cookieName}=junk` })).status).toBe(200);
  });

  it('never redirects the sign-in page to itself', () => {
    const { next } = setup();
    const proxy = next.presenceProxy({ protect: ['/'], signIn: '/login' });

    expect(proxy(request('/login')).headers.get('location')).toBeNull();
  });

  it('hands out the pre-session and the CSRF cookie on a GET, and forwards them to the page', () => {
    const { next } = setup();
    const proxy = next.presenceProxy(config);
    const response = proxy(request('/login', { cookie: 'theme=dark' }));
    const set = response.headers.getSetCookie();

    expect(set.map((line) => line.split('=')[0])).toEqual(['presession', 'csrf']);

    // The page rendered for this request reads them through the forwarded Cookie header.
    const forwarded = response.headers.get('x-middleware-request-cookie') ?? '';

    expect(forwarded).toContain('theme=dark');
    expect(forwarded).toContain('presession=');
    expect(forwarded).toContain('csrf=');
  });

  it('keeps a CSRF cookie that still verifies, and binds a fresh one to the session cookie', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const proxy = next.presenceProxy(config);
    const browser = new Browser();

    browser.hold(issued);
    browser.absorb(proxy(request('/', { cookie: browser.cookieHeader() })).headers.getSetCookie());

    const token = browser.cookie('csrf');

    expect(token).toBeDefined();
    expect(browser.cookie('presession')).toBeUndefined();

    // The server agrees: a route POST with that token passes.
    const change = next.route(() => new Response('ok'));

    expect((await browser.fetch(change, 'POST', { 'x-csrf-token': token ?? '' })).status).toBe(200);

    const again = proxy(request('/', { cookie: browser.cookieHeader() }));

    expect(again.headers.getSetCookie()).toEqual([]);
  });

  it('hands nothing out on an unsafe method, where a Server Action checks the token it carries', () => {
    const { next } = setup();
    const proxy = next.presenceProxy(config);

    expect(proxy(request('/', { method: 'POST' })).headers.getSetCookie()).toEqual([]);
  });

  it('refuses a config that would redirect off the site or never match', () => {
    const { next } = setup();

    for (const signIn of [
      '//evil.example',
      '/\\evil.example',
      'https://evil.example',
      '/a b',
      '/login?next=x',
      1,
    ])
      expect(() => next.presenceProxy({ protect: [], signIn } as never)).toThrow(AuthConfigError);

    for (const protect of ['/account', ['account'], [1]])
      expect(() => next.presenceProxy({ protect, signIn: '/login' } as never)).toThrow(
        AuthConfigError,
      );
  });

  it('forwards extra request headers alongside handed-out cookies on a first GET', () => {
    const { next } = setup();
    const proxy = next.presenceProxy(config);
    const policy = "default-src 'self'; script-src 'nonce-abc123'";

    const incoming = new NextRequest(`${ORIGIN}/login`, {
      method: 'GET',
      headers: { cookie: 'theme=dark', 'user-agent': 'ua-1' },
    });

    const response = proxy.forward(incoming, { 'content-security-policy': policy });
    const set = response.headers.getSetCookie();

    expect(set.map((line) => line.split('=')[0])).toEqual(['presession', 'csrf']);
    expect(response.headers.get('cache-control')).toBe('private, no-store');
    expect(response.headers.get('x-middleware-request-content-security-policy')).toBe(policy);
    expect(response.headers.get('x-middleware-request-user-agent')).toBe('ua-1');

    const forwardedCookie = response.headers.get('x-middleware-request-cookie') ?? '';

    expect(forwardedCookie).toContain('theme=dark');
    expect(forwardedCookie).toContain('presession=');
    expect(forwardedCookie).toContain('csrf=');
    expect(incoming.headers.get('content-security-policy')).toBeNull();
  });

  it('forwards extra request headers on a pass-through GET when CSRF cookies are already valid', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const proxy = next.presenceProxy(config);
    const browser = new Browser();

    browser.hold(issued);
    browser.absorb(proxy(request('/', { cookie: browser.cookieHeader() })).headers.getSetCookie());

    const policy = "script-src 'nonce-xyz'";

    const response = proxy.forward(
      request('/', { cookie: browser.cookieHeader() }),
      new Headers([['content-security-policy', policy]]),
    );

    expect(response.headers.getSetCookie()).toEqual([]);
    expect(response.headers.get('x-middleware-request-content-security-policy')).toBe(policy);
    expect(response.headers.get('x-middleware-request-cookie')).toBe(browser.cookieHeader());

    // Empty extra headers match plain pass-through with no override header.
    const empty = proxy.forward(request('/', { cookie: browser.cookieHeader() }), {});

    expect(empty.headers.getSetCookie()).toEqual([]);
    expect(empty.headers.get('x-middleware-override-headers')).toBeNull();
  });

  it('forwards extra request headers on a Server Action POST without reading or cloning the body', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const proxy = next.presenceProxy(config);
    const bodyText = 'field=value&csrf_token=tok';

    const incoming = new NextRequest(`${ORIGIN}/account`, {
      method: 'POST',
      headers: {
        cookie: `${auth.cookieName}=${issued.token}`,
        'content-type': 'application/x-www-form-urlencoded',
        origin: ORIGIN,
      },
      body: bodyText,
    });

    const policy = "script-src 'nonce-post'";
    const response = proxy.forward(incoming, [['content-security-policy', policy]]);

    expect(incoming.bodyUsed).toBe(false);
    expect(await incoming.text()).toBe(bodyText);
    expect(response.headers.getSetCookie()).toEqual([]);
    expect(response.headers.get('x-middleware-request-content-security-policy')).toBe(policy);
    expect(response.headers.get('x-middleware-request-origin')).toBe(ORIGIN);

    expect(response.headers.get('x-middleware-request-cookie')).toBe(
      `${auth.cookieName}=${issued.token}`,
    );
  });

  it('keeps redirect answers identical when forward() is called on an unauthenticated protected path', () => {
    const { next } = setup();
    const proxy = next.presenceProxy(config);
    const policy = "script-src 'nonce-redir'";

    const getRedirect = proxy.forward(request('/account'), { 'content-security-policy': policy });

    expect(getRedirect.status).toBe(307);
    expect(getRedirect.headers.get('location')).toBe(`${ORIGIN}/login`);
    expect(getRedirect.headers.get('cache-control')).toBe('private, no-store');
    expect(getRedirect.headers.get('x-middleware-next')).toBeNull();

    const postRedirect = proxy.forward(request('/account', { method: 'POST' }), {
      'content-security-policy': policy,
    });

    expect(postRedirect.status).toBe(303);
    expect(postRedirect.headers.get('location')).toBe(`${ORIGIN}/login`);
    expect(postRedirect.headers.get('cache-control')).toBe('private, no-store');
  });

  it('refuses reserved or malformed extra request headers, including custom CSRF headers and CR/LF values', () => {
    const { next } = setup({
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN], headerName: 'X-App-Csrf' },
    });

    const proxy = next.presenceProxy(config);

    // Every group on the denylist, including mixed case: auth/client meta,
    // Next.js 16 INTERNAL_HEADERS, Next routing, HTTP framing, prefixes, and
    // the configured CSRF header.
    const reserved = [
      // Auth, CSRF, and client metadata
      'cookie',
      'Cookie',
      'origin',
      'Origin',
      'sec-fetch-site',
      'Sec-Fetch-Site',
      'host',
      'Host',
      'authorization',
      'Authorization',
      'forwarded',
      'x-real-ip',
      'user-agent',
      'User-Agent',
      'x-app-csrf',
      'X-App-Csrf',
      // Next.js 16 INTERNAL_HEADERS
      'x-middleware-rewrite',
      'x-middleware-redirect',
      'x-middleware-set-cookie',
      'x-middleware-skip',
      'x-middleware-override-headers',
      'x-middleware-next',
      'x-now-route-matches',
      'X-Now-Route-Matches',
      'x-matched-path',
      'X-Matched-Path',
      'x-nextjs-data',
      'x-next-internal-go-token',
      'x-nextjs-switchyard-connection',
      'x-next-resume-state-length',
      'next-resume',
      'Next-Resume',
      // Next.js actions and App Router headers
      'next-action',
      'Next-Action',
      'rsc',
      'RSC',
      'next-url',
      'Next-Url',
      'next-router-state-tree',
      'Next-Router-Prefetch',
      // HTTP framing and content-* headers (except CSP)
      'content-type',
      'Content-Type',
      'content-length',
      'Content-Length',
      'content-encoding',
      'transfer-encoding',
      'Transfer-Encoding',
      'connection',
      'Connection',
      'upgrade',
      'Upgrade',
      // Forwarded and middleware prefixes
      'x-forwarded-for',
      'X-Forwarded-Host',
      'x-middleware-subrequest',
      'X-Middleware-Request-Cookie',
    ];

    for (const name of reserved) {
      expect(() => proxy.forward(request('/login'), { [name]: 'forged' })).toThrow(AuthConfigError);

      // Refused on protected redirect paths too, so a bad header fails deterministically.
      expect(() => proxy.forward(request('/account'), { [name]: 'forged' })).toThrow(
        AuthConfigError,
      );
    }

    // Both CSP headers remain allowed despite starting with `content-`.
    const reportOnly = proxy.forward(request('/login'), {
      'content-security-policy-report-only': "default-src 'self'",
      'X-Nonce': 'nonce-123',
    });

    expect(reportOnly.headers.get('x-middleware-request-content-security-policy-report-only')).toBe(
      "default-src 'self'",
    );

    expect(reportOnly.headers.get('x-middleware-request-x-nonce')).toBe('nonce-123');

    // Non-object, invalid header names, and CR/LF/NUL header values are rejected.
    for (const bad of [
      null,
      undefined,
      'x-nonce: 1',
      42,
      { 'bad header': '1' },
      { 'x-nonce': 'abc\r\nX-Injected: 1' },
      { 'x-nonce': 'abc\nfoo' },
      { 'x-nonce': 'abc\rfoo' },
      { 'x-nonce': 'abc\0foo' },
    ])
      expect(() => proxy.forward(request('/login'), bad as never)).toThrow(AuthConfigError);
  });
});
