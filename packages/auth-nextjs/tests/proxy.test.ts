// The presence-only proxy, on real NextRequest and NextResponse objects.
import { AuthConfigError } from '@noctcore/auth';
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import { Browser, issue, ORIGIN, setup } from './support';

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
});
