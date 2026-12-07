// A126: one user's authenticated answer served to another through a cache.
//
// Next.js prerenders and caches whatever it can: a page that never touches
// the request is built once and served to everyone, a Route Handler response
// marked cacheable is kept by a CDN or a shared proxy, and the proxy's
// handout cookies on a cached page would hand every visitor the same
// pre-session and CSRF token. The attacker loads the page after the victim,
// or primes the cache with their own session, and reads or plants data.
//
// Stopped by: auth-nextjs src/create.ts (every session read and `csrfToken`
//   await `connection()`, so a page that reads the session is rendered per
//   request and never prerendered; the per-request `cache` is React's, keyed
//   to one request), src/route.ts (every wrapped response, refusals and the
//   handler's own included, is `Cache-Control: private, no-store`, over a
//   handler that asked for public caching), src/proxy.ts (a response that
//   hands out cookies is `private, no-store` too).
// Learn: Build, "Use with Next.js"
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import { NO_STORE } from '../../src';
import { connections } from '../next-request';
import { Browser, issue, ORIGIN, setup } from '../support';

describe('A126: cache poisoning across users', () => {
  it('renders each user their own session, opting every read out of prerendering', async () => {
    const { auth, next } = setup();
    const ada = new Browser();
    const bob = new Browser();

    ada.hold(await issue(auth, 'ada@example.com'));
    bob.hold(await issue(auth, 'bob@example.com'));

    const before = connections.count;
    const page = async () => (await next.getSession())?.user.email ?? 'nobody';

    expect(await ada.render(page)).toBe('ada@example.com');
    expect(await bob.render(page)).toBe('bob@example.com');
    expect(await new Browser().render(page)).toBe('nobody');
    expect(await ada.render(page)).toBe('ada@example.com');
    expect(connections.count - before).toBe(4);
  });

  it('marks a wrapped route private, no-store for every user, over a handler that asked to be cached', async () => {
    const { auth, next } = setup();
    const ada = new Browser();
    const bob = new Browser();

    ada.hold(await issue(auth, 'ada@example.com'));
    bob.hold(await issue(auth, 'bob@example.com'));

    const me = next.route((_request, ctx) =>
      Response.json(
        { email: ctx.signedIn.user.email },
        { headers: { 'cache-control': 'public, s-maxage=600' } },
      ),
    );

    const first = await ada.fetch(me);
    const second = await bob.fetch(me);
    const refused = await new Browser().fetch(me);

    expect(await first.json()).toEqual({ email: 'ada@example.com' });
    expect(await second.json()).toEqual({ email: 'bob@example.com' });

    for (const response of [first, second, refused])
      expect(response.headers.get('cache-control')).toBe(NO_STORE);
  });

  it('keeps a proxy response that hands out cookies out of shared caches', () => {
    const { next } = setup();
    const proxy = next.presenceProxy({ protect: [], signIn: '/login' });

    const first = proxy(new NextRequest(`${ORIGIN}/login`));
    const second = proxy(new NextRequest(`${ORIGIN}/login`));

    expect(first.headers.get('cache-control')).toBe(NO_STORE);
    // Two visitors, two pre-sessions and two tokens.
    expect(first.headers.getSetCookie()).not.toEqual(second.headers.getSetCookie());
  });
});
