// A189: reaching a protected Next.js page through a spelling of its path the
// proxy does not recognize.
//
// `presenceProxy({ protect: ['/account'] })` compares `request.nextUrl.pathname`
// with the rule as plain text: the path itself, or the path followed by `/`.
// An attacker with no session cookie asks for the same page under another
// spelling (a doubled slash, an encoded slash or letter, another letter case)
// hoping the proxy lets it through and the page then renders without anyone
// checking the session.
//
// What the proxy itself recognizes, on a `NextRequest` built from the URL as
// sent (the WHATWG URL parser resolves dot segments, `%2e` included, and turns
// `\` into `/`; `NextURL` strips a `/_next/data/<build id>/....json` wrapper):
//
// - redirected: `/account/`, `/account//`, `/account//sessions`, dot segments
//   (`/./account`, `/x/../account`, `/%2e/account`, `/account/.`) and the
//   `_next/data` spellings of `/account` and `/account/sessions` (the
//   redirect keeps a trailing slash, and a data request's wrapper, so a data
//   request is sent to `/_next/data/<build id>/login.json`);
// - NOT redirected (the proxy misses them): a doubled leading slash
//   (`//account`, `//account/sessions`, and `/\account`, which parses to
//   `//account`), an encoded slash (`/account%2fsessions`, `/account%2Fsessions`,
//   `/%2faccount`), an encoded letter (`/%61ccount`) and another letter case
//   (`/Account`, `/ACCOUNT/sessions`).
//
// Whether Next.js routes a missed spelling to the protected page at all is
// Next.js's routing, not this adapter, and is not tested here. What is tested:
// the page's own check reads no path, so it demands a session under every
// spelling, and a wrapped Route Handler at that URL refuses before its body
// runs. The page check is the gate; the proxy is a convenience that sends a
// signed-out browser to the sign-in page.
//
// Stopped by: auth-nextjs src/create.ts (`requireSession` validates the
//   session cookie through the core on every call and reads no URL),
//   src/route.ts (`route` checks every request it wraps, whatever the URL);
//   src/proxy.ts is a presence check only, and the misses above are
//   recorded in the Build page. The app has to call `requireSession` (or
//   wrap the entry) on every protected page: a page that checks nothing is
//   open under every spelling, the plain one included.
// Learn: Build, "Use with Next.js"; A123
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import { Browser, ORIGIN, setup } from '../support';

const RULES = { protect: ['/account'], signIn: '/login' };

const LOGIN = `${ORIGIN}/login`;

/**
 * Each spelling, the path the proxy reads for it, and where the proxy sends a
 * browser with no session cookie (null: it lets the request through). The
 * redirect is the request's URL with the path swapped, so `NextURL` keeps a
 * trailing slash and a data request's `_next/data` wrapper on it.
 */
const SPELLINGS: readonly (readonly [spelling: string, pathname: string, to: string | null])[] = [
  ['/account', '/account', LOGIN],
  ['/account/', '/account/', `${LOGIN}/`],
  ['/account//', '/account//', `${LOGIN}/`],
  ['/account//sessions', '/account//sessions', LOGIN],
  ['/./account', '/account', LOGIN],
  ['/x/../account', '/account', LOGIN],
  ['/%2e/account', '/account', LOGIN],
  ['/account/.', '/account/', `${LOGIN}/`],
  ['/_next/data/build-id/account.json', '/account', `${ORIGIN}/_next/data/build-id/login.json`],
  [
    '/_next/data/build-id/account/sessions.json',
    '/account/sessions',
    `${ORIGIN}/_next/data/build-id/login.json`,
  ],
  ['//account', '//account', null],
  ['//account/sessions', '//account/sessions', null],
  ['/\\account', '//account', null],
  ['/account%2fsessions', '/account%2fsessions', null],
  ['/account%2Fsessions', '/account%2Fsessions', null],
  ['/%2faccount', '/%2faccount', null],
  ['/%61ccount', '/%61ccount', null],
  ['/Account', '/Account', null],
  ['/ACCOUNT/sessions', '/ACCOUNT/sessions', null],
];

describe('A189: a protected path the Next.js proxy does not recognize', () => {
  it('redirects exactly the spellings it recognizes, and lets the others through', () => {
    const { next } = setup();
    const proxy = next.presenceProxy(RULES);

    for (const [spelling, pathname, to] of SPELLINGS) {
      const request = new NextRequest(`${ORIGIN}${spelling}`);

      expect([spelling, request.nextUrl.pathname]).toEqual([spelling, pathname]);
      expect([spelling, proxy(request).headers.get('location')]).toEqual([spelling, to]);
    }
  });

  it('still demands a session on the page under every spelling, with no cookie or a junk one', async () => {
    const { auth, next } = setup();
    const proxy = next.presenceProxy(RULES);

    for (const [spelling] of SPELLINGS) {
      const signedOut = new Browser();
      const junk = new Browser();

      junk.cookies.set(auth.cookieName, 'forged');

      // Any cookie at all passes the presence check, under every spelling.
      const passed = proxy(
        new NextRequest(`${ORIGIN}${spelling}`, { headers: { cookie: junk.cookieHeader() } }),
      );

      expect([spelling, passed.headers.get('location')]).toEqual([spelling, null]);

      for (const browser of [signedOut, junk]) {
        expect([spelling, await browser.render(() => next.requireSession())]).toEqual([
          spelling,
          { ok: false, code: 'session_expired' },
        ]);

        expect([spelling, await browser.render(() => next.getSession())]).toEqual([spelling, null]);
      }
    }
  });

  it('refuses a wrapped Route Handler under every spelling before its body runs', async () => {
    const { next } = setup();
    let ran = 0;

    const handler = next.route(() => {
      ran += 1;

      return Response.json({ secret: 'account data' });
    });

    for (const [spelling] of SPELLINGS) {
      const response = await handler(new Request(`${ORIGIN}${spelling}`), undefined);

      expect([spelling, response.status]).toEqual([spelling, 401]);
      expect(await response.text()).not.toContain('account data');
    }

    expect(ran).toBe(0);
  });
});
