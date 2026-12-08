// A701: one visitor's session response served to another by a CDN, through
// Next.js.
//
// A wrapped Route Handler asks to be cached with the headers a CDN reads
// before `Cache-Control` (`CDN-Cache-Control`, `Surrogate-Control`, a vendor's
// `*-CDN-Cache-Control`), or with `Cache-Control: public` on a refusal path,
// and the proxy's handout and redirect go out without a rule of their own.
// The CDN keeps the answer, with its `Set-Cookie`, and serves it to the next
// visitor.
//
// Stopped by: auth-nextjs src/route.ts (`finish` runs the core's
//   `markNoStore` on every response the wrapper returns, the handler's and
//   the refusals: `private, no-store`, every other cache header dropped),
//   src/proxy.ts (the redirect and every response that hands out cookies go
//   through `markNoStore` too). What runs after the adapter (your own proxy
//   code changing the response it returned, a `next.config.js` header rule,
//   a CDN rule) is the app's: see the Learn page.
// Learn: Trust proxy and client IPs, "Caches in front of the app"; Build, "Use with Next.js"; A126
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import { NO_STORE } from '../../src';
import { Browser, issue, ORIGIN, setup } from '../support';

const PUBLIC = 'public, max-age=600';

const CDN_RULES = {
  'cache-control': PUBLIC,
  'cdn-cache-control': PUBLIC,
  'cloudflare-cdn-cache-control': PUBLIC,
  'surrogate-control': 'max-age=600',
  'x-accel-expires': '600',
  'edge-control': 'cache-maxage=600',
  expires: 'Thu, 01 Jan 2099 00:00:00 GMT',
};

/** The cache headers a response still carries, besides its `Cache-Control`. */
function cacheRules(response: Response): string[] {
  const names: string[] = [];

  response.headers.forEach((_value, name) => {
    if (name !== 'cache-control' && Object.hasOwn(CDN_RULES, name)) names.push(name);
  });

  return names;
}

describe('A701: a session response kept by a CDN through Next.js', () => {
  it('keeps a wrapped route private, no-store over every cache header the handler set', async () => {
    const { auth, next } = setup();
    const ada = new Browser();

    ada.hold(await issue(auth, 'ada@example.com'));

    const me = next.route((_request, ctx) =>
      Response.json({ email: ctx.signedIn.user.email }, { headers: CDN_RULES }),
    );

    const answer = await ada.fetch(me);

    expect(answer.status).toBe(200);
    expect(answer.headers.get('cache-control')).toBe(NO_STORE);
    expect(cacheRules(answer)).toEqual([]);
  });

  it('keeps the handout of a first visit and a refusal private too', async () => {
    const { next } = setup();

    const optional = next.route(() => Response.json({ ok: true }, { headers: CDN_RULES }), {
      session: 'optional',
    });

    const first = await new Browser().fetch(optional);

    expect(first.headers.getSetCookie().length).toBeGreaterThan(0);
    expect(first.headers.get('cache-control')).toBe(NO_STORE);
    expect(cacheRules(first)).toEqual([]);

    const refused = await new Browser().fetch(next.route(() => Response.json({})));

    expect(refused.status).toBe(401);
    expect(refused.headers.get('cache-control')).toBe(NO_STORE);
  });

  it("keeps the proxy's handout and its sign-in redirect private", () => {
    const { next } = setup();
    const proxy = next.presenceProxy({ protect: ['/account'], signIn: '/login' });

    const handout = proxy(new NextRequest(`${ORIGIN}/login`));

    expect(handout.headers.getSetCookie().length).toBeGreaterThan(0);
    expect(handout.headers.get('cache-control')).toBe(NO_STORE);

    const redirect = proxy(new NextRequest(`${ORIGIN}/account`));

    expect(redirect.status).toBe(307);
    expect(redirect.headers.get('cache-control')).toBe(NO_STORE);

    // A page the proxy hands nothing to is left to the app's own rules.
    const held = new NextRequest(`${ORIGIN}/login`, {
      headers: {
        cookie: handout.headers
          .getSetCookie()
          .map((line) => line.split(';')[0])
          .join('; '),
      },
    });

    const passed = proxy(held);

    expect(passed.headers.getSetCookie()).toEqual([]);
    expect(passed.headers.get('cache-control')).toBeNull();
  });
});
