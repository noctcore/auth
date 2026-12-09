// A200: riding a session cookie into a Next.js API key route.
//
// An API key route (`route(handler, { apiKey: { scope } })`) skips the
// Origin and CSRF check so a script with no Origin can call it. The attacker
// wants to use that skip with the credential a browser does attach on its
// own: a page on another site (or a sibling subdomain, a sandboxed frame,
// a top-level form post) makes the signed-in victim's browser send the
// session cookie to the key route, with or without the victim's CSRF token,
// hoping the route falls back to the session. Or the attacker holds a key of
// their own and sends it with the victim's cookie, hoping the cookie wins;
// or tucks the victim's key, read from somewhere, into a cookie instead of
// the header.
//
// Stopped by: auth-nextjs src/api-key.ts (a key route never reads the
//   session or device cookie: `readSessionToken`, `readDeviceToken` and
//   `validateRequest` are never called; the only credential is the key from
//   the `Authorization` header, checked by the plugin's `verify` and
//   `requireScope`; a verify failure outside a full failure window answers
//   401 `invalid_token`, and `requireScope` can also answer 401
//   `invalid_token` when a key expires between verify and the scope check,
//   while 403 `forbidden` and 429 `rate_limited` also exist), and
//   src/route.ts (a key route sets no cookie and runs no CSRF handout);
//   core plugins/api-keys/verify.ts (a key in a cookie refuses the request,
//   even beside a valid key in the header; the route hands it the cookie
//   header for that check alone).
// Learn: CSRF (/auth/learn/csrf/), API keys (/auth/learn/api-keys/); A124;
//   core A145 to A147
import { describe, expect, it, vi } from 'vitest';
import { Browser, keySetup } from '../support';

const FOREIGN: Record<string, Record<string, string | null>> = {
  'a foreign origin': { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' },
  'a sibling subdomain': { origin: 'http://evil.app.test', 'sec-fetch-site': 'same-site' },
  'the null Origin': { origin: 'null', 'sec-fetch-site': 'cross-site' },
  'no Origin': { origin: null, 'sec-fetch-site': null },
};

async function victim() {
  const ctx = keySetup();
  const { issued, token } = await ctx.keyFor('victim@example.com', ['repo:read', 'repo:write']);
  const browser = new Browser();
  let ran = 0;

  browser.hold(issued);

  // The victim's browser also holds the app's CSRF cookie, from a page visit.
  await browser.fetch(ctx.next.route(() => new Response('page')));

  const deleteRepo = ctx.next.route(
    (_request, apiCtx) => {
      ran += 1;

      return Response.json({ deletedFor: apiCtx.apiKey.user.id });
    },
    { apiKey: { scope: 'repo:write' } },
  );

  return { ...ctx, browser, issued, victimKey: token, deleteRepo, ran: () => ran };
}

describe('A200: a session cookie riding into an API key route', () => {
  it.each(Object.entries(FOREIGN))(
    'refuses the victim cookie sent from %s, with or without the CSRF token, and never reads it',
    async (_name, headers) => {
      const { auth, browser, deleteRepo, ran } = await victim();
      const readSession = vi.spyOn(auth, 'readSessionToken');
      const validate = vi.spyOn(auth, 'validateRequest');
      const csrf = browser.cookie('csrf') ?? '';

      for (const method of ['POST', 'DELETE', 'GET']) {
        for (const extra of [{}, { 'x-csrf-token': csrf }]) {
          const response = await browser.fetch(deleteRepo, method, { ...headers, ...extra });

          expect(response.status).toBe(401);
          expect(await response.json()).toEqual({ error: { code: 'invalid_token' } });
          expect(response.headers.getSetCookie()).toEqual([]);
        }
      }

      expect(ran()).toBe(0);
      expect(readSession).not.toHaveBeenCalled();
      expect(validate).not.toHaveBeenCalled();
    },
  );

  it('refuses the victim cookie from the app origin itself: a cookie is never a credential here', async () => {
    const { browser, deleteRepo, ran } = await victim();

    const response = await browser.fetch(deleteRepo, 'POST', {
      'x-csrf-token': browser.cookie('csrf') ?? '',
    });

    expect(response.status).toBe(401);
    expect(ran()).toBe(0);
  });

  it("acts only for the key's owner when an attacker key comes with the victim cookie", async () => {
    const { browser, deleteRepo, issued, keyFor } = await victim();
    const attacker = await keyFor('attacker@example.com', ['repo:write']);

    const response = await browser.fetch(deleteRepo, 'POST', {
      ...FOREIGN['a foreign origin'],
      authorization: `Bearer ${attacker.token}`,
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ deletedFor: attacker.issued.session.userId });
    expect(attacker.issued.session.userId).not.toBe(issued.session.userId);
  });

  it('refuses the victim key planted in a cookie, alone or beside a key in the header', async () => {
    const { browser, deleteRepo, victimKey, keyFor, ran } = await victim();
    const attacker = await keyFor('attacker@example.com', ['repo:write']);

    browser.cookies.set('api_key', victimKey);

    for (const extra of [{}, { authorization: `Bearer ${attacker.token}` }]) {
      const response = await browser.fetch(deleteRepo, 'POST', {
        ...FOREIGN['a foreign origin'],
        ...extra,
      });

      expect(response.status).toBe(401);
      expect(await response.json()).toEqual({ error: { code: 'invalid_token' } });
    }

    expect(ran()).toBe(0);
  });
});
