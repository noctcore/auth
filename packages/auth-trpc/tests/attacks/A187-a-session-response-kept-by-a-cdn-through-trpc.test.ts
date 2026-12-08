// A187: one visitor's session response served to another by a CDN, through
// tRPC.
//
// The app caches its queries at the edge with tRPC's `responseMeta` recipe
// (`Cache-Control: public, s-maxage=...`, or a `CDN-Cache-Control` the CDN
// reads first). tRPC applies `responseMeta` after the procedures ran, and its
// headers replace or join the adapter's. A batch that signs someone in, a
// first visit handed its pre-session and CSRF cookies, or a query answered
// for a session (`whoami`, `me`) then sits in the CDN for the next visitor,
// with the first one's data and `Set-Cookie`.
//
// Stopped by: auth-trpc src/context.ts (a session token on the request,
//   every cookie written and `csrfToken()` mark the response `private,
//   no-store`), src/request.ts (on the Node adapters through the core's
//   `enforceNoStore`, which holds the mark over any later `setHeader` and
//   sets it again as the headers go out, so an unwrapped `responseMeta`
//   cannot replace it), src/response-meta.ts (on the fetch adapter, which
//   builds its `Response` from the headers as they are, `authResponseMeta`
//   drops the app's cache headers on such a response). On the fetch adapter
//   without `authResponseMeta` the app's headers win: the Build page says to
//   wrap it. A subscription's event stream keeps the `no-transform` tRPC
//   asks for: `private, no-store, no-transform` on the Node adapter, and on
//   the fetch adapter tRPC's own `no-cache, no-transform` joined by the mark.
// Learn: Trust proxy and client IPs, "Caches in front of the app"; Build, "Use with tRPC"
import { NO_STORE } from '@noctcore/auth';
import type { ResponseMeta } from '@trpc/server/http';
import { afterEach, describe, expect, it } from 'vitest';
import { authResponseMeta } from '../../src';
import { boot, Browser, EMAIL, PASSWORD, type Booted } from '../support';

const PUBLIC = 'public, s-maxage=600';

// The app's edge cache rule, on every response, in both header forms.
const appMeta: Record<'headers' | 'object', () => ResponseMeta> = {
  headers: () => ({
    headers: new Headers({ 'cache-control': PUBLIC, 'cdn-cache-control': PUBLIC }),
  }),
  object: () => ({ headers: { 'Cache-Control': PUBLIC, 'CDN-Cache-Control': PUBLIC } }),
};

let env: Booted;

afterEach(async () => {
  await env.close();
});

/** A browser's first visit, its sign-in and a query for its session, with the headers of each. */
async function visit(): Promise<Record<'first' | 'login' | 'whoami' | 'again', Headers>> {
  const browser = new Browser(env);

  await browser.client.health.query();
  const first = browser.lastHeaders;

  await browser.client.login.mutate({ email: EMAIL, password: PASSWORD });
  const login = browser.lastHeaders;

  expect(await browser.client.whoami.query()).toEqual({ user: env.userId });
  const whoami = browser.lastHeaders;

  // Another browser, its cookies held and no session: nothing to keep private.
  const anonymous = new Browser(env);

  await anonymous.client.health.query();
  await anonymous.client.health.query();

  return { first, login, whoami, again: anonymous.lastHeaders };
}

function expectPrivate(headers: Headers): void {
  expect(headers.get('cache-control')).toBe(NO_STORE);
  expect(headers.get('cdn-cache-control')).toBeNull();
}

/** A signed-in browser opening the `events` subscription's stream, with its headers. */
async function signedInStream(): Promise<Headers> {
  const browser = new Browser(env);

  await browser.client.health.query();
  await browser.client.login.mutate({ email: EMAIL, password: PASSWORD });
  const response = await browser.fetch(`${env.url}/events`, { method: 'GET' });

  expect(response.headers.get('content-type')).toContain('text/event-stream');
  await response.text();

  return response.headers;
}

describe('A187: a session response kept by a CDN through tRPC', () => {
  it.each(['headers', 'object'] as const)(
    'keeps them private on the Node adapter even with an unwrapped responseMeta (%s form)',
    async (form) => {
      env = await boot({ transport: 'node', responseMeta: appMeta[form] });

      const seen = await visit();

      expectPrivate(seen.first);
      expectPrivate(seen.login);
      expectPrivate(seen.whoami);
      expect(seen.again.get('cache-control')).toBe(PUBLIC);
    },
  );

  it.each(['fetch', 'node'] as const)(
    'keeps them private through authResponseMeta on the %s adapter',
    async (transport) => {
      env = await boot({ transport, responseMeta: authResponseMeta(appMeta.object) });

      const seen = await visit();

      expectPrivate(seen.first);
      expectPrivate(seen.login);
      expectPrivate(seen.whoami);
      expect(seen.again.get('cache-control')).toBe(PUBLIC);
      expect(seen.again.get('cdn-cache-control')).toBe(PUBLIC);
    },
  );

  it.each(['unwrapped', 'wrapped'] as const)(
    "keeps a signed-in subscription's stream private and its no-transform on the Node adapter (%s)",
    async (form) => {
      env = await boot({
        transport: 'node',
        responseMeta: form === 'wrapped' ? authResponseMeta(appMeta.headers) : appMeta.headers,
      });

      const headers = await signedInStream();

      expect(headers.get('cache-control')).toBe(`${NO_STORE}, no-transform`);
      expect(headers.get('cdn-cache-control')).toBeNull();
    },
  );

  it("keeps a signed-in subscription's stream private on the fetch adapter, joined to tRPC's own", async () => {
    env = await boot({ transport: 'fetch', responseMeta: authResponseMeta(appMeta.headers) });

    const headers = await signedInStream();

    // tRPC sets its stream headers over the context's, then joins the context's to them.
    expect(headers.get('cache-control')).toBe(`no-cache, no-transform, ${NO_STORE}`);
    expect(headers.get('cdn-cache-control')).toBeNull();
  });
});
