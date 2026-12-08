// Handing the CSRF token to a client that cannot read the API's cookies (a
// desktop shell on its own scheme, a web app on another origin): the browser
// engine still stores and sends the cookies, but the client's script never
// sees them, so it reads the token from `ctx.auth.csrfToken()` in a public
// query and echoes it in the header.
import { afterEach, describe, expect, it } from 'vitest';
import { AuthConfigError } from '@noctcore/auth';
import type { ResponseMeta } from '@trpc/server/http';
import { authResponseMeta, createAuthContext } from '../src';
import {
  boot,
  Browser,
  CSRF_SECRET,
  EMAIL,
  failure,
  makeAuth,
  ORIGIN,
  PASSWORD,
  type Booted,
} from './support';

const SHELL = 'app://desktop';

const withShell = {
  cookie: {
    secure: true,
    sameSite: (origin: string | undefined) => (origin === SHELL ? 'none' : 'lax'),
  },
  options: {
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN], crossSiteOrigins: [SHELL] },
  },
} as const;

/** The value the last response's `Set-Cookie` gave `name`, or undefined when it set none. */
const setValue = (browser: Browser, name: string) =>
  browser.lastSetCookies
    .find((line) => line.startsWith(`${name}=`))
    ?.split(';')[0]
    ?.slice(name.length + 1);

describe.each(['fetch', 'node'] as const)('ctx.auth.csrfToken on the %s adapter', (transport) => {
  let env: Booted;

  afterEach(async () => {
    await env.close();
  });

  it('lets a client with no cookie access sign in, and get a token for its session after a restart', async () => {
    env = await boot({ transport, ...withShell });

    // The engine keeps the cookies; the script holds only the token it was handed.
    const shell = new Browser(env);
    let token = '';

    const use = () => {
      shell.override = { origin: SHELL, 'sec-fetch-site': 'cross-site', 'x-csrf-token': token };
    };

    use();
    token = (await shell.client.csrfToken.query()).csrfToken;
    use();

    const login = await shell.client.login.mutate({ email: EMAIL, password: PASSWORD });

    token = (login as { csrfToken: string }).csrfToken;
    use();
    await expect(shell.client.echo.mutate({ note: 'hi' })).resolves.toEqual({ note: 'hi' });

    // A restart: the script's memory and the browser-session cookies are gone.
    token = '';
    use();
    shell.cookies.delete('__Host-csrf');
    shell.cookies.delete('__Host-presession');
    expect((await failure(shell.client.echo.mutate({ note: 'hi' }))).data?.code).toBe('FORBIDDEN');

    token = (await shell.client.csrfToken.query()).csrfToken;
    use();

    await expect(shell.client.echo.mutate({ note: 'hi' })).resolves.toEqual({ note: 'hi' });
    await expect(shell.client.whoami.query()).resolves.toEqual({ user: env.userId });
  });

  it('returns exactly the csrf cookie the response sets or keeps, with no-store', async () => {
    env = await boot({ transport });
    const browser = new Browser(env);

    // No cookie yet: the response mints the pre-session and the cookie.
    const first = await browser.client.csrfToken.query();

    expect(browser.lastHeaders.get('cache-control')).toBe('private, no-store');
    expect(setValue(browser, 'presession')).toBeDefined();
    expect(first.csrfToken).toBe(setValue(browser, 'csrf'));

    // A current cookie: kept, and returned as it is.
    const second = await browser.client.csrfToken.query();

    expect(browser.lastSetCookies).toEqual([]);
    expect(second.csrfToken).toBe(browser.csrf);

    // Signed in with a cookie still bound to the pre-session: a new one is set.
    await browser.client.login.mutate({ email: EMAIL, password: PASSWORD });
    browser.cookies.set('csrf', first.csrfToken);

    const third = await browser.client.csrfToken.query();

    expect(setValue(browser, 'csrf')).toBe(third.csrfToken);
    expect(third.csrfToken).not.toBe(first.csrfToken);
  });

  it('refuses a request with an unsafe method and a streamed batch, and leaves no-store off other queries', async () => {
    env = await boot({ transport });
    const browser = new Browser(env);

    // The first visit is handed its cookies, so it is private: the next one is not.
    await browser.client.health.query();
    await browser.client.health.query();
    expect(browser.lastHeaders.get('cache-control')).toBeNull();

    const unsafe = await failure(browser.client.csrfTokenByPost.mutate());

    expect(unsafe.message).toBe('internal');

    const streamed = new Browser(env, undefined, 'stream');

    streamed.cookies.set('csrf', browser.csrf);
    streamed.cookies.set('presession', browser.cookies.get('presession') ?? '');

    expect((await failure(streamed.client.csrfToken.query())).message).toBe('internal');
  });
});

// An app's own `responseMeta` runs after the procedures and its headers
// replace or join the `private, no-store` the context set; `authResponseMeta`
// keeps it (and on the Node adapters the core's `enforceNoStore` does too).
const CACHED = 'public, s-maxage=60';

const appMeta: Record<'headers' | 'object', () => ResponseMeta> = {
  headers: () => ({ headers: new Headers({ 'cache-control': CACHED, 'x-app': 'kept' }) }),
  object: () => ({ headers: { 'Cache-Control': CACHED, 'x-app': 'kept' } }),
};

describe.each(['fetch', 'node'] as const)('authResponseMeta on the %s adapter', (transport) => {
  let env: Booted;

  afterEach(async () => {
    await env.close();
  });

  it.each(['headers', 'object'] as const)(
    'keeps no-store on the token, and the app cache rule elsewhere (%s form)',
    async (form) => {
      env = await boot({ transport, responseMeta: authResponseMeta(appMeta[form]) });
      const browser = new Browser(env);

      // The first visit is handed its cookies, so it is private: the next one is not.
      await browser.client.health.query();
      await browser.client.health.query();
      expect(browser.lastHeaders.get('cache-control')).toBe(CACHED);

      await browser.client.csrfToken.query();
      expect(browser.lastHeaders.get('cache-control')).toBe('private, no-store');
      expect(browser.lastHeaders.get('x-app')).toBe('kept');

      // Batched with a cached query, the whole response is kept out of caches.
      const batch = new Browser(env, undefined, 'batch');

      batch.cookies.set('csrf', browser.csrf);
      batch.cookies.set('presession', browser.cookies.get('presession') ?? '');
      await Promise.all([batch.client.health.query(), batch.client.csrfToken.query()]);
      expect(batch.lastHeaders.get('cache-control')).toBe('private, no-store');
    },
  );

  // A CDN reads these instead of `Cache-Control`, so they go too.
  it.each([
    ['headers', 'CDN-Cache-Control'],
    ['object', 'CDN-Cache-Control'],
    ['object', 'Cloudflare-CDN-Cache-Control'],
    ['headers', 'Cloudflare-CDN-Cache-Control'],
    ['headers', 'Surrogate-Control'],
    ['object', 'Surrogate-Control'],
    ['headers', 'X-Accel-Expires'],
    ['object', 'X-Accel-Expires'],
    ['headers', 'Edge-Control'],
    ['object', 'Edge-Control'],
    ['object', 'cDn-CaChE-cOnTrOl'],
  ] as const)('drops a %s-form %s from the token response', async (form, name) => {
    const rule = 'public, max-age=60';

    const meta = (): ResponseMeta => ({
      headers: form === 'headers' ? new Headers({ [name]: rule }) : { [name]: rule },
    });

    env = await boot({ transport, responseMeta: authResponseMeta(meta) });
    const browser = new Browser(env);

    // The first visit is handed its cookies, so it is private: the next one is not.
    await browser.client.health.query();
    await browser.client.health.query();
    expect(browser.lastHeaders.get(name)).toBe(rule);

    await browser.client.csrfToken.query();
    expect(browser.lastHeaders.get(name)).toBeNull();
    expect(browser.lastHeaders.get('cache-control')).toBe('private, no-store');
  });

  it('drops an array-valued object header from the token response', async () => {
    const meta = (): ResponseMeta => ({
      headers: { 'Surrogate-Control': ['max-age=60', 'content="ESI/1.0"'], 'x-app': 'kept' },
    });

    env = await boot({ transport, responseMeta: authResponseMeta(meta) });
    const browser = new Browser(env);

    // The first visit is handed its cookies, so it is private: the next one is not.
    await browser.client.health.query();
    await browser.client.health.query();
    expect(browser.lastHeaders.get('surrogate-control')).toBe('max-age=60, content="ESI/1.0"');

    await browser.client.csrfToken.query();
    expect(browser.lastHeaders.get('surrogate-control')).toBeNull();
    expect(browser.lastHeaders.get('x-app')).toBe('kept');
  });

  it('works with no app responseMeta', async () => {
    env = await boot({ transport, responseMeta: authResponseMeta() });
    const browser = new Browser(env);

    // The first visit is handed its cookies, so it is private: the next one is not.
    await browser.client.health.query();
    await browser.client.health.query();
    expect(browser.lastHeaders.get('cache-control')).toBeNull();
    await browser.client.csrfToken.query();
    expect(browser.lastHeaders.get('cache-control')).toBe('private, no-store');
  });
});

describe('ctx.auth.csrfToken outside a plain query', () => {
  const context = () =>
    createAuthContext({
      auth: makeAuth().auth,
      trustedHops: 0,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    });

  it('refuses a subscription, whose stream sends its headers before any procedure runs', async () => {
    const resHeaders = new Headers();

    const ctx = await context().fetch({
      req: new Request(ORIGIN),
      resHeaders,
      info: { calls: [{ path: 'events' }], type: 'subscription' },
    });

    expect(() => ctx.auth.csrfToken()).toThrow(AuthConfigError);
    // Private for the pre-session cookies this first visit was handed, not for a token.
    expect(resHeaders.get('cache-control')).toBe('private, no-store');
    expect(resHeaders.getSetCookie()).toHaveLength(2);
  });

  it('sets no-store once on a Headers object, and appends on a writer with no set', async () => {
    const real = new Headers({ 'cache-control': 'public' });
    const ctx = await context().fetch({ req: new Request(ORIGIN), resHeaders: real });

    ctx.auth.csrfToken();
    expect(real.get('cache-control')).toBe('private, no-store');

    const appended: [string, string][] = [];

    const bare = await context().fetch({
      req: new Request(ORIGIN),
      resHeaders: { append: (name, value) => appended.push([name, value]) },
    });

    bare.auth.csrfToken();
    expect(appended).toContainEqual(['cache-control', 'private, no-store']);
  });

  it('leaves the app meta alone when the context is not the auth context', () => {
    const meta = { headers: { 'cache-control': 'public' } };

    expect(authResponseMeta(() => meta)({ ctx: undefined })).toBe(meta);
    expect(authResponseMeta(() => meta)({ ctx: { auth: {} } })).toBe(meta);
  });
});
