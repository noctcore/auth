// A115: cross-site WebSocket hijacking through the tRPC WebSocket adapter.
//
// A WebSocket has no CORS. A page on any origin can open a socket to the API,
// the browser sends the user's cookies with the upgrade (every cookie with
// `SameSite=None`, and `Lax` ones from a sibling subdomain), and the page
// reads every message: over HTTP the CSRF checks guard only mutations because
// a foreign page cannot read a query's answer, but over a socket it reads
// queries and subscriptions too, and runs mutations that send no CSRF header
// because a browser socket cannot send one.
//
// Stopped by: auth-trpc src/websocket.ts and src/context.ts:
//   `createAuthContext(...).ws(opts)` runs the core's Origin allowlist and
//   `Sec-Fetch-Site` checks (the functions the HTTP path's CSRF verdict runs,
//   with the same `allowedOrigins`, `crossSiteOrigins` and `allowSameSite`)
//   on the upgrade request, before anything reads the session, and refuses
//   the whole connection with `forbidden` when they fail. A missing Origin
//   (no browser sends one) is refused unless `webSocket.allowMissingOrigin`;
//   `Origin: null` (a sandboxed iframe, a file: page) is always refused.
// Learn: CSRF (/auth/learn/csrf/); Build: Use with tRPC; auth-trpc A033, A080
import { AuthConfigError } from '@noctcore/auth';
import { describe, expect, it, vi } from 'vitest';
import { createAuthContext, type AuthContextOptions } from '../../src';
import { buildRouter, CSRF_SECRET, EMAIL, makeAuth, ORIGIN, PASSWORD } from '../support';
import { serveWs, type WsClient } from '../ws-support';

const META = { ip: '203.0.113.1' };
const EVIL = 'https://evil.test';
const SHELL = 'app://desktop';

async function setup(options: Partial<AuthContextOptions> = {}) {
  const env = makeAuth({ secure: true, sameSite: 'none' });

  await env.auth.register({ email: EMAIL, password: PASSWORD, meta: META });

  const login = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: META });

  if (!login.ok || login.value.kind !== 'session') throw new Error('could not sign in');

  const { cookie } = login.value.session;

  const authContext = createAuthContext({
    auth: env.auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN], crossSiteOrigins: [SHELL] },
    ...options,
  });

  const validate = vi.spyOn(env.auth, 'validateRequest');
  const register = vi.spyOn(env.auth, 'register');

  const server = await serveWs({
    router: buildRouter(env.auth),
    createContext: (opts) => authContext.ws(opts),
  });

  return { env, server, validate, register, session: `${cookie.name}=${cookie.value}` };
}

/**
 * What a refused connection gets: no answer to a read the page tries, one
 * `forbidden` error, then the close.
 */
async function expectRefused(socket: WsClient): Promise<void> {
  const read = await socket.call('query', 'health').catch(() => undefined);

  expect(read?.result).toBeUndefined();

  await socket.closed;

  expect(socket.messages).toHaveLength(1);
  expect(socket.messages[0]).toMatchObject({ id: null, error: { message: 'forbidden' } });
}

describe('A115 cross-site WebSocket hijacking through tRPC', () => {
  it('refuses a socket opened from another origin with the victim cookies, before any read', async () => {
    const { server, validate, session } = await setup();

    try {
      const socket = await server.open({ origin: EVIL, cookie: session });

      // Without the check this socket read `me` and ran mutations as the victim.
      await expectRefused(socket);
      expect(validate).not.toHaveBeenCalled();
    } finally {
      await server.close();
    }
  });

  it('refuses a cross-origin socket on a first visit with no cookies too', async () => {
    const { server, register } = await setup();

    try {
      const socket = await server.open({ origin: EVIL });

      await expectRefused(socket);
      expect(register).not.toHaveBeenCalled();
    } finally {
      await server.close();
    }
  });

  it('lets a same-origin socket run a mutation with no CSRF token, and a foreign one none', async () => {
    const { server, session } = await setup();

    try {
      const own = await server.open({
        origin: ORIGIN,
        cookie: session,
        'sec-fetch-site': 'same-origin',
      });

      expect((await own.call('mutation', 'echo', { note: 'ok' })).result?.data).toEqual({
        note: 'ok',
      });

      const foreign = await server.open({ origin: EVIL, cookie: session });

      await expectRefused(foreign);
    } finally {
      await server.close();
    }
  });

  it('refuses a sibling subdomain unless allowSameSite, and a listed origin sent cross-site', async () => {
    const { server, session } = await setup();

    try {
      await expectRefused(
        await server.open({
          origin: 'https://admin.app.test',
          cookie: session,
          'sec-fetch-site': 'same-site',
        }),
      );

      // The page's own origin, but the browser says another site opened it.
      await expectRefused(
        await server.open({ origin: ORIGIN, cookie: session, 'sec-fetch-site': 'cross-site' }),
      );

      // A desktop shell listed in crossSiteOrigins is the one cross-site opener.
      const shell = await server.open({
        origin: SHELL,
        cookie: session,
        'sec-fetch-site': 'cross-site',
      });

      expect((await shell.call('query', 'me')).result?.data).toMatchObject({ email: EMAIL });
    } finally {
      await server.close();
    }
  });

  it('refuses a missing Origin by default, and a null Origin always', async () => {
    const { server, session, validate } = await setup();

    try {
      await expectRefused(await server.open({ cookie: session }));
      await expectRefused(await server.open({ origin: 'null', cookie: session }));
      expect(validate).not.toHaveBeenCalled();
    } finally {
      await server.close();
    }
  });

  it('accepts a missing Origin only with allowMissingOrigin, and still refuses a foreign one', async () => {
    const { server, session } = await setup({ webSocket: { allowMissingOrigin: true } });

    try {
      const native = await server.open({ cookie: session });

      expect((await native.call('query', 'me')).result?.data).toMatchObject({ email: EMAIL });

      await expectRefused(await server.open({ origin: EVIL, cookie: session }));
      await expectRefused(await server.open({ cookie: session, 'sec-fetch-site': 'cross-site' }));

      // A sandboxed iframe or a file: page sends `Origin: null` with the
      // cookies: it is a browser, never a native client, so it stays refused.
      await expectRefused(await server.open({ origin: 'null', cookie: session }));
    } finally {
      await server.close();
    }
  });

  it('refuses an allowMissingOrigin that is not a boolean when the context is created', () => {
    const env = makeAuth();

    for (const webSocket of [{ allowMissingOrigin: 'yes' }, 'on', null]) {
      expect(() =>
        createAuthContext({
          auth: env.auth,
          trustedHops: 0,
          csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
          webSocket: webSocket as never,
        }),
      ).toThrow(AuthConfigError);
    }
  });
});
