// A103: keeping a revoked session alive on a tRPC WebSocket, or breaking
// every first visit that opens one.
//
// tRPC's WebSocket adapter (`applyWSSHandler`, `getWSConnectionHandler`)
// builds the context once per connection and passes the socket as `res`. A
// socket cannot set headers, so the cookie handouts of a first visit fail and
// tRPC closes the connection with `internal`. A browser whose cookies happen
// to be current connects, and its session is validated once: after a sign-out,
// a password change or a revocation, every query and subscription on that
// socket still runs as the user until the socket closes.
//
// Stopped by: auth-trpc src/context.ts and src/middlewares.ts:
//   `createAuthContext(...).ws(opts)` is the WebSocket entry point. It hands
//   out no cookie, and every adapter middleware that reads the session
//   validates the upgrade's session token again on each call, handing the
//   procedure the session as it is now, so a sign-out or a revocation refuses
//   the next call on an open socket. `node` still refuses a `res` that cannot
//   set headers (the socket), before it reads a cookie or validates a
//   session, with an `AuthConfigError` pointing at `ws`.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/); Build: Use with tRPC
import { EventEmitter } from 'node:events';
import { AuthConfigError } from '@noctcore/auth';
import { getWSConnectionHandler } from '@trpc/server/adapters/ws';
import { describe, expect, it, vi } from 'vitest';
import { createAuthContext } from '../../src';
import { buildRouter, CSRF_SECRET, EMAIL, makeAuth, ORIGIN, PASSWORD } from '../support';
import { serveWs } from '../ws-support';

/** Just enough of a `ws` socket for tRPC's connection handler. */
class FakeSocket extends EventEmitter {
  readyState = 1;
  closed = false;
  readonly sent: unknown[] = [];

  send(data: string): void {
    this.sent.push(JSON.parse(data));
  }

  close(): void {
    this.closed = true;
    this.readyState = 3;
  }
}

async function settle(): Promise<void> {
  for (let i = 0; i < 5; i++) await new Promise((resolve) => setImmediate(resolve));
}

async function setup() {
  const env = makeAuth();

  await env.auth.register({ email: EMAIL, password: PASSWORD, meta: { ip: '203.0.113.1' } });

  const authContext = createAuthContext({
    auth: env.auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
  });

  const errors: unknown[] = [];

  const onConnection = getWSConnectionHandler({
    // Read by applyWSSHandler only, which this test stands in for.
    wss: undefined as never,
    router: buildRouter(env.auth),
    // The socket is no Node response: the cast lets the test pass it, as untyped code would.
    createContext: (opts) => authContext.node(opts as never),
    onError: ({ error }) => errors.push(error.cause),
  });

  /** Opens a socket the way `applyWSSHandler` does, with these cookies. */
  const open = (cookie?: string) => {
    const socket = new FakeSocket();

    onConnection(
      socket as never,
      {
        method: 'GET',
        url: '/trpc',
        headers: { host: 'app.test', origin: ORIGIN, ...(cookie ? { cookie } : {}) },
        socket: { remoteAddress: '127.0.0.1' },
      } as never,
    );

    return socket;
  };

  return { env, authContext, errors, open };
}

describe('A103 a tRPC WebSocket connection through node', () => {
  it('is refused on a first visit with a config error pointing at ws, not a crash', async () => {
    const { errors, open } = await setup();

    const socket = open();

    await settle();

    expect(socket.closed).toBe(true);
    expect(socket.sent).toHaveLength(1);
    expect(socket.sent[0]).toMatchObject({ id: null, error: { message: 'internal' } });
    expect(errors).toHaveLength(1);
    expect(errors[0]).toBeInstanceOf(AuthConfigError);
    expect((errors[0] as Error).message).toMatch(/use createAuthContext\(\.\.\.\)\.ws\(opts\)/);
  });

  it('is refused for a signed-in browser too, so a revoked session cannot live on in it', async () => {
    const { env, authContext, errors, open } = await setup();

    const login = await env.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: { ip: '203.0.113.1' },
    });

    if (!login.ok || login.value.kind !== 'session') throw new Error('could not sign in');

    const { cookie } = login.value.session;
    const session = `${cookie.name}=${cookie.value}`;

    // A plain HTTP request hands out the CSRF cookie bound to the session, so
    // the browser holds current cookies when it opens the socket.
    const headers = new Map<string, string[]>();

    await authContext.node({
      req: { method: 'GET', headers: { cookie: session } },
      res: {
        getHeader: (name) => headers.get(name),
        setHeader: (name, value) => headers.set(name, value as string[]),
      },
    });

    const csrf = (headers.get('set-cookie') ?? []).map((line) => line.split(';')[0]).join('; ');

    expect(csrf).toContain('csrf');

    const socket = open(`${session}; ${csrf}`);

    await settle();

    // Before the refusal this connection opened and kept answering as the
    // user after the sign-out below.
    socket.emit(
      'message',
      Buffer.from(JSON.stringify({ id: 1, method: 'query', params: { path: 'whoami' } })),
      false,
    );

    await settle();
    await env.auth.logout({ token: cookie.value, meta: { ip: '203.0.113.1' } });

    socket.emit(
      'message',
      Buffer.from(JSON.stringify({ id: 2, method: 'query', params: { path: 'whoami' } })),
      false,
    );

    await settle();

    expect(socket.closed).toBe(true);
    expect(JSON.stringify(socket.sent)).not.toContain('"result"');
    expect(errors[0]).toBeInstanceOf(AuthConfigError);
  });

  it('refuses any res that cannot both read and set headers, before reading the request', async () => {
    const { env, authContext } = await setup();
    const validate = vi.spyOn(env.auth, 'validateRequest');

    // A request whose every read throws: the refusal must come first.
    const req = new Proxy(
      {},
      {
        get: () => {
          throw new Error('the request was read');
        },
      },
    );

    for (const res of [
      undefined,
      {},
      { setHeader: () => undefined },
      // A Fastify reply: getHeader and header(), with setHeader only on reply.raw.
      { getHeader: () => undefined, header: () => undefined, raw: { setHeader: () => undefined } },
    ]) {
      const refusal = authContext.node({ req, res } as never);

      await expect(refusal).rejects.toBeInstanceOf(AuthConfigError);
      await expect(refusal).rejects.toThrow(/cannot set headers/);
    }

    expect(validate).not.toHaveBeenCalled();
  });
});

const META = { ip: '203.0.113.1' };

/** A real `ws` server serving the test router through `ws(opts)`, and a signed-in session. */
async function serveSigned() {
  const env = makeAuth();

  await env.auth.register({ email: EMAIL, password: PASSWORD, meta: META });

  const authContext = createAuthContext({
    auth: env.auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
  });

  const server = await serveWs({
    router: buildRouter(env.auth),
    createContext: (opts) => authContext.ws(opts),
  });

  const signIn = async () => {
    const login = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('could not sign in');

    const { cookie } = login.value.session;

    return { token: cookie.value, cookie: `${cookie.name}=${cookie.value}` };
  };

  return { env, server, signIn };
}

describe('A103 a tRPC WebSocket connection through ws(opts)', () => {
  it('refuses the next call on an open socket after a sign-out, and keeps the socket', async () => {
    const { env, server, signIn } = await serveSigned();

    try {
      const session = await signIn();
      const socket = await server.open({ origin: ORIGIN, cookie: session.cookie });
      const before = await socket.call('query', 'me');

      expect(before.result?.data).toMatchObject({ email: EMAIL });

      await env.auth.logout({ token: session.token, meta: META });

      // Before per-call validation this answered as the user until the socket closed.
      const after = await socket.call('query', 'me');

      expect(after.result).toBeUndefined();
      expect(after.error?.message).toBe('session_expired');

      // Public procedures go on, seeing the session as it is now: gone.
      const whoami = await socket.call('query', 'whoami');

      expect(whoami.result?.data).toEqual({ user: null });
      expect(socket.isOpen).toBe(true);
    } finally {
      await server.close();
    }
  });

  it('refuses the next call after every session is revoked from another browser', async () => {
    const { env, server, signIn } = await serveSigned();

    try {
      const onSocket = await signIn();
      const elsewhere = await signIn();
      const socket = await server.open({ origin: ORIGIN, cookie: onSocket.cookie });

      expect((await socket.call('mutation', 'echo', { note: 'hi' })).result?.data).toEqual({
        note: 'hi',
      });

      const validated = await env.auth.validateRequest({ token: elsewhere.token, meta: META });

      if (!validated.ok) throw new Error('could not validate the other session');

      await env.auth.sessions.revokeAll({ session: validated.value, meta: META });

      const refused = await socket.call('mutation', 'echo', { note: 'hi' });

      expect(refused.error?.message).toBe('session_expired');
      expect(socket.isOpen).toBe(true);
    } finally {
      await server.close();
    }
  });

  it('connects on a first visit with no cookies, and nothing tries to write a header', async () => {
    const env = makeAuth();

    const authContext = createAuthContext({
      auth: env.auth,
      trustedHops: 0,
      csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    });

    // Any read of the socket throws, so a cookie or header write would end
    // the connection with `internal` instead of answering.
    const trap = new Proxy(
      {},
      {
        get: (_target, key) => {
          throw new Error(`the socket was read: ${String(key)}`);
        },
      },
    );

    const server = await serveWs({
      router: buildRouter(env.auth),
      createContext: (opts) => authContext.ws({ ...opts, res: trap }),
    });

    try {
      const socket = await server.open({ origin: ORIGIN });

      expect(socket.upgrade?.headers).toBeDefined();
      expect(socket.upgrade?.headers['set-cookie']).toBeUndefined();
      expect((await socket.call('query', 'whoami')).result?.data).toEqual({ user: null });
      expect((await socket.call('query', 'health')).result?.data).toEqual({ ok: true });
      expect(server.errors).toEqual([]);
      expect(socket.isOpen).toBe(true);
    } finally {
      await server.close();
    }
  });
});
