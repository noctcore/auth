/**
 * `createAuthContext(...).ws(opts)` through the real `getWSConnectionHandler`
 * and a real `ws` client: what a socket's `ctx.auth` refuses, the touch rule
 * per call, one validation per call, subscriptions, the per-connection meta
 * and a store failure. The attacks are A103 (a revoked session on an open
 * socket) and A115 (cross-site WebSocket hijacking).
 */
import { AuthConfigError } from '@noctcore/auth';
import { initTRPC } from '@trpc/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  authErrorFormatter,
  createAuthContext,
  createAuthMiddlewares,
  type AuthContextOptions,
  type AuthProcedureMeta,
  type AuthState,
} from '../src';
import { buildRouter, CSRF_SECRET, EMAIL, makeAuth, ORIGIN, PASSWORD } from './support';
import { serveWs } from './ws-support';

const META = { ip: '203.0.113.1' };

let closeServer: (() => Promise<void>) | undefined;

afterEach(async () => {
  await closeServer?.();
  closeServer = undefined;
});

/** Pushes events into an open subscription, one at a time. */
function channel() {
  const queued: string[] = [];
  let wake: (() => void) | undefined;

  return {
    push(value: string) {
      queued.push(value);
      wake?.();
    },
    async *events(signal: AbortSignal | undefined): AsyncGenerator<string> {
      while (!signal?.aborted) {
        const next = queued.shift();

        if (next !== undefined) {
          yield next;
          continue;
        }

        await new Promise<void>((resolve) => {
          wake = resolve;
          signal?.addEventListener('abort', () => resolve(), { once: true });
        });
      }
    },
  };
}

const t = initTRPC
  .context<{ auth: AuthState }>()
  .meta<AuthProcedureMeta>()
  .create({ errorFormatter: authErrorFormatter });

const { protectedProcedure } = createAuthMiddlewares(t);

/** Procedures the shared test router does not have. */
function extraRouter(feed: ReturnType<typeof channel>) {
  return t.router({
    ticks: protectedProcedure.subscription(({ signal }) => feed.events(signal)),
    /** No adapter middleware at all: reads the connection's own `ctx.auth`. */
    bare: t.procedure.query(async ({ ctx }) => ({
      session: ctx.auth.session?.userId ?? null,
      user: (await ctx.auth.user())?.id ?? null,
    })),
  });
}

async function setup(
  options: Partial<AuthContextOptions> = {},
  router: 'shared' | 'extra' = 'shared',
) {
  const env = makeAuth();

  await env.auth.register({ email: EMAIL, password: PASSWORD, meta: META });

  const login = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: META });

  if (!login.ok || login.value.kind !== 'session') throw new Error('could not sign in');

  const { cookie } = login.value.session;
  const feed = channel();
  const roles = vi.fn(() => ['admin']);

  const authContext = createAuthContext({
    auth: env.auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    roles,
    ...options,
  });

  const server = await serveWs({
    router: router === 'shared' ? buildRouter(env.auth) : extraRouter(feed),
    createContext: (opts) => authContext.ws(opts),
  });

  closeServer = server.close;

  const open = (headers: Record<string, string> = {}) =>
    server.open({ origin: ORIGIN, cookie: `${cookie.name}=${cookie.value}`, ...headers });

  return { env, server, open, feed, roles, authContext, token: cookie.value };
}

describe('ws(opts): what a socket cannot do', () => {
  it('refuses ctx.auth.csrfToken() with an error that says why', async () => {
    const { server, open } = await setup();
    const socket = await open();

    const answer = await socket.call('query', 'csrfToken');

    expect(answer.error?.message).toBe('internal');
    expect(server.errors).toHaveLength(1);
    expect(server.errors[0]).toBeInstanceOf(AuthConfigError);

    expect((server.errors[0] as Error).message).toMatch(
      /ctx\.auth\.csrfToken\(\) cannot run on a WebSocket connection: a socket sets no cookies/,
    );

    expect(socket.isOpen).toBe(true);
  });

  it('refuses a writesCookies procedure before the flow runs', async () => {
    const { env, server, open } = await setup();
    const login = vi.spyOn(env.auth, 'login');
    const socket = await open();

    const answer = await socket.call('mutation', 'login', { email: EMAIL, password: PASSWORD });

    expect(answer.error?.message).toBe('internal');
    expect(login).not.toHaveBeenCalled();

    expect((server.errors[0] as Error).message).toMatch(
      /a WebSocket connection cannot set a cookie after its upgrade/,
    );
  });

  it('refuses the writers from untyped code too', async () => {
    const { authContext } = await setup();

    const { auth } = await authContext.ws({
      req: {
        headers: { origin: ORIGIN, upgrade: 'websocket' },
        socket: { remoteAddress: '127.0.0.1' },
      },
    });

    const writer = auth as unknown as Record<'setSession' | 'signOut' | 'clearSession', () => void>;

    for (const name of ['setSession', 'signOut', 'clearSession'] as const) {
      expect(() => writer[name]()).toThrow(/cannot run on a WebSocket connection/);
    }
  });

  it('refuses a request that is not a WebSocket upgrade', async () => {
    const { authContext } = await setup();

    // An HTTP request with an allowed Origin, as an app wiring ws into the HTTP adapter sends.
    for (const headers of [{ origin: ORIGIN }, { origin: ORIGIN, upgrade: 'h2c' }]) {
      await expect(authContext.ws({ req: { method: 'POST', headers } })).rejects.toThrow(
        /got a request that is not a WebSocket upgrade/,
      );
    }

    // The header is matched without regard to case, as browsers and proxies vary.
    await expect(
      authContext.ws({ req: { headers: { origin: ORIGIN, upgrade: 'WebSocket' } } }),
    ).resolves.toHaveProperty('auth');
  });

  it('refuses context options with no upgrade request', async () => {
    const { authContext } = await setup();

    for (const input of [undefined, {}, { req: {} }, { req: { headers: null } }]) {
      await expect(authContext.ws(input as never)).rejects.toThrow(
        /needs the WebSocket adapter's context options/,
      );
    }
  });
});

describe('ws(opts): the session on every call', () => {
  it('validates once per call, touching by the touch rule', async () => {
    const { env, open } = await setup();
    const validate = vi.spyOn(env.auth, 'validateRequest');
    const socket = await open();

    // The connection itself reads nothing.
    expect(validate).not.toHaveBeenCalled();

    await socket.call('query', 'me');
    await socket.call('query', 'poll');
    // `role` after `authed` in one chain: still one validation for the call.
    await socket.call('query', 'admin');

    expect(validate.mock.calls.map(([input]) => input.touch)).toEqual([true, false, true]);
  });

  it('touches on no call when the touch option is false, or by the predicate', async () => {
    const off = await setup({ touch: false });
    const offValidate = vi.spyOn(off.env.auth, 'validateRequest');

    await (await off.open()).call('query', 'me');

    expect(offValidate.mock.calls[0]?.[0].touch).toBe(false);
    await off.server.close();

    const predicate = vi.fn((path: string) => path !== 'me');
    const picky = await setup({ touch: predicate });
    const pickyValidate = vi.spyOn(picky.env.auth, 'validateRequest');
    const socket = await picky.open();

    await socket.call('query', 'me');
    await socket.call('query', 'whoami');

    expect(pickyValidate.mock.calls.map(([input]) => input.touch)).toEqual([false, true]);
    expect(predicate.mock.calls.map(([path]) => path)).toEqual(['me', 'whoami']);
  });

  it('reads the role on every call, with the user loaded for that call', async () => {
    const { open, roles } = await setup();
    const socket = await open();

    expect((await socket.call('query', 'admin')).result?.data).toEqual({ admin: true });

    roles.mockReturnValue([]);

    expect((await socket.call('query', 'admin')).error?.message).toBe('forbidden');
  });

  it('gives a procedure with no adapter middleware no session, never a stale one', async () => {
    const { open } = await setup({}, 'extra');
    const socket = await open();

    expect((await socket.call('query', 'bare')).result?.data).toEqual({
      session: null,
      user: null,
    });
  });

  it('ends a running subscription at its next event once the session is revoked', async () => {
    const { env, open, feed, token } = await setup({ revalidateSubscriptions: 0 }, 'extra');
    const socket = await open();
    const id = socket.subscribe('ticks');

    feed.push('one');
    await socket.waitFor((message) => message.id === id && message.result?.type === 'data');

    await env.auth.logout({ token, meta: META });
    feed.push('two');

    const ended = await socket.waitFor((message) => message.id === id && 'error' in message);

    expect(ended.error?.message).toBe('session_expired');
    expect(JSON.stringify(socket.of(id))).not.toContain('"two"');
    expect(socket.isOpen).toBe(true);
  });

  it('answers internal when the store fails on a call, logging only the error name', async () => {
    const { env, open } = await setup();
    const logged = vi.spyOn(env.auth.context.logger, 'error');
    const socket = await open();

    vi.spyOn(env.auth, 'validateRequest').mockRejectedValueOnce(
      Object.assign(new Error('store down for session key 4f2a'), { name: 'StoreError' }),
    );

    expect((await socket.call('query', 'me')).error?.message).toBe('internal');

    expect(logged).toHaveBeenCalledWith('auth-trpc could not validate a WebSocket call', {
      error: 'StoreError',
    });

    // A rejection that is not an Error is logged by its type only.
    vi.spyOn(env.auth, 'validateRequest').mockRejectedValueOnce('session key 4f2a');

    expect((await socket.call('query', 'me')).error?.message).toBe('internal');

    expect(logged).toHaveBeenLastCalledWith('auth-trpc could not validate a WebSocket call', {
      error: 'string',
    });

    // The next call validates again and answers.
    expect((await socket.call('query', 'me')).result?.data).toMatchObject({ email: EMAIL });
  });
});

describe('ws(opts): the per-connection meta', () => {
  it('comes from the upgrade request, through the trusted hops', async () => {
    const { open } = await setup({ trustedHops: 1 });

    const socket = await open({
      'user-agent': 'socket-test/1.0',
      'x-forwarded-for': '198.51.100.7',
    });

    expect((await socket.call('query', 'meta')).result?.data).toEqual({
      ip: '198.51.100.7',
      userAgent: 'socket-test/1.0',
      origin: ORIGIN,
    });
  });
});
