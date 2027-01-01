// A234: a session that owes an action calling an unmarked procedure, on tRPC.
//
// `auth.accounts.requireAction` puts an account in a restricted standing: it
// still signs in, so the user can reach the procedure that finishes the
// action (a forced password change, your terms). If the adapter's session
// check does not read the pending actions, that session calls every
// protected procedure, and an open subscription keeps streaming; if it reads
// them from the call, the client clears them.
//
// Stopped by: auth-trpc src/middlewares.ts (`authed`, and every check built
//   on it, `role`, `freshAuth` and the nestjs-trpc `AuthGuardMiddleware`,
//   refuses a session with pending actions with `action_required` unless
//   the procedure's meta `pendingActions` names one of them or `'*'`; the
//   actions come from validation on this request, never from the call, and
//   the same check runs when an open subscription is revalidated). A public
//   procedure (`publicProcedure`, or `auth: 'public'` under the guard) is not
//   refused, but one whose meta does not serve the actions gets no session:
//   `ctx.auth.session` and `ctx.auth.user()` are null.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { initTRPC } from '@trpc/server';
import { fetchRequestHandler } from '@trpc/server/adapters/fetch';
import { describe, expect, it } from 'vitest';
import {
  AuthGuardMiddleware,
  AUTH_ERROR_TRPC_CODES,
  authErrorFormatter,
  createAuthContext,
  createAuthMiddlewares,
  type AuthProcedureMeta,
  type AuthState,
} from '../../src';
import { CSRF_SECRET, EMAIL, makeAuth, ORIGIN, PASSWORD } from '../support';

const MINUTE = 60 * 1000;
const META = { ip: '203.0.113.1' };

const t = initTRPC
  .context<{ auth: AuthState }>()
  .meta<AuthProcedureMeta>()
  .create({ errorFormatter: authErrorFormatter });

const { protectedProcedure, publicProcedure, freshAuth, role, writesCookies } =
  createAuthMiddlewares(t);

/** What a public procedure sees of the caller. */
const caller = async ({ ctx }: { ctx: { auth: AuthState } }) => ({
  pending: ctx.auth.session?.pendingActions ?? null,
  user: (await ctx.auth.user())?.id ?? null,
});

/** Events the test pushes into an open subscription. */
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

const feed = channel();

const router = t.router({
  me: protectedProcedure.query(({ ctx }) => ctx.user.id),
  echo: protectedProcedure.input((value: unknown) => value).mutation(({ input }) => input),
  status: protectedProcedure
    .meta({ pendingActions: ['change-password'] })
    .query(({ ctx }) => ctx.session.pendingActions ?? []),
  anything: protectedProcedure.meta({ pendingActions: ['*'] }).query(() => 'any'),
  terms: protectedProcedure.meta({ pendingActions: ['accept-terms'] }).query(() => 'terms'),
  sensitive: protectedProcedure
    .meta({ pendingActions: ['change-password'] })
    .use(freshAuth())
    .mutation(() => 'changed'),
  admin: protectedProcedure
    .meta({ pendingActions: ['change-password'] })
    .use(role('admin'))
    .query(() => 'admin'),
  // A meta value that is not a list serves no action.
  malformed: protectedProcedure
    .meta({ pendingActions: 'change-password' as unknown as readonly string[] })
    .query(() => 'malformed'),
  ticks: protectedProcedure.subscription(({ signal }) => feed.events(signal)),
  whoami: publicProcedure.query(caller),
  publicTerms: publicProcedure.meta({ pendingActions: ['accept-terms'] }).query(caller),
  logout: publicProcedure.use(writesCookies).mutation(({ ctx }) => ctx.auth.signOut()),
});

async function signedIn() {
  const env = makeAuth();

  await env.auth.register({ email: EMAIL, password: PASSWORD, meta: META });

  const login = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: META });

  if (!login.ok || login.value.kind !== 'session') throw new Error('no session');

  const issued = login.value.session;
  const { userId } = issued.session;

  const context = createAuthContext({
    auth: env.auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    roles: () => [],
    revalidateSubscriptions: 0,
  });

  const page = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };

  // A page load hands out the CSRF cookie and token, as a browser would get them.
  const handout = new Headers();

  const { auth: loaded } = await context.fetch({
    req: new Request(ORIGIN, { headers: { ...page, cookie: `session=${issued.token}` } }),
    resHeaders: handout,
  });

  const { csrfToken } = loaded.csrfToken();
  const csrfCookie = handout.getSetCookie().find((line) => line.startsWith('csrf='));

  const ctx = async (headers: Record<string, string> = {}) =>
    context.fetch({
      req: new Request(ORIGIN, {
        method: 'POST',
        headers: {
          ...page,
          cookie: `session=${issued.token}; ${csrfCookie?.split(';')[0] ?? ''}`,
          'x-csrf-token': csrfToken,
          ...headers,
        },
      }),
      resHeaders: new Headers(),
    });

  const owe = async (action: string) => {
    expect(await env.auth.accounts.requireAction({ userId, action, actor: 'admin-1' })).toEqual({
      result: 'required',
    });
  };

  /** Opens `ticks` the way `httpSubscriptionLink` does, and reads its events. */
  const subscribe = async () => {
    const response = await fetchRequestHandler({
      endpoint: '/trpc',
      req: new Request(`${ORIGIN}/trpc/ticks`, {
        headers: { cookie: `session=${issued.token}`, origin: ORIGIN },
      }),
      router,
      createContext: (opts) => context.fetch(opts, { remoteAddress: META.ip }),
    });

    if (!response.body) throw new Error('the stream has no body');

    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = '';

    const next = async (): Promise<{ event: string; data: string } | 'closed'> => {
      for (;;) {
        const end = buffer.indexOf('\n\n');

        if (end !== -1) {
          const block = buffer.slice(0, end);

          buffer = buffer.slice(end + 2);

          const event = /^event: (.*)$/mu.exec(block)?.[1] ?? 'message';
          const data = /^data: (.*)$/mu.exec(block)?.[1] ?? '';

          if (event === 'connected') continue;

          return { event, data };
        }

        const chunk = await reader.read();

        if (chunk.done) return 'closed';

        buffer += chunk.value;
      }
    };

    return { next, close: () => reader.cancel() };
  };

  return {
    env,
    userId,
    ctx,
    owe,
    subscribe,
    caller: async (headers?: Record<string, string>) =>
      t.createCallerFactory(router)(await ctx(headers)),
  };
}

const REFUSED = { code: 'FORBIDDEN', message: 'action_required' };

describe('A234: a session that owes an action through tRPC', () => {
  it('refuses every procedure not marked for the action it owes, as FORBIDDEN', async () => {
    const { owe, caller } = await signedIn();

    await owe('change-password');

    const call = await caller();

    await expect(call.me()).rejects.toMatchObject(REFUSED);
    await expect(call.echo({})).rejects.toMatchObject(REFUSED);
    await expect(call.terms()).rejects.toMatchObject(REFUSED);
    await expect(call.malformed()).rejects.toMatchObject(REFUSED);

    expect(AUTH_ERROR_TRPC_CODES.action_required).toBe('FORBIDDEN');
  });

  it('lets it call the marked procedures, which keep their own requirements', async () => {
    const { env, owe, caller } = await signedIn();

    await owe('change-password');

    await expect((await caller()).status()).resolves.toEqual(['change-password']);
    await expect((await caller()).anything()).resolves.toBe('any');
    await expect((await caller()).sensitive()).resolves.toBe('changed');
    await expect((await caller()).admin()).rejects.toThrow('forbidden');

    env.clock.advance(11 * MINUTE);

    await expect((await caller()).sensitive()).rejects.toThrow('fresh_auth_required');
  });

  it('leaves a session that owes nothing on the marked procedures to their own requirements', async () => {
    const { env, caller } = await signedIn();

    await expect((await caller()).status()).resolves.toEqual([]);
    await expect((await caller()).sensitive()).resolves.toBe('changed');
    await expect((await caller()).admin()).rejects.toThrow('forbidden');

    env.clock.advance(11 * MINUTE);

    await expect((await caller()).sensitive()).rejects.toThrow('fresh_auth_required');
  });

  it('hands it to an unmarked public procedure as no session, and to a marked one as itself', async () => {
    const { userId, owe, caller: call } = await signedIn();

    expect(await (await call()).whoami()).toEqual({ pending: null, user: userId });

    await owe('accept-terms');

    expect(await (await call()).whoami()).toEqual({ pending: null, user: null });

    expect(await (await call()).publicTerms()).toEqual({
      pending: ['accept-terms'],
      user: userId,
    });

    // The cookie writers act on the request's session cookie, so a public
    // sign-out still ends the session.
    expect(await (await call()).terms()).toBe('terms');

    await (await call()).logout();

    await expect((await call()).terms()).rejects.toThrow('session_expired');
  });

  it('opens nothing for an input or a header that claims the action is done', async () => {
    const { owe, caller } = await signedIn();

    await owe('change-password');

    const call = await caller({ 'x-pending-actions': '', 'x-action': 'change-password' });

    await expect(call.me()).rejects.toMatchObject(REFUSED);
    await expect(call.echo({ pendingActions: [], cleared: true })).rejects.toMatchObject(REFUSED);
  });

  it('reads the actions on every request, so a change applies without a new sign-in', async () => {
    const { env, userId, owe, caller } = await signedIn();

    await expect((await caller()).me()).resolves.toBe(userId);

    await owe('accept-terms');
    await expect((await caller()).me()).rejects.toMatchObject(REFUSED);
    await expect((await caller()).terms()).resolves.toBe('terms');

    expect(await env.auth.accounts.clearAction({ userId, action: 'accept-terms' })).toEqual({
      result: 'cleared',
    });

    await expect((await caller()).me()).resolves.toBe(userId);
  });

  it('ends an open subscription once the account owes an action', async () => {
    const { owe, subscribe } = await signedIn();
    const stream = await subscribe();

    feed.push('first');
    expect(await stream.next()).toEqual({ event: 'message', data: '"first"' });

    await owe('change-password');
    feed.push('after the action');

    const refusal = await stream.next();

    expect(refusal).toMatchObject({ event: 'serialized-error' });

    expect(JSON.parse((refusal as { data: string }).data)).toMatchObject({
      message: 'action_required',
      data: { code: 'FORBIDDEN' },
    });

    expect(await stream.next()).toBe('closed');
  });

  it('holds on nestjs-trpc through the global guard', async () => {
    const { owe, ctx } = await signedIn();
    const next = () => Promise.resolve('ran');
    const guard = new AuthGuardMiddleware();

    await owe('change-password');

    await expect(guard.use({ ctx: await ctx(), type: 'query', next })).rejects.toThrow(
      'action_required',
    );

    await expect(
      guard.use({
        ctx: await ctx(),
        type: 'query',
        meta: { pendingActions: ['accept-terms'] },
        next,
      }),
    ).rejects.toThrow('action_required');

    await expect(
      guard.use({
        ctx: await ctx(),
        type: 'query',
        meta: { pendingActions: ['change-password'] },
        next,
      }),
    ).resolves.toBe('ran');

    // A public procedure runs, with no session unless its meta serves the action.
    const seen = async (meta: AuthProcedureMeta) => {
      const context = await ctx();

      return guard.use({
        ctx: context,
        type: 'query',
        meta,
        next: (opts?: { ctx?: object }) => {
          const auth = (opts?.ctx as { auth?: AuthState } | undefined)?.auth ?? context.auth;

          return Promise.resolve(auth.session?.pendingActions ?? null);
        },
      });
    };

    await expect(seen({ auth: 'public' })).resolves.toBeNull();

    await expect(seen({ auth: 'public', pendingActions: ['change-password'] })).resolves.toEqual([
      'change-password',
    ]);
  });
});
