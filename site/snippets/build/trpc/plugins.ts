import { clientIp, markNoStore, type RequestMeta } from '@noctcore/auth';
import { initTRPC, TRPCError } from '@trpc/server';
import { fetchRequestHandler } from '@trpc/server/adapters/fetch';
import type { AppAuth as KeyAuth } from '../api-keys/auth';
import { withKey } from '../api-keys/routes';
import type { AppAuth as OAuthAuth } from '../oidc/auth';
import type { AppAuth as DeviceAuth } from '../device-code/auth';
import { pollLogin, startLogin } from '../device-code/routes';
import { callback, start } from '../oidc/routes';

// The request metadata for the routes below, which sit beside the tRPC handler
// and so have no `ctx.auth.meta`. Use the same trusted hops as createAuthContext.
function metaOf(req: Request, remoteAddress: string | undefined, trustedHops: number): RequestMeta {
  return {
    ip:
      clientIp({
        remoteAddress,
        forwardedFor: req.headers.get('x-forwarded-for') ?? undefined,
        trustedHops,
      }) ?? 'unknown',
    userAgent: req.headers.get('user-agent') ?? '',
  };
}

// OAuth ---------------------------------------------------------------------
// The provider sends the browser back with a GET and the answer is a redirect
// with cookies, so it is a plain HTTP route next to the tRPC handler, not a
// procedure. The state cookie is its check; the tRPC CSRF steps do not apply.

function toResponse(reply: { location: string; setCookie: string[] }): Response {
  const headers = new Headers({ location: reply.location });

  for (const cookie of reply.setCookie) headers.append('set-cookie', cookie);

  // It sets cookies (the flow's state, the session): never kept by a shared cache.
  markNoStore(headers);

  return new Response(null, { status: 302, headers });
}

/** Mount `GET /auth/:provider` and `GET /auth/:provider/callback` beside `/trpc`. */
export function createOAuthRoutes(auth: OAuthAuth, trustedHops: number) {
  return async (req: Request, remoteAddress?: string): Promise<Response | null> => {
    const url = new URL(req.url);
    const match = /^\/auth\/([^/]+)(\/callback)?$/u.exec(url.pathname);

    if (req.method !== 'GET' || match === null) return null;

    const provider = decodeURIComponent(match[1] ?? '');
    const meta = metaOf(req, remoteAddress, trustedHops);

    if (match[2] === undefined) {
      return toResponse(await start(auth, provider, url.searchParams.get('returnTo'), meta));
    }

    // A link started from a session: validate the cookie and pass the session in.
    const cookieHeader = req.headers.get('cookie') ?? undefined;
    const validated = await auth.validateRequest({
      token: auth.readSessionToken(cookieHeader),
      meta,
    });
    const session = validated.ok ? validated.value : null;

    return toResponse(
      await callback(auth, provider, url.searchParams, cookieHeader, session, meta),
    );
  };
}

// API keys ------------------------------------------------------------------
// A key route reads no cookie and carries no Origin, so the session and CSRF
// steps of `publicProcedure` and `authed` would refuse it. Build it on a bare
// procedure of its own that runs `verify`, in a router served at its own path.

interface KeyContext {
  readonly req: Request;
  readonly meta: RequestMeta;
}

const k = initTRPC.context<KeyContext>().create();

export function createKeyRouter(auth: KeyAuth) {
  // `req.url` is the full URL, so a key sent in the query string is refused.
  const keyed = (scope: string) =>
    k.procedure.use(async ({ ctx, next }) => {
      const checked = await withKey(
        auth,
        { headers: ctx.req.headers, url: ctx.req.url, meta: ctx.meta },
        scope,
      );

      if ('reply' in checked) {
        throw new TRPCError({
          code:
            checked.reply.status === 429
              ? 'TOO_MANY_REQUESTS'
              : checked.reply.status === 403
                ? 'FORBIDDEN'
                : 'UNAUTHORIZED',
        });
      }

      return next({ ctx: { key: checked.key } });
    });

  return k.router({
    whoami: keyed('repo:read').query(({ ctx }) => ({
      userId: ctx.key.user.id,
      scopes: ctx.key.scopes,
    })),
  });
}

// Device codes ----------------------------------------------------------------
// The CLI's start and poll calls have no cookie and no session, so they are bare
// procedures too, in a router served at its own path. Lookup, approve and deny
// are ordinary `authed` mutations on the cookie router (see the device-code guide).

const body = (input: unknown): Record<string, unknown> =>
  typeof input === 'object' && input !== null ? (input as Record<string, unknown>) : {};

export function createDeviceRouter(auth: DeviceAuth) {
  const refuse = (reply: { status: number; body: unknown }): never => {
    // RFC 8628 error bodies (authorization_pending, slow_down) ride in the message.
    throw new TRPCError({
      code: reply.status === 429 ? 'TOO_MANY_REQUESTS' : 'BAD_REQUEST',
      message: JSON.stringify(reply.body),
    });
  };

  return k.router({
    start: k.procedure.input(body).mutation(async ({ input, ctx }) => {
      const reply = await startLogin(auth, input, ctx.meta);

      return reply.status === 200 ? reply.body : refuse(reply);
    }),
    poll: k.procedure.input(body).mutation(async ({ input, ctx }) => {
      const reply = await pollLogin(auth, input, ctx.meta);

      return reply.status === 200 ? reply.body : refuse(reply);
    }),
  });
}

export function createDeviceHandler(auth: DeviceAuth, trustedHops: number) {
  const router = createDeviceRouter(auth);

  return (req: Request, remoteAddress?: string) =>
    fetchRequestHandler({
      endpoint: '/device',
      req,
      router,
      createContext: () => ({ req, meta: metaOf(req, remoteAddress, trustedHops) }),
      // A poll answer can carry an access token: never let a cache keep it (RFC 6749 5.1, RFC 8628).
      responseMeta: () => ({ headers: { 'cache-control': 'no-store' } }),
    });
}

export function createKeyHandler(auth: KeyAuth, trustedHops: number) {
  const router = createKeyRouter(auth);

  return (req: Request, remoteAddress?: string) =>
    fetchRequestHandler({
      endpoint: '/keys',
      req,
      router,
      createContext: () => ({ req, meta: metaOf(req, remoteAddress, trustedHops) }),
    });
}
