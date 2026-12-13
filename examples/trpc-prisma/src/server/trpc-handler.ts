// tRPC on the fetch adapter. A fetch Request carries no peer address, so the
// HTTP server hands it over (src/server/http.ts); without it, and with no
// trusted hops, every client would share one rate-limit bucket.
// #region handler
import { authResponseMeta, createAuthContext } from '@noctcore/auth-trpc';
import { fetchRequestHandler } from '@trpc/server/adapters/fetch';
import type { AppAuth } from './auth';
import type { AppConfig } from './config';
import { createAppRouter } from './router';

export const TRPC_ENDPOINT = '/trpc';

export type TrpcHandler = (req: Request, remoteAddress: string | undefined) => Promise<Response>;

type HandlerSettings = Pick<
  AppConfig,
  'csrfSecret' | 'origin' | 'trustedHops' | 'emailVerification'
>;

export function createTrpcHandler(auth: AppAuth, settings: HandlerSettings): TrpcHandler {
  // Checked once, here: a short CSRF secret, an empty origin list or a bad
  // hop count stops the server before it listens.
  const authContext = createAuthContext({
    auth,
    trustedHops: settings.trustedHops,
    csrf: {
      // Not the auth secret. Add the previous one after it during a rollover.
      secrets: [settings.csrfSecret],
      // The page and the API share one origin, the only one allowed to post.
      allowedOrigins: [settings.origin],
    },
  });

  const router = createAppRouter(auth, { emailVerification: settings.emailVerification });

  return (req, remoteAddress) =>
    fetchRequestHandler({
      endpoint: TRPC_ENDPOINT,
      req,
      router,
      createContext: async (opts) => ({
        ...(await authContext.fetch(opts, remoteAddress === undefined ? {} : { remoteAddress })),
        cookieHeader: opts.req.headers.get('cookie'),
      }),
      // A response that carries a session or a cookie is `private, no-store`.
      responseMeta: authResponseMeta(),
      onError: ({ error, path }) => {
        // The name only: a store error can carry a session key or an address.
        if (error.code === 'INTERNAL_SERVER_ERROR')
          process.stderr.write(
            `[trpc] ${path ?? '?'} failed: ${error.cause?.name ?? error.name}\n`,
          );
      },
    });
}
// #endregion handler
