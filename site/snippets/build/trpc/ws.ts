import type { AppAuth } from '../node-server/auth.ts';
import { createAuthContext } from '@noctcore/auth-trpc';
import { applyWSSHandler } from '@trpc/server/adapters/ws';
import { createAppRouter } from './router.ts';

/** The `ws` server (`new WebSocketServer({ server })` from the `ws` package). */
type SocketServer = Parameters<typeof applyWSSHandler>[0]['wss'];

// tRPC's WebSocket adapter builds the context once per connection, from the
// upgrade request. `ws(opts)` refuses an upgrade whose Origin is not on the
// allowlist, sets no cookies, and validates the session on every call.
export function serveSockets(
  wss: SocketServer,
  auth: AppAuth,
  settings: { csrfSecret: string; origin: string; trustedHops: number },
) {
  const authContext = createAuthContext({
    auth,
    trustedHops: settings.trustedHops,
    // The same allowlist as the HTTP context: a WebSocket has no CORS, so
    // the upgrade's Origin decides whether the connection opens at all.
    csrf: { secrets: [settings.csrfSecret], allowedOrigins: [settings.origin] },
    // Only when a native client (no Origin header) connects too:
    // webSocket: { allowMissingOrigin: true },
  });

  return applyWSSHandler({
    wss,
    router: createAppRouter(auth),
    createContext: (opts) => authContext.ws(opts),
  });
}
