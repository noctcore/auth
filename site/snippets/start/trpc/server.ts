import { createAuthContext } from '@noctcore/auth-trpc';
import { createHTTPServer } from '@trpc/server/adapters/standalone';
import { auth } from './auth';
import { createAppRouter } from './router';

const csrfSecret = process.env.CSRF_SECRET;

if (!csrfSecret) throw new Error('Set CSRF_SECRET to 32 random bytes or more');

// Checked once, here: a short CSRF secret, an empty origin list or a bad hop
// count stops the server before it listens.
const authContext = createAuthContext({
  auth,
  // The number of proxies in front of the server that append to X-Forwarded-For.
  trustedHops: 0,
  csrf: {
    // Not the auth secret: a different value of 32 bytes or more.
    secrets: [csrfSecret],
    allowedOrigins: [process.env.APP_ORIGIN ?? 'http://localhost:3000'],
  },
});

createHTTPServer({
  router: createAppRouter(auth),
  basePath: '/trpc/',
  createContext: (opts) => authContext.node(opts),
}).listen(Number(process.env.PORT ?? 3000));
