// The app's auth (src/lib/build-auth.ts: the core on Prisma and Redis, with
// two-step sign-in, API keys and GitHub sign-in) and the Next.js adapter on
// top of it. Server-only: the adapter refuses to be imported into a Client
// Component.
import { createNextAuth } from '@noctcore/auth-nextjs';
import { Redis } from 'ioredis';
import { buildAuth, type Connections } from './build-auth';
import { readConfig } from './config';
import { createPrisma } from './db';

export type { AppUser } from './build-auth';

export const config = readConfig(process.env);

// One pool and one Redis connection per server process, however many bundles
// import this module (the proxy and the app are bundled apart, and `next dev`
// reloads modules). The auth and the adapter are cheap and built per bundle,
// so each runs with its own bundle's React and Next.js.
const shared = globalThis as typeof globalThis & { exampleConnections?: Connections };

shared.exampleConnections ??= {
  prisma: createPrisma(config.databaseUrl),
  // Lazy: nothing connects until the first command.
  redis: new Redis(config.redisUrl, { lazyConnect: true }),
};

export const { prisma } = shared.exampleConnections;

export const auth = buildAuth(config, shared.exampleConnections);

export const nextAuth = createNextAuth({
  auth,
  trustedHops: config.trustedHops,
  csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
  roles: (user) => [user.role],
});
