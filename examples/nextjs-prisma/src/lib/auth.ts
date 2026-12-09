// The core on Prisma (users, tokens) and Redis (sessions, counters), and the
// Next.js adapter on top of it. Server-only: the adapter refuses to be
// imported into a Client Component.
import { createAuth, type AuthUser } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { createNextAuth } from '@noctcore/auth-nextjs';
import { prismaStores } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { readConfig } from './config';
import { createPrisma } from './db';
import { createMailer } from './mailer';

export interface AppUser extends AuthUser {
  readonly role: string;
}

const config = readConfig(process.env);

// One pool and one Redis connection per server process, however many bundles
// import this module (the proxy and the app are bundled apart, and `next dev`
// reloads modules). The auth and the adapter are cheap and built per bundle,
// so each runs with its own bundle's React and Next.js.
const shared = globalThis as typeof globalThis & {
  exampleConnections?: { prisma: ReturnType<typeof createPrisma>; redis: Redis };
};

shared.exampleConnections ??= {
  prisma: createPrisma(config.databaseUrl),
  // Lazy: nothing connects until the first command.
  redis: new Redis(config.redisUrl, { lazyConnect: true }),
};

export const { prisma } = shared.exampleConnections;

const { users, tokens } = prismaStores<AppUser>({
  delegate: prisma.user,
  tokenDelegate: prisma.authToken,
  select: { role: true },
  toUser: (row) => ({
    id: String(row['id']),
    email: String(row['email']),
    emailVerified: row['emailVerified'] === true,
    role: String(row['role']),
  }),
});

const { sessions, counters } = redisStores(shared.exampleConnections.redis, {
  prefix: config.redisPrefix,
});

export const auth = createAuth({
  stores: { users, tokens, sessions, counters },
  password: { hasher: argon2id(), breachCheck: false },
  session: { cookie: { secure: config.secureCookies } },
  secret: config.authSecret,
  // The token travels in the fragment, which the browser never sends to a server or a log.
  urls: { resetPassword: (token) => `${config.origin}/reset-password#${token}` },
  mailer: createMailer(config.mailOutbox),
});

export const nextAuth = createNextAuth({
  auth,
  trustedHops: config.trustedHops,
  csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
  roles: (user) => [user.role],
});
