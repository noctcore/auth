import { createAuth, pwnedPasswords } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { prismaStores } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { prisma } from './db';

const secret = process.env.AUTH_SECRET;

if (!secret) throw new Error('Set AUTH_SECRET to 32 random bytes or more');

// Users and one-time tokens live in Postgres, sessions and counters in Redis.
export const { users, tokens } = prismaStores({
  delegate: prisma.user,
  tokenDelegate: prisma.authToken,
});

// Bounded, so a Redis outage fails requests in milliseconds, not after about 73 s:
// a command waits at most 1 s, a connection attempt at most 2 s.
const redis = new Redis(process.env.REDIS_URL ?? 'redis://localhost:6379', {
  maxRetriesPerRequest: 1,
  connectTimeout: 2_000,
  commandTimeout: 1_000,
  retryStrategy: (attempt) => Math.min(attempt * 200, 2_000),
});

redis.on('error', (error) => process.stderr.write(`redis: ${error.name}\n`));

const { sessions, counters } = redisStores(redis, { prefix: 'auth:' });

export const auth = createAuth({
  stores: { users, tokens, sessions, counters },
  password: { hasher: argon2id(), breachCheck: pwnedPasswords() },
  secret,
  // On unless SECURE_COOKIES is exactly 'false'. The __Host- session cookie needs
  // HTTPS, so only local plain-HTTP development sets it.
  session: { cookie: { secure: process.env.SECURE_COOKIES !== 'false' } },
  // Password reset is a link by default, so the flow needs to know where it points.
  urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
  // Mail events go to your own templates and queue. Printing them is enough to start.
  mailer: {
    async send(event) {
      process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);
    },
  },
});

export type AppAuth = typeof auth;
