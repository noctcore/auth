import { createAuth, type Mailer } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { prismaStores } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { prisma } from '../node-server/db';

const redis = new Redis(process.env.REDIS_URL ?? 'redis://localhost:6379');

export function buildAuth(mailer: Mailer) {
  return createAuth({
    stores: {
      ...prismaStores({
        delegate: prisma.user,
        tokenDelegate: prisma.authToken,
        // Off unless named. `disabledReason` and `disabledBy` are the defaults
        // of the two columns beside it.
        fields: { disabledAt: 'disabledAt' },
      }),
      ...redisStores(redis, { prefix: 'auth:' }),
    },
    password: { hasher: argon2id() },
    secret: process.env.AUTH_SECRET ?? '',
    urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
    mailer,
    // Left off, a disabled account signs in like a wrong password. On, it is
    // told `account_disabled`, once its password and second factor are right.
    accounts: { revealDisabled: false },
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;
