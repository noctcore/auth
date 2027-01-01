import { createAuth, pwnedPasswords, type Mailer } from '@noctcore/auth';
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
        // Off unless named: the nullable text column that holds the actions.
        fields: { pendingActions: 'pendingActions' },
      }),
      ...redisStores(redis, { prefix: 'auth:' }),
    },
    password: {
      hasher: argon2id(),
      breachCheck: pwnedPasswords(),
      // A password that proved correct at login is checked too, after the
      // answer. One on the list requires `change-password` of the account.
      breachCheckAtLogin: true,
      requireChangeOnBreach: true,
    },
    secret: process.env.AUTH_SECRET ?? '',
    urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
    mailer,
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;
