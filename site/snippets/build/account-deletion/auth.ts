import { createAuth, type AccountDeletionJob, type Mailer } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { prismaStores } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { prisma } from '../node-server/db';

const redis = new Redis(process.env.REDIS_URL ?? 'redis://localhost:6379');

/** Your job queue: runs `run` once, no earlier than `at`. */
export interface DelayedQueue {
  add(name: string, data: AccountDeletionJob, options: { at: Date }): Promise<void>;
}

export function buildAuth(mailer: Mailer, queue: DelayedQueue) {
  return createAuth({
    stores: {
      ...prismaStores({
        delegate: prisma.user,
        tokenDelegate: prisma.authToken,
        // Deletion needs the disabled state: a pending deletion is a closed
        // account, and an erasure closes the account first. `disabledRef`
        // holds the request id that binds each deletion job to its request.
        fields: { disabledAt: 'disabledAt', disabledRef: 'disabledRef' },
      }),
      ...redisStores(redis, { prefix: 'auth:' }),
    },
    password: { hasher: argon2id() },
    secret: process.env.AUTH_SECRET ?? '',
    urls: {
      resetPassword: (token) => `https://app.example/reset-password#${token}`,
      // The page the mail links to. The token rides in the fragment, so it
      // never reaches a server log; the page posts it back.
      cancelAccountDeletion: (token) => `https://app.example/account/keep#${token}`,
    },
    mailer,
    accounts: {
      deletion: {
        // The account closes at once and is erased a week later, unless the
        // owner opens the link in the mail.
        gracePeriod: '7d',
        schedule: (job) => queue.add('account-deletion', job, { at: new Date(job.deleteAt) }),
        // Delete the row (the default), or keep it soft-deleted with its
        // address replaced by a keyed hash: `tombstone: true`.
        tombstone: false,
      },
    },
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;
