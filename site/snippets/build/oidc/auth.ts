import { createAuth, type Mailer } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { oauth, oidc } from '@noctcore/auth/oauth';
import { PrismaProviderAccountStore, prismaStores } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { prisma } from '../node-server/db';

const redis = new Redis(process.env.REDIS_URL ?? 'redis://localhost:6379');

export function buildAuth(mailer: Mailer) {
  return createAuth({
    stores: {
      ...prismaStores({ delegate: prisma.user, tokenDelegate: prisma.authToken }),
      ...redisStores(redis, { prefix: 'auth:' }),
    },
    password: { hasher: argon2id() },
    secret: process.env.AUTH_SECRET ?? '',
    urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
    mailer,
    plugins: [
      oauth({
        store: new PrismaProviderAccountStore({
          client: prisma,
          account: prisma.authProviderAccount,
          owner: prisma.authProviderAccountOwner,
        }),
        providers: [
          oidc({
            id: 'acme',
            // Exactly as the provider's discovery document states it.
            issuer: 'https://login.acme.example',
            clientId: process.env.ACME_CLIENT_ID ?? '',
            clientSecret: process.env.ACME_CLIENT_SECRET ?? '',
            // Registered with the provider; never built from the request.
            redirectUri: 'https://app.example/auth/acme/callback',
          }),
        ],
        // Where a sign-in may land afterwards: exact paths, or prefixes ending in `/`.
        returnTo: { allowed: ['/app/', '/settings'], fallback: '/app/' },
      }),
    ],
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;
