import { createAuth, type Mailer } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { oauth, oidc } from '@noctcore/auth/oauth';
import { twoFactor } from '@noctcore/auth/two-factor';
import {
  PrismaProviderAccountStore,
  prismaStores,
  PrismaTwoFactorStore,
} from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { prisma } from '../node-server/db';
import { aesGcmCipher } from '../two-factor/cipher';

const redis = new Redis(process.env.REDIS_URL ?? 'redis://localhost:6379');

const cipher = aesGcmCipher(
  new Map([['k1', Buffer.from(process.env.SECRET_KEY_K1 ?? '', 'base64')]]),
  'k1',
);

/** The provider accounts: keep this instance to call `unlinkAll` when you delete a user. */
export const providerAccounts = new PrismaProviderAccountStore({
  client: prisma,
  account: prisma.authProviderAccount,
  owner: prisma.authProviderAccountOwner,
});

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
      // A provider sign-in asks for the second factor like a password sign-in.
      twoFactor({
        store: new PrismaTwoFactorStore({
          factor: prisma.authTwoFactor,
          recoveryCodes: prisma.authRecoveryCodes,
          trustedDevice: prisma.authTrustedDevice,
          stepUp: prisma.authStepUp,
        }),
        cipher,
        issuer: 'Acme',
      }),
      oauth({
        store: providerAccounts,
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
