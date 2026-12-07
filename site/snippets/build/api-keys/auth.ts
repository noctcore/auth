import { createAuth, type Mailer } from '@noctcore/auth';
import { apiKeys, NO_DISABLED_ACCOUNTS } from '@noctcore/auth/api-keys';
import { argon2id } from '@noctcore/auth/argon2';
import { twoFactor } from '@noctcore/auth/two-factor';
import { PrismaApiKeyStore, prismaStores, PrismaTwoFactorStore } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { members } from '../membership/auth';
import { prisma } from '../node-server/db';
import { aesGcmCipher } from '../two-factor/cipher';

const redis = new Redis(process.env.REDIS_URL ?? 'redis://localhost:6379');

/** The organisation this deployment serves; keys act inside it. */
const ORG = process.env.ORG_ID ?? 'main';

/** What each role may do, and so the most a key of that role's member may hold. */
const RIGHTS: Record<string, readonly string[]> = {
  owner: ['repo:read', 'repo:write', 'deploy'],
  admin: ['repo:read', 'repo:write', 'deploy'],
  member: ['repo:read', 'repo:write'],
  viewer: ['repo:read'],
};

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
      // Answers beforeSensitiveAction, so creating a key asks for the second factor.
      twoFactor({
        store: new PrismaTwoFactorStore({
          factor: prisma.authTwoFactor,
          recoveryCodes: prisma.authRecoveryCodes,
          trustedDevice: prisma.authTrustedDevice,
          stepUp: prisma.authStepUp,
        }),
        cipher: aesGcmCipher(
          new Map([['k1', Buffer.from(process.env.TOTP_KEY_K1 ?? '', 'base64')]]),
          'k1',
        ),
        issuer: 'Acme',
      }),
      apiKeys({
        store: new PrismaApiKeyStore(prisma.authApiKey),
        // Keys read acme_<key id>_<secret>. Register the pattern with secret scanners.
        prefix: 'acme',
        scopes: ['repo:read', 'repo:write', 'deploy'],
        // The owner's role read now, at creation and on every requireScope, so a
        // demoted member's keys lose what the member lost.
        permits: async ({ user, scope }) => {
          const member = await members.findMember(ORG, user.id);

          return member !== null && (RIGHTS[member.role] ?? []).includes(scope);
        },
        // This app never disables an account. One that does (a ban, a hook that
        // refuses sign-in) passes the same check here: (user) => !isBanned(user).
        isActive: NO_DISABLED_ACCOUNTS,
        // Sign out everywhere ends keys too, beside the default reasons.
        revokeWithSessions: ['email-reverted', 'password-reset', 'oauth-link-raced', 'revoke-all'],
      }),
    ],
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;
