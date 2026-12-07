import { createAuth, type Mailer } from '@noctcore/auth';
import { apiKeys, NO_DISABLED_ACCOUNTS } from '@noctcore/auth/api-keys';
import { argon2id } from '@noctcore/auth/argon2';
import { deviceCode } from '@noctcore/auth/device-code';
import { twoFactor } from '@noctcore/auth/two-factor';
import { PrismaApiKeyStore, prismaStores, PrismaTwoFactorStore } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { prisma } from '../node-server/db';
import { aesGcmCipher } from '../two-factor/cipher';

const redis = new Redis(process.env.REDIS_URL ?? 'redis://localhost:6379');

/** What a CLI may ask for. Each must also be on the API keys allowlist. */
const CLI_SCOPES = ['repo:read', 'repo:write'];

export function buildAuth(mailer: Mailer) {
  const stores = {
    ...prismaStores({ delegate: prisma.user, tokenDelegate: prisma.authToken }),
    ...redisStores(redis, { prefix: 'auth:' }),
  };

  // The plugin the CLI's key is minted through. Keep it in a variable: the
  // device-code plugin takes this very instance.
  const keys = apiKeys({
    store: new PrismaApiKeyStore(prisma.authApiKey),
    prefix: 'acme',
    scopes: ['repo:read', 'repo:write', 'deploy'],
    // The owner as they stand now, at approval and at every requireScope.
    permits: ({ scope }) => ['repo:read', 'repo:write', 'deploy'].includes(scope),
    isActive: NO_DISABLED_ACCOUNTS,
  });

  return createAuth({
    stores,
    password: { hasher: argon2id() },
    secret: process.env.AUTH_SECRET ?? '',
    urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
    mailer,
    plugins: [
      // Answers beforeSensitiveAction, so approving a login asks for the second factor.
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
      // Listed before deviceCode: the same createAuth, in this order.
      keys,
      deviceCode({
        // The token store you give createAuth works: the rows use purposes of their own.
        store: stores.tokens,
        // Where a signed-in user types the code. https, or http on localhost.
        verificationUri: 'https://app.example/device',
        // Who may start a login. The name is shown on the approval screen.
        clients: { 'acme-cli': { name: 'Acme CLI' } },
        // Closed by default: a start may ask for nothing that is not listed here.
        scopes: CLI_SCOPES,
        // The CLI receives an API key of those scopes. { kind: 'session' } hands it a
        // session of the approving user instead, and then allows no scopes.
        credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' },
        // A rough place for the address a login started from, shown on the screen.
        locate: async (ip) => lookupCity(ip),
      }),
    ],
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;

/** Your geo lookup: "Berlin, Germany", or null when unknown. */
declare function lookupCity(ip: string): Promise<string | null>;
