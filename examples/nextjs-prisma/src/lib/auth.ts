// The core on Prisma (users, tokens, the plugins' tables) and Redis
// (sessions, counters), with two-step sign-in, API keys and GitHub sign-in,
// and the Next.js adapter on top of it. Server-only: the adapter refuses to
// be imported into a Client Component.
import { createAuth, type AuthUser } from '@noctcore/auth';
import { apiKeys, NO_DISABLED_ACCOUNTS } from '@noctcore/auth/api-keys';
import { argon2id } from '@noctcore/auth/argon2';
import { aesGcmCipher } from '@noctcore/auth/cipher';
import { github, oauth } from '@noctcore/auth/oauth';
import { twoFactor } from '@noctcore/auth/two-factor';
import { createNextAuth } from '@noctcore/auth-nextjs';
import {
  PrismaApiKeyStore,
  PrismaProviderAccountStore,
  PrismaTwoFactorStore,
  prismaStores,
} from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { readConfig } from './config';
import { createPrisma } from './db';
import { createMailer } from './mailer';
import { ACCOUNT_SCOPES, ROUTES } from './routes';

export interface AppUser extends AuthUser {
  readonly role: string;
}

export const config = readConfig(process.env);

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

/** What each role may do with a key, and so the most a key of that user may hold. */
const KEY_RIGHTS: Readonly<Record<string, readonly string[]>> = {
  member: ACCOUNT_SCOPES,
  admin: ACCOUNT_SCOPES,
};

// #region github-plugin
// GitHub sign-in needs a registered OAuth app, so the plugin is on only when
// its credentials are set; without them the GitHub routes answer 404.
const githubSignIn = config.github
  ? oauth({
      // Keyed on GitHub's user id, never the address.
      store: new PrismaProviderAccountStore({
        client: prisma,
        account: prisma.authProviderAccount,
        owner: prisma.authProviderAccountOwner,
      }),
      // The end-to-end suite points GitHub at a stand-in on localhost
      // (E2E_GITHUB_ORIGIN, refused in production by src/lib/config.ts).
      providers: [
        github(
          config.githubStandIn === null
            ? config.github
            : {
                ...config.github,
                baseUrl: config.githubStandIn,
                apiUrl: `${config.githubStandIn}/api`,
              },
        ),
      ],
      // Every flow lands on the account page: no return path is read from a request.
      returnTo: { allowed: [ROUTES.account], fallback: ROUTES.account },
    })
  : null;
// #endregion github-plugin

export const auth = createAuth({
  stores: { users, tokens, sessions, counters },
  password: { hasher: argon2id(), breachCheck: false },
  session: { cookie: { secure: config.secureCookies }, freshAuthAge: config.freshAuthAge },
  secret: config.authSecret,
  // A link opened on another device, or after the session ended, still
  // verifies. That is safe only because the token rides in the fragment and
  // the page verifies on a POST from a click (src/app/verify-email). A code
  // is typed on the account page, inside the session.
  emailVerification:
    config.emailVerification === 'link'
      ? { kind: 'link', linkWithoutSession: true }
      : { kind: 'code' },
  // Tokens travel in the fragment, which the browser never sends to a server, a log or a Referer.
  urls: {
    verifyEmail: (token) => `${config.origin}${ROUTES.verifyEmail}#${token}`,
    resetPassword: (token) => `${config.origin}${ROUTES.resetPassword}#${token}`,
  },
  mailer: createMailer(config.mailOutbox),
  // #region plugins
  plugins: [
    twoFactor<Record<string, never>>({
      store: new PrismaTwoFactorStore({
        factor: prisma.authTwoFactor,
        recoveryCodes: prisma.authRecoveryCodes,
        trustedDevice: prisma.authTrustedDevice,
        stepUp: prisma.authStepUp,
      }),
      cipher: aesGcmCipher({ keys: { k1: config.totpKey }, current: 'k1' }),
      issuer: 'noctcore Next.js kit',
      // "Remember this device" for 30 days: the adapter writes its cookie
      // with the session (setSession(..., { trustedDevice })).
      trustedDevices: { ttl: '30d' },
      // A code proved in the session counts as long as a password proof does.
      stepUpWindow: config.freshAuthAge,
    }),
    apiKeys<Record<string, never>>({
      store: new PrismaApiKeyStore(prisma.authApiKey),
      // Keys read nxk_<key id>_<secret>. Register the pattern with secret scanners.
      prefix: 'nxk',
      scopes: ACCOUNT_SCOPES,
      // The owner's role read now, at creation and on every request with the key.
      permits: ({ user, scope }) => (KEY_RIGHTS[(user as AppUser).role] ?? []).includes(scope),
      // This app never disables an account.
      isActive: NO_DISABLED_ACCOUNTS,
      maxTtl: '90d',
    }),
    ...(githubSignIn ? [githubSignIn] : []),
  ],
  // #endregion plugins
});

export const nextAuth = createNextAuth({
  auth,
  trustedHops: config.trustedHops,
  csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
  roles: (user) => [user.role],
});
