// The core on Postgres only: users, tokens, sessions, counters and the
// two-factor tables all go through Prisma. No Redis.
import {
  createAuth,
  type Clock,
  type CounterStore,
  type Mailer,
  type PasswordHasher,
  type SessionStore,
  type TokenStore,
  type UserStore,
} from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { twoFactor, type TwoFactorStore } from '@noctcore/auth/two-factor';
import {
  PrismaCounterStore,
  PrismaSessionStore,
  PrismaTwoFactorStore,
  prismaStores,
} from '@noctcore/auth-prisma';
import { aesGcmCipher } from './cipher';
import type { AppConfig } from './config';
import type { Prisma } from './db';

export interface AuthStores {
  readonly users: UserStore;
  readonly tokens: TokenStore;
  readonly sessions: SessionStore;
  readonly counters: CounterStore;
  /** Two-factor needs a store of its own: the factor, recovery codes, devices, step-up proofs. */
  readonly twoFactor: TwoFactorStore;
}

/** Every store on the one Prisma client. */
export function prismaAuthStores(prisma: Prisma): AuthStores {
  return {
    ...prismaStores({ delegate: prisma.user, tokenDelegate: prisma.authToken }),
    // Raw SQL on AuthSession and AuthSessionEpoch, READ COMMITTED, epoch fenced.
    sessions: new PrismaSessionStore({ client: prisma }),
    // One INSERT ... ON CONFLICT per hit; a failed statement fails closed.
    counters: new PrismaCounterStore({ client: prisma }),
    twoFactor: new PrismaTwoFactorStore({
      factor: prisma.authTwoFactor,
      recoveryCodes: prisma.authRecoveryCodes,
      trustedDevice: prisma.authTrustedDevice,
      stepUp: prisma.authStepUp,
    }),
  };
}

type AuthSettings = Pick<
  AppConfig,
  'authSecret' | 'origin' | 'secureCookies' | 'emailVerification' | 'freshAuthAge' | 'totpKey'
>;

export interface BuildAuthOptions {
  readonly stores: AuthStores;
  readonly config: AuthSettings;
  readonly mailer: Mailer;
  /** Tests pass a fast hasher and a clock they move; the app uses Argon2id and the wall clock. */
  readonly hasher?: PasswordHasher;
  readonly clock?: Clock;
}

export function buildAuth({ stores, config, mailer, hasher, clock }: BuildAuthOptions) {
  const { twoFactor: twoFactorStore, ...core } = stores;

  return createAuth({
    stores: core,
    password: { hasher: hasher ?? argon2id(), breachCheck: false },
    session: { cookie: { secure: config.secureCookies }, freshAuthAge: config.freshAuthAge },
    secret: config.authSecret,
    // A link opened on another device, or after the session ended, still
    // verifies. That is only safe because the token rides in the fragment and
    // the page verifies on a POST from a click (src/client/views/verify-email.ts).
    // A code is typed into the account page, inside the session.
    emailVerification:
      config.emailVerification === 'link'
        ? { kind: 'link', linkWithoutSession: true }
        : { kind: 'code' },
    // Tokens travel in the fragment, which the browser never sends to a server, a log or a Referer.
    urls: {
      verifyEmail: (token) => `${config.origin}/verify-email#${token}`,
      resetPassword: (token) => `${config.origin}/reset-password#${token}`,
    },
    mailer,
    ...(clock === undefined ? {} : { clock }),
    plugins: [
      twoFactor({
        store: twoFactorStore,
        cipher: aesGcmCipher(new Map([['k1', config.totpKey]]), 'k1'),
        issuer: 'noctcore kit',
        // "Remember this device" needs a cookie of its own that the tRPC
        // adapter does not write; this kit asks for a code on every sign-in.
        trustedDevices: false,
        // A code proved in the session counts as long as a password proof does.
        stepUpWindow: config.freshAuthAge,
      }),
    ],
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;
