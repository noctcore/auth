import {
  createAuth,
  type CaptchaVerifier,
  type Clock,
  type CounterStore,
  type Mailer,
  type PasswordHasher,
  type SessionStore,
  type TokenStore,
  type UserStore,
} from '@noctcore/auth';
import { aesGcmCipher } from '@noctcore/auth/cipher';
import { oauth, type OAuthProvider, type ProviderAccountStore } from '@noctcore/auth/oauth';
import { twoFactor, type TwoFactorStore } from '@noctcore/auth/two-factor';

/** What the app's auth runs on: production passes the real ones, a test the ones of `@noctcore/auth/testing`. */
export interface AuthDependencies {
  readonly stores: {
    readonly users: UserStore;
    readonly tokens: TokenStore;
    readonly sessions: SessionStore;
    readonly counters: CounterStore;
    readonly twoFactor: TwoFactorStore;
    readonly providerAccounts: ProviderAccountStore;
  };
  readonly hasher: PasswordHasher;
  readonly mailer: Mailer;
  readonly secret: string;
  /** 32 random bytes that encrypt the TOTP secrets at rest. */
  readonly totpKey: Uint8Array;
  readonly captcha: CaptchaVerifier;
  readonly providers: readonly OAuthProvider[];
  readonly clock?: Clock;
  /**
   * Tests only. A test process loads `@noctcore/auth/testing`, and `createAuth`
   * refuses to start in such a process without it; with it, it still refuses
   * under NODE_ENV=production.
   */
  readonly allowTestHelpers?: boolean;
}

/** The app's one place that builds its auth, so a test builds the same one. */
export function buildAuth(deps: AuthDependencies) {
  const { twoFactor: twoFactorStore, providerAccounts, ...stores } = deps.stores;

  return createAuth({
    stores,
    password: { hasher: deps.hasher, breachCheck: false },
    secret: deps.secret,
    urls: {
      verifyEmail: (token) => `https://app.example/verify-email#${token}`,
      resetPassword: (token) => `https://app.example/reset-password#${token}`,
    },
    mailer: deps.mailer,
    captcha: deps.captcha,
    ...(deps.clock === undefined ? {} : { clock: deps.clock }),
    ...(deps.allowTestHelpers ? { allowTestHelpers: true } : {}),
    plugins: [
      twoFactor({
        store: twoFactorStore,
        cipher: aesGcmCipher({ keys: { k1: deps.totpKey }, current: 'k1' }),
        issuer: 'Example',
      }),
      oauth({ store: providerAccounts, providers: [...deps.providers] }),
    ],
  });
}

export type AppAuth = ReturnType<typeof buildAuth>;
