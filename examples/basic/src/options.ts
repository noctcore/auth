import type { Duration, Mailer, ProductionCheckSetting } from '@noctcore/auth';
import type { Redis } from 'ioredis';
import type { PrismaClient } from './generated/prisma/client';

export interface AppOptions {
  readonly prisma: PrismaClient;
  readonly redis: Redis;
  readonly mailer: Mailer;
  /** The app's own origin, e.g. https://app.example. */
  readonly origin: string;
  /** At least 32 bytes: code HMACs and trusted-device tokens. */
  readonly secret: string;
  /** At least 32 bytes, and different from `secret`: signs CSRF tokens only. */
  readonly csrfSecret: string;
  /** Base64 of 32 random bytes (`openssl rand -base64 32`): encrypts the TOTP secrets. */
  readonly twoFactorKey: string;
  /** False only for plain-HTTP local development and tests. */
  readonly secureCookies: boolean;
  /** Key prefix in Redis, so several apps can share one. */
  readonly redisPrefix?: string;
  /**
   * How a new address proves its mailbox: an 8-digit code typed into
   * `POST /api/verify-email` (the default), a link whose page posts to
   * `POST /api/verify-email/link`, or `both` in one mail, where either one
   * verifies and spends the other.
   */
  readonly emailVerification?: 'code' | 'link' | 'both';
  /**
   * How many proxies sit between the internet and this app. 0 (the default) is
   * none: the socket's address is the client and `X-Forwarded-For` is ignored.
   * Behind one proxy it is 1, and so on; see the trust proxy page of the docs.
   */
  readonly trustedHops?: number;
  /**
   * The production check at boot, when NODE_ENV is production: left out, its
   * findings are logged and the app starts; `true` or `{ accept: [...] }`
   * refuses to start on an error-level finding not accepted by id; `false`
   * skips it. See "Going to production" in the docs.
   */
  readonly productionCheck?: ProductionCheckSetting;
  /** Time source, for tests that move time instead of waiting for the next TOTP step. */
  readonly clock?: { now(): number };
  /**
   * Tests only: lets the auth start with `@noctcore/auth/testing` loaded (the
   * recording mailer, the helpers the tests sign in with) and lets those
   * helpers use it. `main.ts` never sets it, and `createAuth` refuses it when
   * NODE_ENV is production.
   */
  readonly allowTestHelpers?: boolean;
  /** An OpenID Connect provider to sign in with, as `idp`. Leave out to run without one. */
  readonly oidc?: {
    readonly issuer: string;
    readonly clientId: string;
    readonly clientSecret: string;
    /** Registered with the provider: https, or http on localhost for development. */
    readonly redirectUri: string;
    /** The fetch the plugin sends discovery, keys and the code exchange through. Default: the global one. */
    readonly fetch?: typeof fetch;
  };
  /** The device-code poll interval. Default 5 seconds; the tests use 1. */
  readonly deviceInterval?: Duration;
  /** Google, GitHub and Discord, each on when its credentials are given. */
  readonly providers?: {
    readonly google?: ProviderCredentials;
    readonly github?: ProviderCredentials;
    readonly discord?: ProviderCredentials;
    /** The fetch every provider's requests go through, `oidc`'s too. Default: `oidc.fetch`, else the global one. */
    readonly fetch?: typeof fetch;
  };
}

/** What a provider's developer console gives you, and the callback URL you registered there. */
export interface ProviderCredentials {
  readonly clientId: string;
  readonly clientSecret: string;
  /** `<origin>/api/oauth/<id>/callback`: https, or http on localhost for development. */
  readonly redirectUri: string;
}
