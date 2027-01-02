// Every setting read once, at boot, and checked before the app listens.
import type { TrustedHops } from '@noctcore/auth';
import { trustedHopsFromEnv } from '@noctcore/auth-nestjs';

/** An OAuth app registered at GitHub, and the callback URL registered with it. */
export interface GitHubApp {
  readonly clientId: string;
  readonly clientSecret: string;
  /** `<origin>/auth/oauth/github/callback`: https, or http on localhost for development. */
  readonly redirectUri: string;
}

export interface AppConfig {
  readonly databaseUrl: string;
  /** The app's own origin, e.g. https://app.example: the only one allowed to send unsafe requests. */
  readonly origin: string;
  /** At least 32 bytes: code HMACs and trusted-device tokens. */
  readonly authSecret: string;
  /** At least 32 bytes, and different from `authSecret`: signs CSRF tokens only. */
  readonly csrfSecret: string;
  /** Reverse proxies in front of the app, or their addresses; refused unset in production. */
  readonly trustedHops: TrustedHops;
  /** False only for plain-HTTP local development and tests. */
  readonly secureCookies: boolean;
  /** Sign-in through GitHub, on when both GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET are set. */
  readonly github: GitHubApp | null;
  /**
   * Tests only, never read from the environment: the test suite loads
   * `@noctcore/auth/testing`, and `createAuth` refuses to start in a process
   * that loaded it without this flag (and with it, under NODE_ENV=production).
   */
  readonly allowTestHelpers?: boolean;
}

export const CONFIG = Symbol('config');

export function readConfig(vars: Readonly<Record<string, string | undefined>>): AppConfig {
  const authSecret = vars['AUTH_SECRET'];
  const csrfSecret = vars['CSRF_SECRET'];

  if (!authSecret || !csrfSecret)
    throw new Error(
      'Set AUTH_SECRET and CSRF_SECRET (two different values, 32 bytes or more each)',
    );

  if (authSecret === csrfSecret) throw new Error('Use separate secrets for auth and CSRF');

  const port = vars['PORT'] ?? '3000';
  const origin = vars['APP_ORIGIN'] ?? `http://localhost:${port}`;
  const clientId = vars['GITHUB_CLIENT_ID'];
  const clientSecret = vars['GITHUB_CLIENT_SECRET'];

  if (Boolean(clientId) !== Boolean(clientSecret))
    throw new Error('Set both GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, or neither');

  return {
    databaseUrl: vars['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
    origin,
    authSecret,
    csrfSecret,
    trustedHops: trustedHopsFromEnv(vars),
    secureCookies: vars['NODE_ENV'] === 'production',
    github:
      clientId && clientSecret
        ? { clientId, clientSecret, redirectUri: `${origin}/auth/oauth/github/callback` }
        : null,
  };
}
