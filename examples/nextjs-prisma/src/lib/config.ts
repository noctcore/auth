// Every setting read once, at startup, and checked before the first request.
import type { Duration } from '@noctcore/auth';

/** An OAuth app registered at GitHub, and the callback URL registered with it. */
export interface GitHubApp {
  readonly clientId: string;
  readonly clientSecret: string;
  /** `<origin>/auth/github/callback`: https, or http on localhost for development. */
  readonly redirectUri: string;
}

export interface AppConfig {
  readonly databaseUrl: string;
  readonly redisUrl: string;
  /** The app's own origin, e.g. https://app.example: the only one allowed to send unsafe requests. */
  readonly origin: string;
  /** At least 32 bytes: code HMACs and trusted-device tokens. */
  readonly authSecret: string;
  /** At least 32 bytes, and different from `authSecret`: signs CSRF tokens only. */
  readonly csrfSecret: string;
  /** 32 random bytes that encrypt the TOTP secrets at rest. */
  readonly totpKey: Uint8Array;
  /** Proxies in front of Next.js that append to X-Forwarded-For; refused unset in production. */
  readonly trustedHops: number;
  /** False only for plain-HTTP local development and tests. */
  readonly secureCookies: boolean;
  /** Key prefix in Redis, so several apps can share one. */
  readonly redisPrefix: string;
  /** A file the mailer appends each mail to as a JSON line (the end-to-end suite reads it), or stdout. */
  readonly mailOutbox: string | undefined;
  /** How the address is confirmed: an 8-digit code typed on the account page, or a mailed link. */
  readonly emailVerification: 'code' | 'link';
  /** How recent a password proof must be for the changes that ask for one. */
  readonly freshAuthAge: Duration;
  /** Sign-in through GitHub, on when both GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET are set. */
  readonly github: GitHubApp | null;
  /**
   * The end-to-end suite's stand-in for GitHub (e2e/fake-github.ts): the
   * OAuth plugin's requests to github.com go there instead, and so does the
   * browser, so it decides where the browser is sent as well as where the
   * server calls. Refused in production unless APP_ENV=test, which disables
   * that guard.
   */
  readonly githubStandIn: string | null;
}

const DURATION = /^\d+(ms|s|m|h|d)$/u;

function totpKey(raw: string | undefined): Uint8Array {
  const key = Buffer.from(raw ?? '', 'base64');

  if (key.length !== 32)
    throw new Error(
      `Set TOTP_KEY to 32 random bytes in base64: \`openssl rand -base64 32\` (got ${key.length} bytes)`,
    );

  return new Uint8Array(key);
}

function readGitHub(
  vars: Readonly<Record<string, string | undefined>>,
  origin: string,
): GitHubApp | null {
  const clientId = vars['GITHUB_CLIENT_ID'];
  const clientSecret = vars['GITHUB_CLIENT_SECRET'];

  if (Boolean(clientId) !== Boolean(clientSecret))
    throw new Error('Set both GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, or neither');

  return clientId && clientSecret
    ? { clientId, clientSecret, redirectUri: `${origin}/auth/github/callback` }
    : null;
}

export function readConfig(vars: Readonly<Record<string, string | undefined>>): AppConfig {
  const authSecret = vars['AUTH_SECRET'];
  const csrfSecret = vars['CSRF_SECRET'];

  if (!authSecret || !csrfSecret)
    throw new Error(
      'Set AUTH_SECRET and CSRF_SECRET (two different values, 32 bytes or more each)',
    );

  if (authSecret === csrfSecret) throw new Error('Use separate secrets for auth and CSRF');

  const production = vars['NODE_ENV'] === 'production' && vars['APP_ENV'] !== 'test';
  const hops = vars['TRUST_PROXY'];

  if (hops === undefined && production) {
    throw new Error(
      'Set TRUST_PROXY to the number of proxies in front of Next.js (0 when none) in production',
    );
  }

  // An empty TRUST_PROXY= would read as 0 and pass the startup check above.
  if (hops !== undefined && !/^\d+$/u.test(hops.trim()))
    throw new Error('TRUST_PROXY must be a whole number of proxies (0 when none)');

  const verification = vars['EMAIL_VERIFICATION'] ?? 'code';

  if (verification !== 'code' && verification !== 'link')
    throw new Error('EMAIL_VERIFICATION must be `code` or `link`');

  const freshAuthAge = vars['FRESH_AUTH_AGE'] ?? '10m';

  if (!DURATION.test(freshAuthAge))
    throw new Error('FRESH_AUTH_AGE must be a duration such as 10m or 30s');

  const standIn = vars['E2E_GITHUB_ORIGIN'] || null;

  if (standIn !== null && production)
    throw new Error('E2E_GITHUB_ORIGIN is for the end-to-end suite only: unset it in production');

  const origin = vars['APP_ORIGIN'] ?? 'http://localhost:3100';

  return {
    databaseUrl: vars['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
    redisUrl: vars['REDIS_URL'] ?? 'redis://localhost:6390',
    origin,
    authSecret,
    csrfSecret,
    totpKey: totpKey(vars['TOTP_KEY']),
    trustedHops: Number(hops?.trim() ?? '0'),
    // Plain HTTP on localhost in the test; `__Host-` cookies need HTTPS.
    secureCookies: vars['SECURE_COOKIES'] !== 'false',
    redisPrefix: vars['REDIS_PREFIX'] ?? 'example-nextjs-prisma:',
    mailOutbox: vars['MAIL_OUTBOX'],
    emailVerification: verification,
    freshAuthAge: freshAuthAge as Duration,
    github: readGitHub(vars, origin),
    githubStandIn: standIn === null ? null : new URL(standIn).origin,
  };
}
