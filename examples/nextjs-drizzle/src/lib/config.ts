// Every setting read once, at startup, and checked before the first request.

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
  /** Proxies in front of Next.js that append to X-Forwarded-For; refused unset in production. */
  readonly trustedHops: number;
  /** False only for plain-HTTP local development and tests. */
  readonly secureCookies: boolean;
  /** A file the mailer appends each mail to as a JSON line (the end-to-end suite reads it), or stdout. */
  readonly mailOutbox: string | undefined;
  /** Sign-in through GitHub, on when both GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET are set. */
  readonly github: GitHubApp | null;
  /**
   * The end-to-end suite's stand-in for github.com and api.github.com, an
   * http origin on this machine. When set, src/lib/auth.ts gives it to
   * `github()` as `baseUrl` (and `<origin>/api` as `apiUrl`), and
   * src/lib/redirect.ts sends the browser to its authorize page instead of
   * GitHub's, so it decides where the browser is sent as well as where the
   * server calls. Refused unless APP_ENV=test, which disables that guard in
   * production too.
   */
  readonly githubStandIn: string | null;
}

/** How long a password proof counts as fresh: linking, unlinking, signing out another device. */
export const FRESH_AUTH_MINUTES = 10;

/** A stand-in origin the suite may name: plain http on a loopback host, nothing else. */
function readStandIn(value: string | undefined, testing: boolean): string | null {
  if (value === undefined || value === '') return null;

  if (!testing)
    throw new Error('E2E_GITHUB_ORIGIN is for the end-to-end suite only (APP_ENV=test)');

  const url = new URL(value);

  if (url.protocol !== 'http:' || !['localhost', '127.0.0.1'].includes(url.hostname))
    throw new Error('E2E_GITHUB_ORIGIN must be an http origin on localhost');

  return url.origin;
}

export function readConfig(vars: Readonly<Record<string, string | undefined>>): AppConfig {
  const authSecret = vars['AUTH_SECRET'];
  const csrfSecret = vars['CSRF_SECRET'];

  if (!authSecret || !csrfSecret)
    throw new Error(
      'Set AUTH_SECRET and CSRF_SECRET (two different values, 32 bytes or more each)',
    );

  if (authSecret === csrfSecret) throw new Error('Use separate secrets for auth and CSRF');

  const hops = vars['TRUST_PROXY'];
  const testing = vars['APP_ENV'] === 'test';

  if (hops === undefined && vars['NODE_ENV'] === 'production' && !testing) {
    throw new Error(
      'Set TRUST_PROXY to the number of proxies in front of Next.js (0 when none) in production',
    );
  }

  // An empty TRUST_PROXY= would read as 0 and pass the startup check above.
  if (hops !== undefined && !/^\d+$/u.test(hops.trim()))
    throw new Error('TRUST_PROXY must be a whole number of proxies (0 when none)');

  const origin = vars['APP_ORIGIN'] ?? 'http://localhost:3300';
  const clientId = vars['GITHUB_CLIENT_ID'];
  const clientSecret = vars['GITHUB_CLIENT_SECRET'];

  if (Boolean(clientId) !== Boolean(clientSecret))
    throw new Error('Set both GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, or neither');

  return {
    databaseUrl: vars['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
    origin,
    authSecret,
    csrfSecret,
    trustedHops: Number(hops?.trim() ?? '0'),
    // Plain HTTP on localhost in the test; `__Host-` cookies need HTTPS.
    secureCookies: vars['SECURE_COOKIES'] !== 'false',
    mailOutbox: vars['MAIL_OUTBOX'],
    github:
      clientId && clientSecret
        ? { clientId, clientSecret, redirectUri: `${origin}/auth/oauth/github/callback` }
        : null,
    githubStandIn: readStandIn(vars['E2E_GITHUB_ORIGIN'], testing),
  };
}
