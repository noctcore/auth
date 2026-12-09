// Every setting read once, at startup, and checked before the first request.
export interface AppConfig {
  readonly databaseUrl: string;
  readonly redisUrl: string;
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
  /** Key prefix in Redis, so several apps can share one. */
  readonly redisPrefix: string;
  /** A file the mailer appends each mail to as a JSON line (the end-to-end suite reads it), or stdout. */
  readonly mailOutbox: string | undefined;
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

  if (hops === undefined && vars['NODE_ENV'] === 'production' && vars['APP_ENV'] !== 'test') {
    throw new Error(
      'Set TRUST_PROXY to the number of proxies in front of Next.js (0 when none) in production',
    );
  }

  // An empty TRUST_PROXY= would read as 0 and pass the startup check above.
  if (hops !== undefined && !/^\d+$/u.test(hops.trim()))
    throw new Error('TRUST_PROXY must be a whole number of proxies (0 when none)');

  return {
    databaseUrl: vars['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
    redisUrl: vars['REDIS_URL'] ?? 'redis://localhost:6390',
    origin: vars['APP_ORIGIN'] ?? 'http://localhost:3100',
    authSecret,
    csrfSecret,
    trustedHops: Number(hops?.trim() ?? '0'),
    // Plain HTTP on localhost in the test; `__Host-` cookies need HTTPS.
    secureCookies: vars['SECURE_COOKIES'] !== 'false',
    redisPrefix: vars['REDIS_PREFIX'] ?? 'example-nextjs-prisma:',
    mailOutbox: vars['MAIL_OUTBOX'],
  };
}
