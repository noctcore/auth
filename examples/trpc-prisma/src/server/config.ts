// Every setting read once, at startup, and checked before the first request.
import type { Duration } from '@noctcore/auth';

export interface AppConfig {
  readonly databaseUrl: string;
  /** The interface to listen on: 127.0.0.1 unless LISTEN_HOST says otherwise (0.0.0.0 in a container). */
  readonly host: string;
  readonly port: number;
  /** The app's own origin, e.g. https://app.example: the only one allowed to send mutations. */
  readonly origin: string;
  /** At least 32 bytes: code HMACs, session handles, trusted-device tokens. */
  readonly authSecret: string;
  /** At least 32 bytes, and different from `authSecret`: signs CSRF tokens only. */
  readonly csrfSecret: string;
  /** 32 bytes: encrypts the TOTP secrets before they reach the database. */
  readonly totpKey: Uint8Array;
  /** Proxies in front of the server that append to X-Forwarded-For; refused unset in production. */
  readonly trustedHops: number;
  /** False only for plain-HTTP local development and tests. */
  readonly secureCookies: boolean;
  /** How a new address proves itself: a code typed on the account page, or a link. */
  readonly emailVerification: 'code' | 'link';
  /** How recent a password proof must be for the sensitive procedures. */
  readonly freshAuthAge: Duration;
  /** Minutes between two runs of the cleanup job inside the server; 0 leaves it to cron. */
  readonly cleanupEveryMinutes: number;
  /** A file the mailer appends each mail to as a JSON line (the end-to-end suite reads it), or stdout. */
  readonly mailOutbox: string | undefined;
}

const DURATION = /^\d+(ms|s|m|h|d)$/u;
const WHOLE_NUMBER = /^\d+$/u;

function wholeNumber(name: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;

  // An empty value would read as 0 and pass every later check.
  if (!WHOLE_NUMBER.test(raw.trim())) throw new Error(`${name} must be a whole number`);

  return Number(raw.trim());
}

function totpKey(raw: string | undefined): Uint8Array {
  const key = Buffer.from(raw ?? '', 'base64');

  if (key.length !== 32)
    throw new Error(
      `Set TOTP_KEY to 32 random bytes in base64: \`openssl rand -base64 32\` (got ${key.length} bytes)`,
    );

  return new Uint8Array(key);
}

export function readConfig(vars: Readonly<Record<string, string | undefined>>): AppConfig {
  const authSecret = vars['AUTH_SECRET'];
  const csrfSecret = vars['CSRF_SECRET'];

  if (!authSecret || !csrfSecret)
    throw new Error(
      'Set AUTH_SECRET and CSRF_SECRET (two different values, 32 bytes or more each)',
    );

  if (authSecret === csrfSecret) throw new Error('Use separate secrets for auth and CSRF');

  const production = vars['NODE_ENV'] === 'production';

  if (vars['TRUST_PROXY'] === undefined && production)
    throw new Error(
      'Set TRUST_PROXY to the number of proxies in front of the server (0 when none)',
    );

  const verification = vars['EMAIL_VERIFICATION'] ?? 'link';

  if (verification !== 'code' && verification !== 'link')
    throw new Error('EMAIL_VERIFICATION must be `code` or `link`');

  const freshAuthAge = vars['FRESH_AUTH_AGE'] ?? '10m';

  if (!DURATION.test(freshAuthAge))
    throw new Error('FRESH_AUTH_AGE must be a duration such as 10m or 30s');

  const secureCookies = vars['SECURE_COOKIES'] !== 'false';

  if (!secureCookies && production)
    throw new Error('SECURE_COOKIES=false is for plain-HTTP development only');

  return {
    databaseUrl: vars['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
    host: vars['LISTEN_HOST'] || '127.0.0.1',
    port: wholeNumber('PORT', vars['PORT'], 3200),
    origin: new URL(vars['APP_ORIGIN'] ?? 'http://localhost:3200').origin,
    authSecret,
    csrfSecret,
    totpKey: totpKey(vars['TOTP_KEY']),
    trustedHops: wholeNumber('TRUST_PROXY', vars['TRUST_PROXY'], 0),
    secureCookies,
    emailVerification: verification,
    freshAuthAge: freshAuthAge as Duration,
    cleanupEveryMinutes: wholeNumber('CLEANUP_EVERY_MINUTES', vars['CLEANUP_EVERY_MINUTES'], 10),
    mailOutbox: vars['MAIL_OUTBOX'],
  };
}
