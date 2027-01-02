// The environment the app runs with in the suite, shared by the Playwright
// config (the web servers get it) and e2e/global-setup.ts (which builds an
// auth on the same stores from it): the app as production runs it, on plain
// HTTP on localhost, against the Postgres and Redis in DATABASE_URL and
// REDIS_URL. The secrets are test values: never reuse them.
import { randomUUID } from 'node:crypto';
import {
  APP_ORIGIN,
  FOREIGN_ORIGIN,
  GITHUB_CLIENT_ID,
  GITHUB_CLIENT_SECRET,
  GITHUB_ORIGIN,
  OUTBOX,
} from './settings';

/** Read when called, so the config can load .env first. */
export function appEnv() {
  // One Redis prefix per run, kept in the environment: Playwright loads the
  // config again in each worker, and the workers inherit it from the runner.
  const prefix = (process.env['E2E_REDIS_PREFIX'] ??= `example-nextjs-prisma-e2e:${randomUUID()}:`);

  return {
    AUTH_SECRET: 'e2e-auth-secret-that-is-at-least-32-bytes-long',
    CSRF_SECRET: 'e2e-csrf-secret-that-is-at-least-32-bytes-long',
    // 32 distinct bytes: aesGcmCipher refuses a key of repeated or printable text.
    TOTP_KEY: Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 73 + 19) % 256)).toString(
      'base64',
    ),
    APP_ORIGIN,
    APP_ENV: 'test',
    // One proxy that sets X-Forwarded-For: the suite plays it (e2e/fixtures.ts).
    TRUST_PROXY: '1',
    SECURE_COOKIES: 'false',
    REDIS_PREFIX: prefix,
    MAIL_OUTBOX: OUTBOX,
    E2E_FOREIGN_ORIGIN: FOREIGN_ORIGIN,
    // GitHub sign-in on, against the stand-in instead of github.com.
    GITHUB_CLIENT_ID,
    GITHUB_CLIENT_SECRET,
    E2E_GITHUB_ORIGIN: GITHUB_ORIGIN,
    DATABASE_URL: process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
    REDIS_URL: process.env['REDIS_URL'] ?? 'redis://localhost:6390',
  };
}
