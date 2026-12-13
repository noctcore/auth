import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, devices } from '@playwright/test';
import {
  APP_ORIGIN,
  FOREIGN_ORIGIN,
  GITHUB_CLIENT_ID,
  GITHUB_CLIENT_SECRET,
  GITHUB_ORIGIN,
  LINK_ORIGIN,
  OUTBOX,
  SHORT_FRESH_AUTH_SECONDS,
} from './e2e/settings';

// Settings in .env (see .env.example) apply; the shell's environment wins.
if (existsSync('.env')) process.loadEnvFile('.env');

const here = fileURLToPath(new URL('.', import.meta.url));

mkdirSync(dirname(OUTBOX), { recursive: true });

// The app as production runs it (`next build`, then `next start`), on plain
// HTTP on localhost, against the Postgres and Redis in DATABASE_URL and
// REDIS_URL. The secrets are test values: never reuse them.
const appEnv = {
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
  REDIS_PREFIX: `example-nextjs-prisma-e2e:${randomUUID()}:`,
  MAIL_OUTBOX: OUTBOX,
  E2E_FOREIGN_ORIGIN: FOREIGN_ORIGIN,
  // GitHub sign-in on, against the stand-in instead of github.com.
  GITHUB_CLIENT_ID,
  GITHUB_CLIENT_SECRET,
  E2E_GITHUB_ORIGIN: GITHUB_ORIGIN,
  DATABASE_URL: process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
  REDIS_URL: process.env['REDIS_URL'] ?? 'redis://localhost:6390',
};

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  forbidOnly: process.env['CI'] !== undefined,
  retries: 0,
  reporter: process.env['CI'] === undefined ? 'list' : [['list'], ['github']],
  use: { baseURL: APP_ORIGIN, trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      // The package scripts put node_modules/.bin on PATH, so this runs the
      // same under npm, Bun and pnpm.
      command: 'next build && next start -H 127.0.0.1 --port 3100',
      cwd: here,
      url: `${APP_ORIGIN}/login`,
      env: appEnv,
      timeout: 240_000,
      reuseExistingServer: false,
      stdout: 'pipe',
    },
    {
      // The same build again (the web servers start in order), confirming
      // addresses by link and asking for a password again after a few seconds.
      command: 'next start -H 127.0.0.1 --port 3102',
      cwd: here,
      url: `${LINK_ORIGIN}/login`,
      env: {
        ...appEnv,
        APP_ORIGIN: LINK_ORIGIN,
        EMAIL_VERIFICATION: 'link',
        FRESH_AUTH_AGE: `${SHORT_FRESH_AUTH_SECONDS}s`,
        // GitHub off here: its routes answer 404.
        GITHUB_CLIENT_ID: '',
        GITHUB_CLIENT_SECRET: '',
      },
      reuseExistingServer: false,
      stdout: 'pipe',
    },
    {
      command: 'tsx e2e/fake-github.ts',
      cwd: here,
      url: `${GITHUB_ORIGIN}/health`,
      env: { GITHUB_ORIGIN, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET },
      reuseExistingServer: false,
    },
    {
      // Another origin (same site: localhost on another port) whose page posts to the app.
      command: 'tsx e2e/foreign-server.ts',
      cwd: here,
      url: `${FOREIGN_ORIGIN}/health`,
      env: { FOREIGN_ORIGIN, APP_ORIGIN },
      reuseExistingServer: false,
    },
  ],
});
