import { existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, devices } from '@playwright/test';
import {
  APP_ORIGIN,
  CODE_ORIGIN,
  FOREIGN_ORIGIN,
  OUTBOX,
  SHORT_FRESH_AUTH_SECONDS,
} from './e2e/settings';

// Settings in .env (see .env.example) apply; the shell's environment wins.
if (existsSync('.env')) process.loadEnvFile('.env');

const here = fileURLToPath(new URL('.', import.meta.url));

mkdirSync(dirname(OUTBOX), { recursive: true });

// The built client (`npm run test:e2e` runs `vite build` first) and the
// server as production runs it, on plain HTTP on localhost, against the
// Postgres in DATABASE_URL. The secrets are test values: never reuse them.
const appEnv = {
  AUTH_SECRET: 'e2e-auth-secret-that-is-at-least-32-bytes-long',
  CSRF_SECRET: 'e2e-csrf-secret-that-is-at-least-32-bytes-long',
  // 32 distinct bytes: aesGcmCipher refuses a key of one repeated byte.
  TOTP_KEY: Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 73 + 19) % 256)).toString(
    'base64',
  ),
  // One proxy that sets X-Forwarded-For: the suite plays it (e2e/fixtures.ts).
  TRUST_PROXY: '1',
  SECURE_COOKIES: 'false',
  MAIL_OUTBOX: OUTBOX,
  CLEANUP_EVERY_MINUTES: '0',
  DATABASE_URL: process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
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
      command: 'tsx src/server/main.ts',
      cwd: here,
      url: `${APP_ORIGIN}/sign-in`,
      env: { ...appEnv, PORT: '3200', APP_ORIGIN },
      timeout: 60_000,
      reuseExistingServer: false,
      stdout: 'pipe',
    },
    {
      // One createAuth verifies by link or by code, never both: the code flow
      // gets a server of its own. Its short fresh-auth window shows the
      // password prompt without waiting ten minutes.
      command: 'tsx src/server/main.ts',
      cwd: here,
      url: `${CODE_ORIGIN}/sign-in`,
      env: {
        ...appEnv,
        PORT: '3202',
        APP_ORIGIN: CODE_ORIGIN,
        EMAIL_VERIFICATION: 'code',
        FRESH_AUTH_AGE: `${SHORT_FRESH_AUTH_SECONDS}s`,
      },
      timeout: 60_000,
      reuseExistingServer: false,
      stdout: 'pipe',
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
