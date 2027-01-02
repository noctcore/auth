import { existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, devices } from '@playwright/test';
import { appEnv } from './e2e/app-env';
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

// The app as production runs it (`next build`, then `next start`): e2e/app-env.ts.
const env = appEnv();

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  forbidOnly: process.env['CI'] !== undefined,
  retries: 0,
  reporter: process.env['CI'] === undefined ? 'list' : [['list'], ['github']],
  // #region global-setup
  // A user and a signed-in browser for the specs, made on the app's stores
  // with @noctcore/auth/testing before any test runs (never by a route of the app).
  globalSetup: './e2e/global-setup.ts',
  // #endregion global-setup
  use: { baseURL: APP_ORIGIN, trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      // The package scripts put node_modules/.bin on PATH, so this runs the
      // same under npm, Bun and pnpm.
      command: 'next build && next start -H 127.0.0.1 --port 3100',
      cwd: here,
      url: `${APP_ORIGIN}/login`,
      env,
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
        ...env,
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
