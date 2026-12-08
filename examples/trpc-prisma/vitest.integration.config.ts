import { existsSync } from 'node:fs';
import { defineConfig } from 'vitest/config';

// Settings in .env (see .env.example) apply; the shell's environment wins.
if (existsSync('.env')) process.loadEnvFile('.env');

// The Postgres stores through the real router: needs the database from
// docker-compose.yml (DATABASE_URL), and skips without it unless
// AUTH_REQUIRE_SERVICES=1. The browser suite runs after it (playwright.config.ts).
export default defineConfig({
  test: {
    include: ['tests/**/*.int.test.ts'],
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
