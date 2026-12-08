import { existsSync } from 'node:fs';
import { defineConfig } from 'vitest/config';

// Settings in .env (see .env.example) apply; the shell's environment wins.
if (existsSync('.env')) process.loadEnvFile('.env');

// The end-to-end tests need PostgreSQL (docker-compose.yml), migrated by the
// test:integration script, and skip without DATABASE_URL.
export default defineConfig({
  test: {
    include: ['tests/**/*.int.test.ts'],
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
