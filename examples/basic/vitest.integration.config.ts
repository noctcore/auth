import { existsSync } from 'node:fs';
import { defineConfig } from 'vitest/config';

// Settings in .env (see .env.example) apply; the shell's environment wins.
if (existsSync('.env')) process.loadEnvFile('.env');

// The end-to-end test needs Redis and PostgreSQL (docker-compose.yml) and
// skips without DATABASE_URL and REDIS_URL.
export default defineConfig({
  test: {
    include: ['tests/**/*.int.test.ts'],
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
