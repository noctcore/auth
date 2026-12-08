import { defineConfig } from 'vitest/config';

// Unit tests: the router over in-memory stores, the config, the client's
// helpers. No database. The Postgres suite is `test:integration`.
export default defineConfig({
  test: { include: ['tests/**/*.test.ts'], exclude: ['tests/**/*.int.test.ts'] },
});
