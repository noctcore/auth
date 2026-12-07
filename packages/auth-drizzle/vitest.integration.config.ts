import { defineConfig } from 'vitest/config';

// Integration tests against a real PostgreSQL. They read DATABASE_URL; CI sets
// AUTH_REQUIRE_SERVICES=1 so a missing backend fails the run instead of
// skipping it.
//
// The tables live in a schema of their own (`auth_drizzle_test`, on the
// connections' search_path), so this suite never touches the tables the
// Prisma adapter's suite pushes into `public` of the same database. The global
// setup recreates that schema from the package's migration once per run.
//
// The unit tests run here too, so coverage counts them alongside the
// conformance suites. Coverage is measured, and its thresholds enforced, only
// when AUTH_REQUIRE_SERVICES=1: without a backend the suites skip and the
// numbers would mean nothing.
const requireServices = process.env['AUTH_REQUIRE_SERVICES'] === '1';

export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts'],
    globalSetup: ['tests/support/global-setup.ts'],
    // Read by tests/support/database.ts and the global setup, which take the
    // environment from here instead of reading it themselves.
    provide: {
      databaseUrl: process.env['DATABASE_URL'] ?? '',
      requireServices,
    },
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
    coverage: {
      enabled: requireServices,
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/check-migrations-cli.ts'],
      reporter: ['text-summary', 'json-summary'],
      thresholds: { lines: 100, branches: 94, functions: 100, statements: 100 },
    },
  },
});
