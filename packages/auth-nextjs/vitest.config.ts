import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// Unit and attack tests of the adapter over the core's in-memory stores.
// `next/headers` (and `connection` from `next/server`) only work inside a
// Next.js request, so `tests/next-request.ts` stands in for the request a
// Server Component or a Server Action sees; Route Handlers and the proxy run
// on real `Request`, `NextRequest` and `NextResponse` objects. The example
// app (`examples/nextjs`) runs the same checks end to end in a real Next.js
// server and a real browser.
//
// `server-only` throws outside the react-server condition Next.js builds
// with, so it resolves to its empty module here.
//
// `bun run test` runs with --coverage, and the thresholds fail the run when
// coverage drops. Every module here decides who gets through or what reaches
// the client, so all four sit at 100: add a test with the code, never lower
// one without saying why in the pull request.
export default defineConfig({
  resolve: {
    alias: {
      'server-only': fileURLToPath(new URL('./tests/server-only.ts', import.meta.url)),
    },
  },
  test: {
    include: ['tests/**/*.test.ts'],
    setupFiles: ['tests/setup.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      reporter: ['text', 'json-summary'],
      thresholds: { lines: 100, branches: 100, functions: 100, statements: 100 },
    },
  },
});
