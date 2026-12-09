import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// Unit tests only; the Playwright suite in e2e/ runs with `test:e2e`. The
// `@/` alias is the one tsconfig.json gives the app. Node resolves packages
// under the react-server condition Next.js builds the server with, so the
// adapter's `server-only` import loads as the empty module it is there.
// The adapter is run through Vite rather than plain Node: it imports
// `next/headers` without an extension, which Next.js and bundlers resolve
// and Node's ESM loader does not (next has no exports map).
export default defineConfig({
  resolve: {
    alias: { '@': fileURLToPath(new URL('src', import.meta.url)) },
    conditions: ['react-server'],
  },
  ssr: { resolve: { conditions: ['react-server'], externalConditions: ['react-server'] } },
  test: {
    include: ['tests/**/*.test.ts'],
    execArgv: ['--conditions=react-server'],
    server: { deps: { inline: ['@noctcore/auth-nextjs'] } },
  },
});
