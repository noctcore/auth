import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { NextConfig } from 'next';

const LOCKFILES = ['package-lock.json', 'bun.lock', 'pnpm-lock.yaml', 'yarn.lock'];

/**
 * The project root Turbopack and the output tracing start at: the nearest
 * folder, from this one up, with a lockfile. That is this folder for an app of
 * its own, and the workspace root when the app is one package of a monorepo
 * (its dependencies are then linked from folders above it).
 */
function projectRoot(from: string): string {
  for (let dir = from; ; dir = dirname(dir)) {
    if (LOCKFILES.some((file) => existsSync(join(dir, file)))) return dir;
    if (dirname(dir) === dir) return from;
  }
}

const root = projectRoot(fileURLToPath(new URL('.', import.meta.url)));

// The end-to-end suite serves a page from a second origin and proves the
// adapter refuses its Server Action posts even when Next.js's own
// Origin-against-Host check is told to let that origin through. Never set
// this outside the test.
const foreign = process.env['E2E_FOREIGN_ORIGIN'];

const config: NextConfig = {
  turbopack: { root },
  outputFileTracingRoot: root,
  // The native Argon2 module and the database drivers run from node_modules, unbundled.
  serverExternalPackages: ['@node-rs/argon2', 'ioredis', 'pg'],
  // Every response: no Referer to other sites, no MIME sniffing, no framing.
  // The pages a mailed link or a redirect puts a token on (in the fragment,
  // which no Referer carries anyway) send no Referer at all. Not every page:
  // under `no-referrer` a browser posts a plain form with `Origin: null`, and
  // Next.js refuses a Server Action without JavaScript then. The CSP, with
  // its per-response nonce, comes from src/proxy.ts.
  headers() {
    const tokenPages = ['/verify-email', '/reset-password', '/login/second-factor'];

    return Promise.resolve([
      {
        source: '/:path*',
        headers: [
          { key: 'Referrer-Policy', value: 'same-origin' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
        ],
      },
      // Later entries win for the same header.
      ...tokenPages.map((source) => ({
        source,
        headers: [{ key: 'Referrer-Policy', value: 'no-referrer' }],
      })),
    ]);
  },
  // `next dev` writes an AGENTS.md into the app unless told not to.
  agentRules: false,
  experimental: {
    agentUpgrade: false,
    ...(foreign === undefined
      ? {}
      : { serverActions: { allowedOrigins: [new URL(foreign).host] } }),
  },
};

export default config;
