import { fileURLToPath } from 'node:url';
import type { NextConfig } from 'next';

// The workspace packages live two folders up (bun links them from
// packages/*), so Turbopack and the output tracing start at the repo root.
const root = fileURLToPath(new URL('../../', import.meta.url));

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
