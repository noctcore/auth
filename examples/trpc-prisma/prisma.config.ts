import { existsSync } from 'node:fs';
import { defineConfig } from 'prisma/config';

// Settings in .env (see .env.example) apply; the shell's environment wins.
if (existsSync('.env')) process.loadEnvFile('.env');

// The CLI reads the Postgres schema from the URL's `schema` parameter (none
// means `public`); the app reads the same parameter (src/server/db.ts).
export default defineConfig({
  schema: 'prisma/schema.prisma',
  datasource: { url: process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth' },
});
