// Recreates the test schema once per integration run: the package's own
// migration (the file an app applies), then the test user tables. Runs only
// when DATABASE_URL is provided.
import { readFileSync } from 'node:fs';
import { Client } from 'pg';
import type { TestProject } from 'vitest/node';
import { USER_TABLES_SQL } from './schema';

/** The schema the suites' tables live in, apart from the Prisma suite's `public`. */
export const SCHEMA = 'auth_drizzle_test';

export const MIGRATION_UP = readFileSync(
  new URL('../../migrations/0000_auth_tables.sql', import.meta.url),
  'utf8',
);

export const MIGRATION_DOWN = readFileSync(
  new URL('../../migrations/down/0000_auth_tables.down.sql', import.meta.url),
  'utf8',
);

export default async function setup(project: TestProject): Promise<void> {
  const url = project.getProvidedContext().databaseUrl;

  if (!url) return;

  const client = new Client({ connectionString: url });

  await client.connect();

  try {
    await client.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await client.query(`CREATE SCHEMA ${SCHEMA}`);
    await client.query(`SET search_path TO ${SCHEMA}`);
    await client.query(MIGRATION_UP);
    await client.query(USER_TABLES_SQL);
  } finally {
    await client.end();
  }
}
