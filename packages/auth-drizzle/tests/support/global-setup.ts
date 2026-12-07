// Recreates the test schema once per integration run: the package's own
// migrations (the files an app applies), then the test user tables. Runs only
// when DATABASE_URL is provided.
import { readdirSync, readFileSync } from 'node:fs';
import { Client } from 'pg';
import type { TestProject } from 'vitest/node';
import { USER_TABLES_SQL } from './schema';

/** The schema the suites' tables live in, apart from the Prisma suite's `public`. */
export const SCHEMA = 'auth_drizzle_test';

const MIGRATIONS = new URL('../../migrations/', import.meta.url);

/** The package's migrations, in the order an app applies them, as one text. */
export const MIGRATION_UP = readdirSync(MIGRATIONS)
  .filter((name) => name.endsWith('.sql'))
  .sort()
  .map((name) => readFileSync(new URL(name, MIGRATIONS), 'utf8'))
  .join('\n');

/** Their rollbacks, newest first, as one text. */
export const MIGRATION_DOWN = readdirSync(new URL('down/', MIGRATIONS))
  .sort()
  .reverse()
  .map((name) => readFileSync(new URL(`down/${name}`, MIGRATIONS), 'utf8'))
  .join('\n');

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
