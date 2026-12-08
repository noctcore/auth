import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from '../generated/prisma/client';

const SCHEMA_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/u;

/**
 * Splits DATABASE_URL into the connection string the driver takes and the
 * Postgres schema named by its `schema` parameter (Prisma's convention, which
 * `prisma db push` reads from the same URL). Without the parameter the tables
 * live in the default `public` schema.
 */
export function readDatabaseUrl(databaseUrl: string): {
  connectionString: string;
  schema: string;
} {
  const url = new URL(databaseUrl);
  const schema = url.searchParams.get('schema') || 'public';

  url.searchParams.delete('schema');

  // It goes into the connection's search_path below, so only a plain name.
  if (!SCHEMA_NAME.test(schema)) throw new Error('The schema in DATABASE_URL must be a plain name');

  // node-postgres lets the URL's own `options` override that search_path, so
  // the raw-SQL stores would use one schema and the model queries another.
  // This file always sets the search_path (to `public` without a schema
  // parameter), so it refuses `options` in every case.
  if (url.searchParams.has('options'))
    throw new Error(
      'DATABASE_URL: use the schema parameter, not options (this kit sets the search_path from it)',
    );

  return { connectionString: url.toString(), schema };
}

/**
 * One client for every store. Bounded, so an outage fails a request in
 * seconds instead of holding it: the library fails closed on the error.
 *
 * The session and counter stores write their tables with raw SQL that names
 * them unqualified, so the schema goes on the search_path as well as into
 * the adapter (which qualifies the model queries).
 */
export function createPrisma(databaseUrl: string): PrismaClient {
  const { connectionString, schema } = readDatabaseUrl(databaseUrl);

  return new PrismaClient({
    adapter: new PrismaPg(
      {
        connectionString,
        max: 10,
        connectionTimeoutMillis: 2_000,
        statement_timeout: 5_000,
        options: `-c search_path=${schema}`,
      },
      { schema },
    ),
  });
}

export type Prisma = ReturnType<typeof createPrisma>;
