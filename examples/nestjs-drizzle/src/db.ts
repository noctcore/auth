// One bounded node-postgres pool and the Drizzle database on it, plus the
// migration runner. Nothing connects until the first query, so the app can be
// compiled and its routes listed without a running Postgres.
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { Pool } from 'pg';

/** A Postgres schema name, the only kind this file puts in a connection setting. */
const SCHEMA_NAME = /^[a-z_][a-z0-9_]{0,62}$/u;

/**
 * Splits DATABASE_URL into the connection string the driver takes and the
 * Postgres schema named by its `schema` parameter, or null without one (the
 * tables then live in `public`, the default search_path). node-postgres does
 * not read that parameter itself.
 */
export function readDatabaseUrl(databaseUrl: string): {
  connectionString: string;
  schema: string | null;
} {
  const url = new URL(databaseUrl);
  const schema = url.searchParams.get('schema') || null;

  url.searchParams.delete('schema');

  if (schema !== null && !SCHEMA_NAME.test(schema))
    throw new Error('DATABASE_URL: the schema parameter must be a plain lower-case name');

  // node-postgres lets the URL's own `options` override the search_path set
  // below, so the tables would silently land somewhere else: refuse both.
  if (schema !== null && url.searchParams.has('options'))
    throw new Error(
      'DATABASE_URL: use either the schema parameter or options, not both (put search_path in options yourself)',
    );

  return { connectionString: url.toString(), schema };
}

export interface Database {
  readonly db: NodePgDatabase;
  readonly pool: Pool;
  /** The schema from DATABASE_URL, or null for the default `public`. */
  readonly schema: string | null;
}

export function createDatabase(databaseUrl: string): Database {
  const { connectionString, schema } = readDatabaseUrl(databaseUrl);

  // A connection that cannot be made in 5 s is an error, and the auth fails
  // closed on it. The stores name their tables unqualified, so a schema of
  // your own goes on every connection's search_path.
  const pool = new Pool({
    connectionString,
    max: 10,
    connectionTimeoutMillis: 5_000,
    ...(schema === null ? {} : { options: `-c search_path=${schema}` }),
  });

  return { db: drizzle({ client: pool }), pool, schema };
}

/**
 * Applies the migrations in drizzle/ that have not run yet, in the order
 * drizzle/meta/_journal.json lists them. Drizzle records what ran in its own
 * table: in the `drizzle` schema by default, in the app's schema when
 * DATABASE_URL names one (which also creates that schema).
 */
export async function migrateDatabase(database: Database, folder = 'drizzle'): Promise<void> {
  await migrate(database.db, {
    migrationsFolder: folder,
    ...(database.schema === null ? {} : { migrationsSchema: database.schema }),
  });
}
