// Shared setup of the integration suites: Drizzle databases on both drivers
// (node-postgres and postgres.js), each on its own pool so a race really
// crosses connections, all on the test schema's search_path. The environment
// is read once, by the integration config, and handed over with Vitest's
// `provide`; the unit config provides nothing, so these suites skip there.
import { drizzle as drizzlePg } from 'drizzle-orm/node-postgres';
import { drizzle as drizzlePostgresJs } from 'drizzle-orm/postgres-js';
import { Client, Pool } from 'pg';
import postgres from 'postgres';
import { inject } from 'vitest';
import type { AuthDrizzleDatabase } from '../../src';
import { SCHEMA } from './global-setup';

declare module 'vitest' {
  export interface ProvidedContext {
    /** DATABASE_URL, or empty when it is not set. */
    readonly databaseUrl: string;
    /** AUTH_REQUIRE_SERVICES=1: a missing backend fails the run. */
    readonly requireServices: boolean;
  }
}

export { SCHEMA };

// Undefined under the unit config, which provides nothing.
const provided = inject('databaseUrl') as string | undefined;

export const databaseUrl: string | undefined = provided === '' ? undefined : provided;

if (!databaseUrl && (inject('requireServices') as boolean | undefined) === true)
  throw new Error('DATABASE_URL is required when AUTH_REQUIRE_SERVICES=1');

export interface OpenDatabase {
  readonly db: AuthDrizzleDatabase;
  readonly close: () => Promise<void>;
}

export interface ConnectOptions {
  /** Names the connections in `pg_stat_activity`, so a test can find exactly the one it opened. */
  readonly applicationName?: string;
  /** A server setting for every connection, such as `default_transaction_isolation`. */
  readonly settings?: Readonly<Record<string, string>>;
  /** Overrides the URL (an unreachable server, say). */
  readonly url?: string;
  /** How long node-postgres waits for a free pooled connection, in ms (default 2000). */
  readonly poolWaitMs?: number;
}

/** A Drizzle database on node-postgres, with its own pool. */
export function nodePostgres(options: ConnectOptions = {}): OpenDatabase {
  const settings = { search_path: SCHEMA, ...options.settings };

  const pool = new Pool({
    connectionString: options.url ?? databaseUrl ?? '',
    options: Object.entries(settings)
      .map(([key, value]) => `-c ${key}=${value}`)
      .join(' '),
    connectionTimeoutMillis: options.poolWaitMs ?? 2_000,
    ...(options.applicationName ? { application_name: options.applicationName } : {}),
  });

  return { db: drizzlePg({ client: pool }), close: () => pool.end() };
}

/** A Drizzle database on postgres.js, with its own pool. */
export function postgresJs(options: ConnectOptions = {}): OpenDatabase {
  const client = postgres(options.url ?? databaseUrl ?? '', {
    connection: {
      search_path: SCHEMA,
      ...options.settings,
      ...(options.applicationName ? { application_name: options.applicationName } : {}),
    },
    connect_timeout: 2,
    onnotice: () => undefined,
  });

  return { db: drizzlePostgresJs({ client }), close: () => client.end() };
}

/** The rows of `db.execute()`, whichever driver ran it (node-postgres answers `{ rows }`, postgres.js an array). */
export async function rowsOf<T>(result: PromiseLike<unknown>): Promise<T[]> {
  const value = await result;

  return (Array.isArray(value) ? value : (value as { rows: T[] }).rows) as T[];
}

/**
 * Runs a whole SQL file (several statements, no parameters) on the test
 * schema, as an app's migration tool would: through node-postgres's simple
 * query protocol, outside Drizzle.
 */
export async function runSqlFile(text: string): Promise<void> {
  const client = new Client({
    connectionString: databaseUrl ?? '',
    options: `-c search_path=${SCHEMA}`,
  });

  await client.connect();

  try {
    await client.query(text);
  } finally {
    await client.end();
  }
}

/** Both drivers, so every suite that takes a driver runs on each. */
export const DRIVERS = [
  { name: 'node-postgres', open: nodePostgres },
  { name: 'postgres.js', open: postgresJs },
] as const;
