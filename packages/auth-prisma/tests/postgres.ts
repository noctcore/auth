// Shared setup of the Postgres session and counter store tests: clients on
// separate connection pools (so a race really crosses connections) and the
// skip rule the integration suites follow. The environment is read once, by
// the integration config (`vitest.integration.config.ts`), and handed over
// with Vitest's `provide`; the unit config provides nothing, so these suites
// skip there.
import { inject } from 'vitest';
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from './generated/prisma/client';

declare module 'vitest' {
  export interface ProvidedContext {
    /** DATABASE_URL, or empty when it is not set. */
    readonly databaseUrl: string;
    /** AUTH_REQUIRE_SERVICES=1: a missing backend fails the run. */
    readonly requireServices: boolean;
  }
}

// Undefined under the unit config, which provides nothing.
const provided = inject('databaseUrl') as string | undefined;

export const databaseUrl: string | undefined = provided === '' ? undefined : provided;

if (!databaseUrl && (inject('requireServices') as boolean | undefined) === true)
  throw new Error('DATABASE_URL is required when AUTH_REQUIRE_SERVICES=1');

/**
 * A Prisma client on its own pool. `options` reaches the server as the libpq
 * `options` string (`-c default_transaction_isolation=serializable`, say).
 * `applicationName` names its connections in `pg_stat_activity`, so a test
 * can find exactly the connection it opened.
 */
export function postgresClient(options?: string, applicationName?: string): PrismaClient {
  return new PrismaClient({
    adapter: new PrismaPg({
      connectionString: databaseUrl ?? '',
      ...(options === undefined ? {} : { options }),
      ...(applicationName === undefined ? {} : { application_name: applicationName }),
    }),
  });
}
