// Shared setup of the Postgres session and counter store tests: clients on
// separate connection pools (so a race really crosses connections) and the
// skip rule the integration suites follow.
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from './generated/prisma/client';

export const databaseUrl = process.env['DATABASE_URL'];

if (!databaseUrl && process.env['AUTH_REQUIRE_SERVICES'] === '1')
  throw new Error('DATABASE_URL is required when AUTH_REQUIRE_SERVICES=1');

/**
 * A Prisma client on its own pool. `options` reaches the server as the libpq
 * `options` string (`-c default_transaction_isolation=serializable`, say).
 */
export function postgresClient(options?: string): PrismaClient {
  return new PrismaClient({
    adapter: new PrismaPg({
      connectionString: databaseUrl ?? '',
      ...(options === undefined ? {} : { options }),
    }),
  });
}
