import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from '../generated/prisma/client';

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

  return { connectionString: url.toString(), schema };
}

export function createPrisma(databaseUrl: string): PrismaClient {
  const { connectionString, schema } = readDatabaseUrl(databaseUrl);

  return new PrismaClient({ adapter: new PrismaPg({ connectionString }, { schema }) });
}
