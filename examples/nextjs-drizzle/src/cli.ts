// The database jobs, run outside the app:
//   npm run db:migrate   applies the migrations in drizzle/ that have not run
//   npm run db:cleanup   deletes expired session and counter rows
// Both read DATABASE_URL (from the shell, or .env through the npm script).
import { cleanUpExpiredRows } from './lib/cleanup';
import { createDatabase, migrateDatabase, type Database } from './lib/db';

const JOBS: Record<string, (database: Database) => Promise<string>> = {
  async migrate(database) {
    await migrateDatabase(database);

    return `migrated ${database.schema ?? 'public'}`;
  },
  async cleanup(database) {
    const deleted = await cleanUpExpiredRows(database);

    return `deleted ${deleted.sessions} sessions, ${deleted.counters} counters`;
  },
};

const job = JOBS[process.argv[2] ?? ''];

if (job) {
  const database = createDatabase(
    process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
  );

  try {
    process.stdout.write(`${await job(database)}\n`);
  } finally {
    await database.pool.end();
  }
} else {
  process.stderr.write('usage: tsx src/cli.ts <migrate|cleanup>\n');
  process.exitCode = 2;
}
