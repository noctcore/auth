// The scheduled cleanup. An expired session or counter row is already
// invisible (every read compares `valid_until` with the database clock), so
// this only gives the space back. Run it from cron or your platform's
// scheduler, every 10 minutes to once a day:
//   */10 * * * *  npm run db:cleanup
import { deleteExpiredAuthRows, type DeletedRows } from '@noctcore/auth-drizzle';
import type { Database } from './db';

export async function cleanUpExpiredRows(database: Database): Promise<DeletedRows> {
  // Batches of 1000 rows on each table's valid_until index, with a minute of
  // grace for a database clock that gets stepped back.
  return deleteExpiredAuthRows(database.db);
}
