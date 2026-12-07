import { deleteExpiredAuthRows } from '@noctcore/auth-drizzle';
import { db, pool } from './auth';

// Run from cron (or your queue's repeat job), every 10 minutes to once a day:
//   */10 * * * *  node dist/cleanup.js
// Expired rows are already invisible; this only gives the space back.
const deleted = await deleteExpiredAuthRows(db);

process.stdout.write(`deleted ${deleted.sessions} sessions, ${deleted.counters} counters\n`);
await pool.end();
