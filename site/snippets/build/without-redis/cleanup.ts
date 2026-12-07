import { deleteExpiredAuthRows } from '@noctcore/auth-prisma';
import { prisma } from './auth';

// Run from cron (or your queue's repeat job), every 10 minutes to once a day:
//   */10 * * * *  node dist/cleanup.js
// Expired rows are already invisible; this only gives the space back.
const deleted = await deleteExpiredAuthRows(prisma);

process.stdout.write(`deleted ${deleted.sessions} sessions, ${deleted.counters} counters\n`);
await prisma.$disconnect();
