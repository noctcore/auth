// `npm run cleanup`, for cron or a scheduler when CLEANUP_EVERY_MINUTES=0:
//   */10 * * * *  cd /srv/app && npm run cleanup
import { cleanupExpiredRows } from './cleanup';
import { createPrisma } from './db';

const prisma = createPrisma(
  process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
);

try {
  const deleted = await cleanupExpiredRows(prisma);

  process.stdout.write(
    `deleted ${deleted.sessions} sessions, ${deleted.counters} counters, ` +
      `${deleted.stepUps} step-up proofs, ${deleted.tokens} tokens\n`,
  );
} finally {
  await prisma.$disconnect();
}
