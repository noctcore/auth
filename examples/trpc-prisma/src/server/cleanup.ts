// The cleanup job for the Postgres stores. Expired rows are already invisible
// (every read compares with the database clock), so this only gives the space
// back: sessions and counters past their end, step-up proofs past theirs, and
// one-time tokens nobody used.
import { deleteExpiredAuthRows } from '@noctcore/auth-prisma';
import { nowMs } from '../clock';
import type { Prisma } from './db';

export interface CleanupResult {
  readonly sessions: number;
  readonly counters: number;
  readonly stepUps: number;
  readonly tokens: number;
}

export async function cleanupExpiredRows(prisma: Prisma): Promise<CleanupResult> {
  // In batches on the validUntil index, a minute past the end by default.
  const { sessions, counters } = await deleteExpiredAuthRows(prisma);
  const now = new Date(nowMs());

  const [stepUps, tokens] = await prisma.$transaction([
    prisma.authStepUp.deleteMany({ where: { expiresAt: { lt: now } } }),
    prisma.authToken.deleteMany({ where: { expiresAt: { lt: now } } }),
  ]);

  return { sessions, counters, stepUps: stepUps.count, tokens: tokens.count };
}

/** Runs the job every `minutes` inside the server; the timer never keeps the process alive. */
export function scheduleCleanup(prisma: Prisma, minutes: number): () => void {
  if (minutes === 0) return () => undefined;

  const timer = setInterval(() => {
    cleanupExpiredRows(prisma).catch((error: unknown) => {
      process.stderr.write(`[cleanup] failed: ${error instanceof Error ? error.name : 'error'}\n`);
    });
  }, minutes * 60_000);

  timer.unref();

  return () => clearInterval(timer);
}
