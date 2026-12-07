/**
 * Deletes the expired rows of the Postgres session and counter stores. An
 * expired row is already invisible (every read checks `valid_until > now()`),
 * so this only reclaims space; the app schedules it (a cron job, a queue's
 * repeat job), every few minutes to once a day depending on the traffic.
 *
 * A row is deleted only when `valid_until <= now() - graceMs`, the exact
 * complement of the readers' `valid_until > now()` moved back by the grace:
 * on one clock, nothing this deletes is readable as live, and the grace (a
 * minute by default) is a margin for a database clock that gets stepped back.
 * Deletes go in batches on the `valid_until` index, so no statement holds
 * many row locks or runs long.
 *
 * The test is on the DELETE itself as well as in its batch subquery. Under
 * READ COMMITTED, a row that a concurrent statement changed while the DELETE
 * waited for its lock is re-checked against the DELETE's own WHERE only. A
 * counter increment restarts an ended window in place, on the same row, so
 * without the outer test the cleanup would delete the counter that increment
 * had just made live again (lifting a fresh lock). With it, the re-check sees
 * the new `valid_until` and keeps the row.
 */
import { and, inArray } from 'drizzle-orm';
import { isExpiredFor } from './clock-sql';
import type { AuthDrizzleDatabase } from './database';
import { guarded } from './errors';
import { authCounters, authSessions } from './tables';

export interface DeleteExpiredOptions {
  /** Rows per DELETE statement. Default 1000. */
  readonly batchSize?: number;
  /** How long past `valid_until` a row must be before it is deleted, in ms. Default 60 000. */
  readonly graceMs?: number;
  /** Which tables to sweep. Default both (leave out a table you do not use). */
  readonly tables?: readonly ('sessions' | 'counters')[];
}

export interface DeletedRows {
  readonly sessions: number;
  readonly counters: number;
}

/** Deletes expired session and counter rows in batches; returns how many of each went. */
export async function deleteExpiredAuthRows(
  db: AuthDrizzleDatabase,
  options: DeleteExpiredOptions = {},
): Promise<DeletedRows> {
  const batchSize = options.batchSize ?? 1000;
  const graceMs = options.graceMs ?? 60_000;
  const tables = new Set(options.tables ?? ['sessions', 'counters']);

  if (!Number.isInteger(batchSize) || batchSize < 1)
    throw new RangeError('deleteExpiredAuthRows: batchSize must be a positive integer');

  if (!Number.isFinite(graceMs) || graceMs < 0)
    throw new RangeError('deleteExpiredAuthRows: graceMs must be 0 or more');

  const s = authSessions;
  const c = authCounters;

  const sessions = tables.has('sessions')
    ? await inBatches(batchSize, async () => {
        const expired = isExpiredFor(s.validUntil, graceMs);
        const batch = db.select({ id: s.id }).from(s).where(expired).limit(batchSize);

        const rows = await db
          .delete(s)
          .where(and(expired, inArray(s.id, batch)))
          .returning({ id: s.id });

        return rows.length;
      })
    : 0;

  const counters = tables.has('counters')
    ? await inBatches(batchSize, async () => {
        const expired = isExpiredFor(c.validUntil, graceMs);
        const batch = db.select({ key: c.key }).from(c).where(expired).limit(batchSize);

        const rows = await db
          .delete(c)
          .where(and(expired, inArray(c.key, batch)))
          .returning({ key: c.key });

        return rows.length;
      })
    : 0;

  return { sessions, counters };
}

/** Runs one batch after another until a batch deletes fewer than `batchSize` rows. */
async function inBatches(batchSize: number, batch: () => Promise<number>): Promise<number> {
  let total = 0;

  for (;;) {
    const deleted = await guarded('cleanup', 'delete', batch);

    total += deleted;

    if (deleted < batchSize) return total;
  }
}
