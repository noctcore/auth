/**
 * The database-clock fragments the session store, the counter store and the
 * cleanup share, so "live" and "expired" are spelled once. Each one is a
 * Drizzle `sql` template: columns render as identifiers, numbers as bound
 * parameters, and no text is ever spliced in.
 */
import { sql, type AnyColumn, type SQL } from 'drizzle-orm';

/** A row is live while its end is still ahead of the database's `now()`. */
export function isLive(validUntil: AnyColumn): SQL {
  return sql`${validUntil} > now()`;
}

/**
 * A row may be deleted once its end is `graceMs` behind `now()`: the exact
 * complement of `isLive`, moved back by the grace.
 */
export function isExpiredFor(validUntil: AnyColumn, graceMs: number): SQL {
  return sql`${validUntil} <= now() - ${graceMs}::float8 * interval '1 millisecond'`;
}

/** `now()` plus a whole number of ms, never 0: the end a new row gets. */
export function endAfter(ms: number): SQL<Date> {
  return sql<Date>`now() + ${wholeMs(ms)}::float8 * interval '1 millisecond'`;
}

/** The ms left until the column's end, on the database clock. */
export function remainingMs(validUntil: AnyColumn): SQL<number> {
  return sql<number>`(extract(epoch FROM ${validUntil} - now()) * 1000)::float8`.mapWith(Number);
}

/** A span in ms as the statements take it: whole, and never 0. */
export function wholeMs(ms: number): number {
  return Math.max(1, Math.ceil(ms));
}
