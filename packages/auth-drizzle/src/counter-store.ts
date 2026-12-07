/**
 * Fixed-window counters on PostgreSQL through Drizzle, for rate limits and
 * the login lockout in an app that runs without Redis. Table: `auth_counter`.
 *
 * - Increment is one INSERT ... ON CONFLICT DO UPDATE: the first hit (or the
 *   first after the window ended) writes the count 1 and arms `valid_until` in
 *   the same statement, a later hit only adds one. The row lock that statement
 *   takes serializes concurrent hits, so each sees its own count.
 * - Every row has a `valid_until` (the column is NOT NULL), on the database
 *   clock. A row past it reads as missing and restarts at 1, whether or not
 *   the cleanup has deleted it yet.
 * - A failed statement (the database is down, a timeout) rejects, and the
 *   core's throttle fails closed on the rejection: nothing is let through on
 *   a count it could not take.
 * - `resetAt` is the remaining time the database reports, added to the
 *   injected clock, as the Redis store does with PTTL: the app compares it
 *   with its own clock only.
 */
import { and, eq, gt, sql } from 'drizzle-orm';
import type { Clock, CounterStore, CounterWindow } from '@noctcore/auth';
import { systemClock } from '@noctcore/auth';
import { endAfter, isLive, remainingMs } from './clock-sql';
import type { AuthDrizzleDatabase } from './database';
import { guarded } from './errors';
import { authCounters as c } from './tables';

const STORE = 'counter store';

/** The column the conflicting insert proposed, in an ON CONFLICT DO UPDATE. */
const proposed = (name: string) => sql`excluded.${sql.identifier(name)}`;

const windowColumns = { count: c.count, remainingMs: remainingMs(c.validUntil) };

export interface DrizzleCounterStoreOptions {
  /** Your Drizzle database (node-postgres or postgres.js). */
  readonly db: AuthDrizzleDatabase;
  /** Turns the remaining time into `resetAt`. Default the system clock. */
  readonly clock?: Clock;
}

/** The `CounterStore` on PostgreSQL. */
export class DrizzleCounterStore implements CounterStore {
  private readonly db: AuthDrizzleDatabase;
  private readonly clock: Clock;

  constructor(options: DrizzleCounterStoreOptions) {
    this.db = options.db;
    this.clock = options.clock ?? systemClock;
  }

  private toWindow(row: { count: number; remainingMs: number }): CounterWindow {
    // Whole ms, as the Redis store answers: the database keeps microseconds.
    return { count: row.count, resetAt: this.clock.now() + Math.floor(row.remainingMs) };
  }

  async increment(key: string, windowMs: number): Promise<CounterWindow> {
    const rows = await guarded(STORE, 'increment', () =>
      this.db
        .insert(c)
        .values({ key, count: 1, validUntil: endAfter(windowMs) })
        .onConflictDoUpdate({
          target: c.key,
          set: {
            count: sql`CASE WHEN ${isLive(c.validUntil)} THEN ${c.count} + 1 ELSE 1 END`,
            validUntil: sql`CASE WHEN ${isLive(c.validUntil)} THEN ${c.validUntil} ELSE ${proposed(c.validUntil.name)} END`,
          },
        })
        .returning(windowColumns),
    );

    return this.toWindow(rows[0] as { count: number; remainingMs: number });
  }

  async get(key: string): Promise<CounterWindow | null> {
    const rows = await guarded(STORE, 'lookup', () =>
      this.db
        .select(windowColumns)
        .from(c)
        .where(and(eq(c.key, key), isLive(c.validUntil)))
        .limit(1),
    );

    const row = rows[0];

    return row ? this.toWindow(row) : null;
  }

  async set(key: string, count: number, windowMs: number): Promise<void> {
    await guarded(STORE, 'set', () =>
      this.db
        .insert(c)
        .values({ key, count, validUntil: endAfter(windowMs) })
        .onConflictDoUpdate({
          target: c.key,
          set: { count: proposed(c.count.name), validUntil: proposed(c.validUntil.name) },
        }),
    );
  }

  async decrement(key: string): Promise<void> {
    // Never below 0, never on an ended window, never creates a row; the end stays.
    await guarded(STORE, 'decrement', () =>
      this.db
        .update(c)
        .set({ count: sql`${c.count} - 1` })
        .where(and(eq(c.key, key), gt(c.count, 0), isLive(c.validUntil))),
    );
  }

  async reset(key: string): Promise<void> {
    await guarded(STORE, 'reset', () => this.db.delete(c).where(eq(c.key, key)));
  }
}
