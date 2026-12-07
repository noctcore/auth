/**
 * Fixed-window counters on PostgreSQL, through Prisma raw SQL, for rate
 * limits and the login lockout in an app that runs without Redis. Table:
 * `AuthCounter` from `prisma/auth.prisma`.
 *
 * - Increment is one `INSERT ... ON CONFLICT DO UPDATE`: the first hit (or the
 *   first after the window ended) writes the count 1 and arms `validUntil` in
 *   the same statement, a later hit only adds one. The row lock that statement
 *   takes serializes concurrent hits, so each sees its own count.
 * - Every row has a `validUntil` (the column is NOT NULL), on the database
 *   clock. A row past it reads as missing and restarts at 1, whether or not
 *   the cleanup has deleted it yet.
 * - A failed statement (the database is down, a timeout) rejects, and the
 *   core's throttle fails closed on the rejection: nothing is let through on
 *   a count it could not take.
 * - `resetAt` is the remaining time the database reports, added to the
 *   injected clock, as the Redis store does with PTTL: the app compares it
 *   with its own clock only.
 */
import type { Clock, CounterStore, CounterWindow } from '@noctcore/auth';
import { systemClock } from '@noctcore/auth';
import type { PrismaRawClient } from './delegates';

interface WindowRow {
  count: number;
  remainingMs: number;
}

/** A window in ms as the statements take it: whole, and never 0. */
function windowOf(windowMs: number): number {
  return Math.max(1, Math.ceil(windowMs));
}

export interface PrismaCounterStoreOptions {
  /** Your `PrismaClient` (raw SQL). */
  readonly client: PrismaRawClient;
  /** Turns the remaining time into `resetAt`. Default the system clock. */
  readonly clock?: Clock;
}

/** The `CounterStore` on PostgreSQL. */
export class PrismaCounterStore implements CounterStore {
  private readonly client: PrismaRawClient;
  private readonly clock: Clock;

  constructor(options: PrismaCounterStoreOptions) {
    this.client = options.client;
    this.clock = options.clock ?? systemClock;
  }

  private toWindow(row: WindowRow): CounterWindow {
    // Whole ms, as the Redis store answers: the database keeps microseconds.
    return { count: row.count, resetAt: this.clock.now() + Math.floor(row.remainingMs) };
  }

  async increment(key: string, windowMs: number): Promise<CounterWindow> {
    const rows = await this.client.$queryRaw<WindowRow[]>`
      INSERT INTO "AuthCounter" ("key", "count", "validUntil")
      VALUES (${key}, 1, now() + ${windowOf(windowMs)}::float8 * interval '1 millisecond')
      ON CONFLICT ("key") DO UPDATE SET
        "count" = CASE WHEN "AuthCounter"."validUntil" > now()
          THEN "AuthCounter"."count" + 1 ELSE 1 END,
        "validUntil" = CASE WHEN "AuthCounter"."validUntil" > now()
          THEN "AuthCounter"."validUntil" ELSE EXCLUDED."validUntil" END
      RETURNING "count",
        (extract(epoch FROM "validUntil" - now()) * 1000)::float8 AS "remainingMs"`;

    return this.toWindow(rows[0] as WindowRow);
  }

  async get(key: string): Promise<CounterWindow | null> {
    const rows = await this.client.$queryRaw<WindowRow[]>`
      SELECT "count", (extract(epoch FROM "validUntil" - now()) * 1000)::float8 AS "remainingMs"
      FROM "AuthCounter"
      WHERE "key" = ${key} AND "validUntil" > now()`;

    const row = rows[0];

    return row ? this.toWindow(row) : null;
  }

  async set(key: string, count: number, windowMs: number): Promise<void> {
    await this.client.$executeRaw`
      INSERT INTO "AuthCounter" ("key", "count", "validUntil")
      VALUES (${key}, ${count}, now() + ${windowOf(windowMs)}::float8 * interval '1 millisecond')
      ON CONFLICT ("key") DO UPDATE SET
        "count" = EXCLUDED."count", "validUntil" = EXCLUDED."validUntil"`;
  }

  async decrement(key: string): Promise<void> {
    // Never below 0, never on an ended window, never creates a row; the end stays.
    await this.client.$executeRaw`
      UPDATE "AuthCounter" SET "count" = "count" - 1
      WHERE "key" = ${key} AND "count" > 0 AND "validUntil" > now()`;
  }

  async reset(key: string): Promise<void> {
    await this.client.$executeRaw`DELETE FROM "AuthCounter" WHERE "key" = ${key}`;
  }
}
