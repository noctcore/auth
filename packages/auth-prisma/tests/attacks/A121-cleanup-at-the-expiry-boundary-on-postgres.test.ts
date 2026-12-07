// A121: signing a user out early through the expired-row cleanup on the
// Postgres stores.
//
// The cleanup the app schedules deletes rows past their end. If its test of
// "past the end" and the readers' test of "live" disagree by even a
// millisecond, or use two clocks (the app's and the database's), the cleanup
// deletes a session (or a lockout counter) that is still live: a user
// signed out at random, or a lock lifted early under a guessing attack.
//
// Stopped by: auth-prisma src/cleanup.ts (`deleteExpiredAuthRows` deletes
//   only `validUntil <= now() - graceMs`, the exact complement of the
//   readers' `validUntil > now()` on the same database clock, with a minute
//   of grace by default, and tests it on the DELETE itself, so a counter an
//   increment restarted while the cleanup waited for its row is kept).
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { afterAll, describe, expect, it } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import { deleteExpiredAuthRows, PrismaCounterStore, PrismaSessionStore } from '../../src';
import {
  databaseUrl,
  inTransaction,
  postgresClient,
  sampleSession,
  waitForLockWaiter,
} from './support';

describe.skipIf(!databaseUrl)('A121 cleanup at the expiry boundary on postgres', () => {
  const prisma = postgresClient();

  afterAll(async () => {
    await prisma.$disconnect();
  });

  const store = new PrismaSessionStore({ client: prisma });
  const counters = new PrismaCounterStore({ client: prisma });

  // Offsets from now(), in ms: just past the end, exactly at it, just before it.
  const offsets = [-1, 0, 1] as const;

  it('deletes exactly the sessions the readers no longer see, at one frozen instant', async () => {
    const userId = uniqueId('user');
    const rows = offsets.map(() => sampleSession({ userId }));

    for (const s of rows) await store.create(s, 60_000);

    const seen = await prisma.$transaction(async (tx) => {
      // now() is fixed for the whole transaction: the clock stands at the boundary.
      for (const [i, s] of rows.entries()) {
        await tx.$executeRaw`
          UPDATE "AuthSession"
          SET "validUntil" = now() + ${offsets[i]}::float8 * interval '1 millisecond'
          WHERE "id" = ${s.id}`;
      }

      const frozen = new PrismaSessionStore({ client: inTransaction(tx) });
      const live = await Promise.all(rows.map(async (s) => (await frozen.get(s.id)) !== null));
      const deleted = await deleteExpiredAuthRows(tx, { graceMs: 0, tables: ['sessions'] });
      const kept = await Promise.all(rows.map(async (s) => (await frozen.get(s.id)) !== null));

      const left = await tx.$queryRaw<{ id: string }[]>`
        SELECT "id" FROM "AuthSession" WHERE "userId" = ${userId}`;

      return { live, deleted: deleted.sessions, kept, left: left.map((r) => r.id) };
    });

    // Live only before its end; the cleanup takes the other two, never the live one.
    expect(seen.live).toEqual([false, false, true]);
    expect(seen.deleted).toBeGreaterThanOrEqual(2);
    expect(seen.kept).toEqual([false, false, true]);
    expect(seen.left).toEqual([rows[2]?.id]);
  });

  it('deletes exactly the counters the readers no longer see, at one frozen instant', async () => {
    const keys = offsets.map(() => uniqueId('counter'));

    for (const key of keys) await counters.increment(key, 60_000);

    const seen = await prisma.$transaction(async (tx) => {
      for (const [i, key] of keys.entries()) {
        await tx.$executeRaw`
          UPDATE "AuthCounter"
          SET "validUntil" = now() + ${offsets[i]}::float8 * interval '1 millisecond'
          WHERE "key" = ${key}`;
      }

      const frozen = new PrismaCounterStore({ client: tx });
      const live = await Promise.all(keys.map(async (k) => (await frozen.get(k)) !== null));

      await deleteExpiredAuthRows(tx, { graceMs: 0, tables: ['counters'] });

      const left = await tx.$queryRaw<{ key: string }[]>`
        SELECT "key" FROM "AuthCounter" WHERE "key" = ANY(${keys}::text[])`;

      return { live, left: left.map((r) => r.key) };
    });

    expect(seen.live).toEqual([false, false, true]);
    expect(seen.left).toEqual([keys[2]]);
  });

  it('keeps a counter an increment restarts while the cleanup waits for its row', async () => {
    const key = uniqueId('counter');
    const sweeperName = uniqueId('a121-cleanup');
    const sweeper = postgresClient(undefined, sweeperName);
    const observer = postgresClient();

    try {
      await counters.increment(key, 60_000);

      await prisma.$executeRaw`
        UPDATE "AuthCounter" SET "count" = 5, "validUntil" = now() - interval '2 minutes'
        WHERE "key" = ${key}`;

      let cleanup: Promise<unknown> = Promise.resolve();

      await prisma.$transaction(async (tx) => {
        // The increment restarts the ended window in place and holds the row lock.
        const restarted = await new PrismaCounterStore({ client: tx }).increment(key, 60_000);

        expect(restarted.count).toBe(1);

        // The cleanup, on another connection, picked the row while it was
        // still expired and now waits for this transaction's lock.
        cleanup = deleteExpiredAuthRows(sweeper, { tables: ['counters'] });
        cleanup.catch(() => undefined);
        await waitForLockWaiter(observer, sweeperName, 'DELETE FROM "AuthCounter"');
      });

      await cleanup;

      const left = await prisma.$queryRaw<{ count: number; live: boolean }[]>`
        SELECT "count", "validUntil" > now() AS "live" FROM "AuthCounter" WHERE "key" = ${key}`;

      expect(left).toEqual([{ count: 1, live: true }]);
      expect((await counters.get(key))?.count).toBe(1);
    } finally {
      await sweeper.$disconnect();
      await observer.$disconnect();
    }
  });

  it('keeps an expired row for the grace by default', async () => {
    const s = sampleSession();

    await store.create(s, 60_000);

    const kept = await prisma.$transaction(async (tx) => {
      await tx.$executeRaw`
        UPDATE "AuthSession" SET "validUntil" = now() - interval '59999 milliseconds'
        WHERE "id" = ${s.id}`;

      await deleteExpiredAuthRows(tx, { tables: ['sessions'] });

      return tx.$queryRaw<{ id: string }[]>`SELECT "id" FROM "AuthSession" WHERE "id" = ${s.id}`;
    });

    expect(kept).toEqual([{ id: s.id }]);
  });
});
