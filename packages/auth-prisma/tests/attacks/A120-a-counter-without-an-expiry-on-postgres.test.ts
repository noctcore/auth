// A120: a throttle counter that never expires, or never counts, on the
// Postgres counter store.
//
// A counter written without an end would lock its key for good (a victim
// locked out forever by a burst of wrong passwords); one whose end passed
// but whose row the cleanup has not deleted yet must not keep counting old
// failures into a new window; and an increment that reads, then writes, lets
// a parallel burst share one count and get more guesses than the limit.
//
// Stopped by: auth-prisma src/counter-store.ts (one INSERT ... ON CONFLICT DO
//   UPDATE arms `validUntil` with the first hit and restarts a window that
//   ended, in the same statement; every read checks `validUntil > now()`),
//   prisma/auth.prisma (`validUntil` is NOT NULL, so no row can lack an end).
// Learn: Brute force and lockout (/auth/learn/brute-force-and-lockout/)
import { afterAll, describe, expect, it } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import { PrismaCounterStore } from '../../src';
import { databaseUrl, postgresClient } from './support';

describe.skipIf(!databaseUrl)('A120 a counter without an expiry on postgres', () => {
  const prisma = postgresClient();
  const clients = [prisma, postgresClient(), postgresClient()];

  afterAll(async () => {
    await Promise.all(clients.map((c) => c.$disconnect()));
  });

  const stores = clients.map((client) => new PrismaCounterStore({ client }));
  const store = stores[0] as PrismaCounterStore;

  it('cannot hold a counter row without an end', async () => {
    await expect(
      prisma.$executeRaw`INSERT INTO "AuthCounter" ("key", "count") VALUES (${uniqueId('c')}, 1)`,
    ).rejects.toThrow(/null|validUntil/iu);

    const key = uniqueId('counter');

    await store.increment(key, 60_000);
    await store.set(uniqueId('counter'), 3, 60_000);

    const [ends] = await prisma.$queryRaw<{ missing: number }[]>`
      SELECT count(*)::int AS "missing" FROM "AuthCounter" WHERE "validUntil" IS NULL`;

    expect(ends?.missing).toBe(0);
  });

  it('reads a counter past its end as missing, and starts a new window, before the cleanup runs', async () => {
    const key = uniqueId('counter');

    for (let i = 0; i < 5; i++) await store.increment(key, 60_000);

    await prisma.$executeRaw`
      UPDATE "AuthCounter" SET "validUntil" = now() - interval '1 millisecond' WHERE "key" = ${key}`;

    expect(await store.get(key)).toBeNull();

    // A refund on the ended window does nothing: it cannot revive it.
    await store.decrement(key);
    expect(await store.get(key)).toBeNull();

    const fresh = await store.increment(key, 60_000);

    expect(fresh.count).toBe(1);
    expect(fresh.resetAt - Date.now()).toBeGreaterThan(50_000);
  });

  it('gives each hit of a parallel burst on many connections its own count, under one end', async () => {
    const key = uniqueId('counter');

    const windows = await Promise.all(
      Array.from({ length: 60 }, (_, i) =>
        (stores[i % stores.length] as PrismaCounterStore).increment(key, 60_000),
      ),
    );

    expect(windows.map((w) => w.count).sort((a, b) => a - b)).toEqual(
      Array.from({ length: 60 }, (_, i) => i + 1),
    );

    const [row] = await prisma.$queryRaw<{ ends: number }[]>`
      SELECT count(DISTINCT "validUntil")::int AS "ends" FROM "AuthCounter" WHERE "key" = ${key}`;

    expect(row?.ends).toBe(1);
  });
});
