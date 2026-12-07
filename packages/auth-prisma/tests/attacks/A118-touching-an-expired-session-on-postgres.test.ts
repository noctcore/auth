// A118: bringing an expired session back to life through a touch on the
// Postgres session store.
//
// Expired rows stay on disk until the app's cleanup runs. An attacker with
// an old cookie keeps presenting it: if the touch that records activity were
// an upsert, or matched the row by id alone, it would rewrite the expired row
// and, through a store that also moved its end, hand the session a new life.
//
// Stopped by: auth-prisma src/session-store.ts (`touch` is an UPDATE guarded
//   by `validUntil > now()` on the database clock and checked by its row
//   count; it never writes `validUntil`; `get` and `listByUser` read a row
//   past its end as missing whether or not the cleanup has deleted it).
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { afterAll, describe, expect, it } from 'vitest';
import { PrismaSessionStore } from '../../src';
import { databaseUrl, inTransaction, postgresClient, sampleSession } from './support';

describe.skipIf(!databaseUrl)('A118 touching an expired session on postgres', () => {
  const prisma = postgresClient();

  afterAll(async () => {
    await prisma.$disconnect();
  });

  const store = new PrismaSessionStore({ client: prisma });

  it('refuses the touch of a row past its end that the cleanup has not deleted yet', async () => {
    const session = sampleSession();

    await store.create(session, 60_000);

    await prisma.$executeRaw`
      UPDATE "AuthSession" SET "validUntil" = now() - interval '1 millisecond'
      WHERE "id" = ${session.id}`;

    const before = await prisma.authSession.findUniqueOrThrow({ where: { id: session.id } });

    expect(await store.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 })).toBe(false);
    expect(await store.get(session.id)).toBeNull();
    expect(await store.listByUser(session.userId)).toEqual([]);

    // The row is still there, unchanged: nothing moved its end or its activity.
    expect(await prisma.authSession.findUniqueOrThrow({ where: { id: session.id } })).toEqual(
      before,
    );
  });

  it('refuses the touch of a row exactly at its end', async () => {
    const session = sampleSession();

    await store.create(session, 60_000);

    // Inside one transaction now() stands still, so the row sits exactly on the boundary.
    const touched = await prisma.$transaction(async (tx) => {
      await tx.$executeRaw`UPDATE "AuthSession" SET "validUntil" = now() WHERE "id" = ${session.id}`;

      const frozen = new PrismaSessionStore({ client: inTransaction(tx) });

      return {
        touch: await frozen.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 }),
        get: await frozen.get(session.id),
      };
    });

    expect(touched).toEqual({ touch: false, get: null });
  });

  it('refuses a touch that lands after the session expired at its TTL', async () => {
    const session = sampleSession();

    await store.create(session, 300);
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect(await store.touch({ ...session, lastActiveAt: Date.now() })).toBe(false);
    expect(await store.get(session.id)).toBeNull();
  });
});
