// A119: bringing a revoked session back through a touch on the Postgres
// session store.
//
// A request that read the session just before the owner signed it out (or
// signed out everywhere) still writes its activity afterwards. A touch that
// recreated a deleted row, or rewrote a row a revoke-all had already voided
// but not yet deleted, would hand the attacker's cookie a live session again.
//
// Stopped by: auth-prisma src/session-store.ts (`touch` is an UPDATE, never
//   an insert, so a deleted row stays deleted; it also requires the row's
//   epoch to be the user's current epoch, so a revoke-all that committed
//   first makes its sessions untouchable before its walk deletes them;
//   `delete` is one statement, so of a delete and a touch on two connections
//   the delete always wins).
// Learn: Revocation races and the epoch fence (/auth/learn/revocation-races/)
import { afterAll, describe, expect, it } from 'vitest';
import { PrismaSessionStore } from '../../src';
import { databaseUrl, postgresClient, sampleSession } from './support';

describe.skipIf(!databaseUrl)('A119 touching a revoked session on postgres', () => {
  const prisma = postgresClient();
  const other = postgresClient();

  afterAll(async () => {
    await Promise.all([prisma.$disconnect(), other.$disconnect()]);
  });

  const store = new PrismaSessionStore({ client: prisma });
  const second = new PrismaSessionStore({ client: other });

  it('never recreates a session deleted by a sign-out', async () => {
    const session = sampleSession();

    await store.create(session, 60_000);
    expect(await store.delete(session.userId, [session.id])).toEqual([session.id]);
    expect(await second.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 })).toBe(false);
    expect(await store.get(session.id)).toBeNull();
  });

  it('refuses the touch of a session a revoke-all voided before its walk deleted it', async () => {
    const session = sampleSession();

    await store.create(session, 60_000);
    await second.bumpEpoch(session.userId);

    expect(await store.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 })).toBe(false);

    // The row is unchanged (and the session manager refuses it on its epoch).
    expect(await store.get(session.id)).toEqual(session);
  });

  it('a touch racing a delete on another connection never leaves the session alive', async () => {
    for (let i = 0; i < 60; i++) {
      const session = sampleSession();

      await store.create(session, 60_000);

      const remove = () => store.delete(session.userId, [session.id]);
      const touch = () => second.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 });

      await Promise.all(i % 2 === 0 ? [remove(), touch()] : [touch(), remove()]);
      expect(await second.get(session.id), `round ${i}`).toBeNull();
    }
  });
});
