// A116: keeping a session alive through a login that races a revoke-all on
// the Postgres session store.
//
// The attacker signs in with a stolen password at the moment the owner
// changes it (which revokes every session). The login read the old epoch
// before the revoke-all committed; if its session row is written after the
// revoke-all's walk, the walk never sees it, and a store that writes it
// anyway leaves a row on a dead epoch waiting for a read that trusts the
// row. On Postgres the two run on different connections, truly at once.
//
// Stopped by: auth-prisma src/session-store.ts (`create` locks the user's
//   epoch row FOR UPDATE and writes the session only when it carries that
//   epoch; `bumpEpoch` updates the same row, so the two serialize and a login
//   that lost the race writes nothing).
// Learn: Revocation races and the epoch fence (/auth/learn/revocation-races/)
import { afterAll, describe, expect, it } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import { PrismaSessionStore } from '../../src';
import { databaseUrl, postgresClient, sampleSession } from './support';

describe.skipIf(!databaseUrl)('A116 a login racing revoke-all on postgres', () => {
  const login = postgresClient();
  const revoke = postgresClient();

  afterAll(async () => {
    await Promise.all([login.$disconnect(), revoke.$disconnect()]);
  });

  const logins = new PrismaSessionStore({ client: login });
  const revokes = new PrismaSessionStore({ client: revoke });

  /** Revoke-all as the session manager runs it: bump, then delete what is on an older epoch. */
  async function revokeAll(userId: string): Promise<void> {
    const epoch = await revokes.bumpEpoch(userId);
    const stale = (await revokes.listByUser(userId)).filter((s) => s.epoch < epoch);

    await revokes.delete(
      userId,
      stale.map((s) => s.id),
    );
  }

  it('never leaves a session on an old epoch that the revoke-all walk missed', async () => {
    for (let i = 0; i < 60; i++) {
      const userId = uniqueId('user');

      // A user who signed in before (so the epoch row exists) on odd rounds.
      if (i % 2 === 1) await logins.create(sampleSession({ userId }), 60_000);

      // The login read the epoch before the credential, as the flows do.
      const epoch = await logins.getEpoch(userId);
      const session = sampleSession({ userId, epoch });
      const write = () => logins.create(session, 60_000, { maxPerUser: 10 });

      await Promise.all(i % 4 < 2 ? [write(), revokeAll(userId)] : [revokeAll(userId), write()]);

      const current = await revokes.getEpoch(userId);
      const left = await revokes.listByUser(userId);

      expect(current, `round ${i}`).toBe(epoch + 1);

      expect(
        left.filter((s) => s.epoch !== current).map((s) => s.id),
        `round ${i}`,
      ).toEqual([]);
    }
  });
});
