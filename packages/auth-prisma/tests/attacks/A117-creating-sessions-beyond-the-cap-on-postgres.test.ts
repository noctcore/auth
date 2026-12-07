// A117: holding more sessions than the per-user cap on the Postgres session
// store, by signing in many times at once.
//
// The cap (`session.maxPerUser`, 10 by default) bounds how many devices hold
// a live session, and each eviction is reported so the owner can see it. An
// attacker with the password fires a burst of logins over many connections:
// if each write counts the user's sessions before the others commit, they
// all see room, and the user ends with more than the cap; if two evict the
// same session, the eviction is reported twice or a live one is lost
// unreported.
//
// Stopped by: auth-prisma src/session-store.ts (`create` holds the user's
//   epoch row lock while it writes and evicts, so creates of one user run one
//   after another; under READ COMMITTED each counts the sessions every earlier
//   create committed, deletes the oldest beyond the cap, never its own, and
//   returns what it deleted); auth src/session/legacy-sessions.ts (the
//   `adoptLegacySessions` wrapper passes the cap and the answer through, so a
//   wrapped store still caps in its write).
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { afterAll, describe, expect, it } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import { adoptLegacySessions, type SessionStore } from '@noctcore/auth';
import { PrismaSessionStore } from '../../src';
import { databaseUrl, postgresClient, sampleSession } from './support';

describe.skipIf(!databaseUrl)('A117 creating sessions beyond the cap on postgres', () => {
  const clients = [postgresClient(), postgresClient(), postgresClient()];

  afterAll(async () => {
    await Promise.all(clients.map((c) => c.$disconnect()));
  });

  const plain: SessionStore[] = clients.map((client) => new PrismaSessionStore({ client }));

  // The same stores behind the legacy-session wrapper, as during a migration.
  const wrapped = plain.map((store) =>
    adoptLegacySessions(store, { take: () => Promise.resolve(null), maxTtl: '30d' }),
  );

  async function burstAtTheCap(stores: readonly SessionStore[]): Promise<void> {
    const store = (i: number) => stores[i % stores.length] as SessionStore;

    for (let round = 0; round < 5; round++) {
      const userId = uniqueId('user');
      const base = Date.now();

      const burst = Array.from({ length: 30 }, (_, i) =>
        sampleSession({ userId, createdAt: base + i, lastActiveAt: base + i }),
      );

      const results = await Promise.all(
        burst.map((s, i) => store(i).create(s, 60_000, { maxPerUser: 10 })),
      );

      const live = (await store(0).listByUser(userId)).map((s) => s.id);
      const reported = results.flatMap((r) => r?.evicted ?? []);
      const gone = burst.map((s) => s.id).filter((id) => !live.includes(id));

      expect(live, `round ${round}`).toHaveLength(10);

      expect(new Set(reported).size, `round ${round}: an eviction reported twice`).toBe(
        reported.length,
      );

      expect([...reported].sort(), `round ${round}`).toEqual([...gone].sort());

      // No create evicted the session it wrote.
      burst.forEach((s, i) => expect(results[i]?.evicted ?? []).not.toContain(s.id));
    }
  }

  it('leaves exactly the cap after a burst, and reports every eviction once', async () => {
    await burstAtTheCap(plain);
  });

  it('still caps in the write behind the adoptLegacySessions wrapper', async () => {
    await burstAtTheCap(wrapped);
  });
});
