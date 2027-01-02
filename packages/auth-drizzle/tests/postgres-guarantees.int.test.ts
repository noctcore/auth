// The attacks the Prisma adapter's Postgres stores are tested against (A116
// to A122 in ATTACKS.md), run against the Drizzle session and counter stores
// and cleanup: the same guarantees, over real connections on both drivers.
import { eq, sql } from 'drizzle-orm';
import { createServer } from 'node:net';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { adoptLegacySessions, createAuth, systemClock } from '@noctcore/auth';
import type { NormalizedEmail, SessionStore, StoredSession } from '@noctcore/auth';
import { memoryStores, plainHasher, uniqueId } from '@noctcore/auth/testing';
import {
  authCounters,
  authSessions,
  deleteExpiredAuthRows,
  DrizzleCounterStore,
  DrizzleSessionStore,
  type AuthDrizzleDatabase,
} from '../src';
import { databaseUrl, DRIVERS, nodePostgres, postgresJs, rowsOf } from './support/database';

function sampleSession(overrides: Partial<StoredSession> = {}): StoredSession {
  const now = systemClock.now();

  return {
    id: uniqueId('sid'),
    userId: uniqueId('user'),
    createdAt: now,
    authenticatedAt: now,
    lastActiveAt: now,
    expiresAt: now + 60_000,
    idleTimeoutMs: 30 * 60_000,
    epoch: 0,
    rememberMe: false,
    persistentCookie: false,
    ip: '203.0.113.7',
    userAgent: 'attack',
    attributes: {},
    ...overrides,
  };
}

/** Resolves once a connection named `name` waits on a row lock in a statement containing `statement`. */
async function waitForLockWaiter(observer: AuthDrizzleDatabase, name: string, statement: string) {
  for (let attempt = 0; attempt < 500; attempt++) {
    const [row] = await rowsOf<{ waiting: number }>(
      observer.execute(sql`
        SELECT count(*)::int AS "waiting" FROM pg_stat_activity
        WHERE application_name = ${name} AND wait_event_type = 'Lock'
          AND query ILIKE ${`%${statement}%`}`),
    );

    if ((row?.waiting ?? 0) > 0) return;

    await new Promise((resolve) => setTimeout(resolve, 5));
  }

  throw new Error(`no connection waited on a lock in: ${statement}`);
}

/** One call after another: a transaction holds one connection, which runs one statement at a time. */
async function inTurn<T, R>(items: readonly T[], fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = [];

  for (const item of items) results.push(await fn(item));

  return results;
}

async function closedPort(): Promise<number> {
  const server = createServer();

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  await new Promise((resolve) => server.close(resolve));

  return port;
}

describe.skipIf(!databaseUrl)('drizzle postgres stores against the A116 to A122 attacks', () => {
  for (const driver of DRIVERS) {
    describe(driver.name, () => {
      const pools = [driver.open(), driver.open(), driver.open()];

      afterAll(async () => {
        await Promise.all(pools.map((p) => p.close()));
      });

      const stores: SessionStore[] = pools.map((p) => new DrizzleSessionStore({ db: p.db }));
      const [logins, revokes] = stores as [SessionStore, SessionStore];

      it('A116: never leaves a session on an old epoch that a racing revoke-all walk missed', async () => {
        const revokeAll = async (userId: string) => {
          const epoch = await revokes.bumpEpoch(userId);
          const stale = (await revokes.listByUser(userId)).filter((s) => s.epoch < epoch);

          await revokes.delete(
            userId,
            stale.map((s) => s.id),
          );
        };

        for (let i = 0; i < 40; i++) {
          const userId = uniqueId('user');

          if (i % 2 === 1) await logins.create(sampleSession({ userId }), 60_000);

          const epoch = await logins.getEpoch(userId);

          const write = () =>
            logins.create(sampleSession({ userId, epoch }), 60_000, { maxPerUser: 10 });

          await Promise.all(
            i % 4 < 2 ? [write(), revokeAll(userId)] : [revokeAll(userId), write()],
          );

          const current = await revokes.getEpoch(userId);

          expect(current, `round ${i}`).toBe(epoch + 1);

          expect(
            (await revokes.listByUser(userId)).filter((s) => s.epoch !== current),
            `round ${i}`,
          ).toEqual([]);
        }
      });

      it('A117: leaves exactly the cap after a burst on three pools, plain and behind adoptLegacySessions', async () => {
        const wrapped = stores.map((store) =>
          adoptLegacySessions(store, { take: () => Promise.resolve(null), maxTtl: '30d' }),
        );

        for (const set of [stores, wrapped]) {
          for (let round = 0; round < 3; round++) {
            const userId = uniqueId('user');
            const base = Date.now();

            const burst = Array.from({ length: 30 }, (_, i) =>
              sampleSession({ userId, createdAt: base + i, lastActiveAt: base + i }),
            );

            const results = await Promise.all(
              burst.map((s, i) =>
                (set[i % set.length] as SessionStore).create(s, 60_000, { maxPerUser: 10 }),
              ),
            );

            const live = (await logins.listByUser(userId)).map((s) => s.id);
            const reported = results.flatMap((r) => r?.evicted ?? []);
            const gone = burst.map((s) => s.id).filter((id) => !live.includes(id));

            expect(live).toHaveLength(10);
            expect(new Set(reported).size).toBe(reported.length);
            expect([...reported].sort()).toEqual([...gone].sort());
            burst.forEach((s, i) => expect(results[i]?.evicted ?? []).not.toContain(s.id));
          }
        }
      });

      it('A119: a touch racing a delete on another pool never leaves the session alive', async () => {
        for (let i = 0; i < 40; i++) {
          const session = sampleSession();

          await logins.create(session, 60_000);

          const remove = () => logins.delete(session.userId, [session.id]);
          const touch = () => revokes.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 });

          await Promise.all(i % 2 === 0 ? [remove(), touch()] : [touch(), remove()]);
          expect(await revokes.get(session.id), `round ${i}`).toBeNull();
        }
      });

      it('A120: gives each hit of a parallel burst on three pools its own count, under one end', async () => {
        const counters = pools.map((p) => new DrizzleCounterStore({ db: p.db }));
        const key = uniqueId('counter');

        const windows = await Promise.all(
          Array.from({ length: 60 }, (_, i) =>
            (counters[i % counters.length] as DrizzleCounterStore).increment(key, 60_000),
          ),
        );

        expect(windows.map((w) => w.count).sort((a, b) => a - b)).toEqual(
          Array.from({ length: 60 }, (_, i) => i + 1),
        );

        const ends = await (pools[0]?.db as AuthDrizzleDatabase)
          .selectDistinct({ end: authCounters.validUntil })
          .from(authCounters)
          .where(eq(authCounters.key, key));

        expect(ends).toHaveLength(1);
      });
    });
  }

  const main = nodePostgres();
  const other = postgresJs();

  afterAll(async () => {
    await Promise.all([main.close(), other.close()]);
  });

  const store = new DrizzleSessionStore({ db: main.db });
  const second = new DrizzleSessionStore({ db: other.db });
  const counters = new DrizzleCounterStore({ db: main.db });

  describe('A118: touching an expired session', () => {
    it('refuses the touch of a row past its end that the cleanup has not deleted, changing nothing', async () => {
      const session = sampleSession();

      await store.create(session, 60_000);

      await main.db
        .update(authSessions)
        .set({ validUntil: sql`now() - interval '1 millisecond'` })
        .where(eq(authSessions.id, session.id));

      const row = () => main.db.select().from(authSessions).where(eq(authSessions.id, session.id));
      const before = await row();

      expect(await store.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 })).toBe(false);
      expect(await store.get(session.id)).toBeNull();
      expect(await store.listByUser(session.userId)).toEqual([]);
      expect(await row()).toEqual(before);
    });

    it('refuses the touch of a row exactly at its end', async () => {
      const session = sampleSession();

      await store.create(session, 60_000);

      // Inside one transaction now() stands still: the row sits exactly on the boundary.
      const seen = await main.db.transaction(async (tx) => {
        await tx
          .update(authSessions)
          .set({ validUntil: sql`now()` })
          .where(eq(authSessions.id, session.id));

        const frozen = new DrizzleSessionStore({ db: tx });

        return {
          touch: await frozen.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 }),
          get: await frozen.get(session.id),
        };
      });

      expect(seen).toEqual({ touch: false, get: null });
    });

    it('refuses a touch that lands after the session expired at its TTL', async () => {
      const session = sampleSession();

      await store.create(session, 300);
      await new Promise((resolve) => setTimeout(resolve, 600));
      expect(await store.touch({ ...session, lastActiveAt: Date.now() })).toBe(false);
      expect(await store.get(session.id)).toBeNull();
    });
  });

  describe('A119: touching a revoked session', () => {
    it('never recreates a session deleted by a sign-out', async () => {
      const session = sampleSession();

      await store.create(session, 60_000);
      expect(await store.delete(session.userId, [session.id])).toEqual([session.id]);

      expect(await second.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 })).toBe(
        false,
      );

      expect(await store.get(session.id)).toBeNull();
    });

    it('refuses the touch of a session a revoke-all voided before its walk deleted it', async () => {
      const session = sampleSession();

      await store.create(session, 60_000);
      await second.bumpEpoch(session.userId);
      expect(await store.touch({ ...session, lastActiveAt: session.lastActiveAt + 1 })).toBe(false);
      expect(await store.get(session.id)).toEqual(session);
    });
  });

  describe('A120: a counter without an expiry', () => {
    it('cannot hold a counter row without an end', async () => {
      await expect(
        main.db.execute(sql`INSERT INTO ${authCounters} (key, count) VALUES (${uniqueId('c')}, 1)`),
      ).rejects.toThrow();

      await counters.increment(uniqueId('counter'), 60_000);
      await counters.set(uniqueId('counter'), 3, 60_000);

      const [row] = await rowsOf<{ missing: number }>(
        main.db.execute(
          sql`SELECT count(*)::int AS "missing" FROM ${authCounters} WHERE valid_until IS NULL`,
        ),
      );

      expect(row?.missing).toBe(0);
    });

    it('reads a counter past its end as missing, refunds nothing into it, and starts a new window', async () => {
      const key = uniqueId('counter');

      for (let i = 0; i < 5; i++) await counters.increment(key, 60_000);

      await main.db
        .update(authCounters)
        .set({ validUntil: sql`now() - interval '1 millisecond'` })
        .where(eq(authCounters.key, key));

      expect(await counters.get(key)).toBeNull();
      await counters.decrement(key);
      expect(await counters.get(key)).toBeNull();

      const fresh = await counters.increment(key, 60_000);

      expect(fresh.count).toBe(1);
      expect(fresh.resetAt - Date.now()).toBeGreaterThan(50_000);
    });
  });

  describe('A121: cleanup at the expiry boundary', () => {
    const offsets = [-1, 0, 1] as const;

    it('deletes exactly the sessions and counters the readers no longer see, at one frozen instant', async () => {
      const userId = uniqueId('user');
      const rows = offsets.map(() => sampleSession({ userId }));
      const keys = offsets.map(() => uniqueId('counter'));

      for (const s of rows) await store.create(s, 60_000);

      for (const key of keys) await counters.increment(key, 60_000);

      const seen = await main.db.transaction(async (tx) => {
        for (const [i, s] of rows.entries())
          await tx
            .update(authSessions)
            .set({ validUntil: sql`now() + ${offsets[i]}::float8 * interval '1 millisecond'` })
            .where(eq(authSessions.id, s.id));

        for (const [i, key] of keys.entries())
          await tx
            .update(authCounters)
            .set({ validUntil: sql`now() + ${offsets[i]}::float8 * interval '1 millisecond'` })
            .where(eq(authCounters.key, key));

        const frozen = new DrizzleSessionStore({ db: tx });
        const frozenCounters = new DrizzleCounterStore({ db: tx });
        const live = await inTurn(rows, async (s) => (await frozen.get(s.id)) !== null);

        const liveCounters = await inTurn(
          keys,
          async (k) => (await frozenCounters.get(k)) !== null,
        );

        await deleteExpiredAuthRows(tx, { graceMs: 0 });

        const left = await tx
          .select({ id: authSessions.id })
          .from(authSessions)
          .where(eq(authSessions.userId, userId));

        const leftCounters = await inTurn(
          keys,
          async (k) => (await frozenCounters.get(k)) !== null,
        );

        return { live, liveCounters, left: left.map((r) => r.id), leftCounters };
      });

      expect(seen.live).toEqual([false, false, true]);
      expect(seen.liveCounters).toEqual([false, false, true]);
      expect(seen.left).toEqual([rows[2]?.id]);
      expect(seen.leftCounters).toEqual([false, false, true]);
    });

    it('keeps a counter an increment restarts while the cleanup waits for its row', async () => {
      const key = uniqueId('counter');
      const sweeperName = uniqueId('a121-cleanup');
      const sweeper = nodePostgres({ applicationName: sweeperName });

      try {
        await counters.increment(key, 60_000);

        await main.db
          .update(authCounters)
          .set({ count: 5, validUntil: sql`now() - interval '2 minutes'` })
          .where(eq(authCounters.key, key));

        let cleanup: Promise<unknown> = Promise.resolve();

        await main.db.transaction(async (tx) => {
          const restarted = await new DrizzleCounterStore({ db: tx }).increment(key, 60_000);

          expect(restarted.count).toBe(1);

          cleanup = deleteExpiredAuthRows(sweeper.db, { tables: ['counters'] });
          cleanup.catch(() => undefined);
          await waitForLockWaiter(other.db, sweeperName, 'delete from "auth_counter"');
        });

        await cleanup;
        expect((await counters.get(key))?.count).toBe(1);
      } finally {
        await sweeper.close();
      }
    });

    it('keeps an expired row for the grace by default', async () => {
      const s = sampleSession();

      await store.create(s, 60_000);

      const kept = await main.db.transaction(async (tx) => {
        await tx
          .update(authSessions)
          .set({ validUntil: sql`now() - interval '59999 milliseconds'` })
          .where(eq(authSessions.id, s.id));

        await deleteExpiredAuthRows(tx, { tables: ['sessions'] });

        return tx
          .select({ id: authSessions.id })
          .from(authSessions)
          .where(eq(authSessions.id, s.id));
      });

      expect(kept).toEqual([{ id: s.id }]);
    });
  });

  describe('A122: guessing while the counter database is down', async () => {
    const port = await closedPort();

    const down = [
      nodePostgres({ url: `postgresql://auth:auth@127.0.0.1:${port}/auth` }),
      postgresJs({ url: `postgresql://auth:auth@127.0.0.1:${port}/auth` }),
    ];

    afterAll(async () => {
      await Promise.all(down.map((d) => d.close()));
    });

    it('rejects every counter call on both drivers instead of answering under the limit', async () => {
      for (const { db } of down) {
        const unreachable = new DrizzleCounterStore({ db });

        await expect(unreachable.increment('k', 60_000)).rejects.toThrow();
        await expect(unreachable.get('k')).rejects.toThrow();
        await expect(unreachable.set('k', 1, 60_000)).rejects.toThrow();
        await expect(unreachable.decrement('k')).rejects.toThrow();
        await expect(unreachable.reset('k')).rejects.toThrow();
      }
    });

    it('fails the login closed: no password check, no session', async () => {
      const stores = memoryStores();
      const hasher = plainHasher();

      const base = {
        password: { hasher },
        mailer: { send: async () => undefined },
        secret: 'postgres-outage-secret-at-least-32-bytes-long',
        urls: { resetPassword: (t: string) => t },
      };

      const email = 'victim@example.com' as NormalizedEmail;
      const password = 'correct horse battery staple';
      const healthy = createAuth({ allowTestHelpers: true, ...base, stores });

      expect((await healthy.register({ email, password, meta: { ip: '203.0.113.7' } })).ok).toBe(
        true,
      );

      const counterStore = new DrizzleCounterStore({
        db: (down[0] as { db: AuthDrizzleDatabase }).db,
      });

      const outage = createAuth({
        allowTestHelpers: true,
        ...base,
        stores: { ...stores, counters: counterStore },
      });

      const verify = vi.spyOn(hasher, 'verify');

      for (const guess of ['wrong-1', 'wrong-2', password])
        await expect(
          outage.login({ email, password: guess, meta: { ip: '198.51.100.9' } }),
        ).rejects.toThrow();

      expect(verify).not.toHaveBeenCalled();

      const user = await stores.users.findCredentialByEmail(email);

      expect(await stores.sessions.listByUser(user?.id ?? '')).toEqual([]);
    });
  });
});
