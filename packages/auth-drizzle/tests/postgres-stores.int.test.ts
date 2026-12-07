// The Postgres session and counter stores, beyond the conformance suite: the
// isolation level, the store-side cap and epoch fence, the one clock, what
// each driver stores, and the cleanup.
import { eq, inArray, sql } from 'drizzle-orm';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import {
  adoptLegacySessions,
  AuthConfigError,
  cryptoRandom,
  SessionManager,
  silentLogger,
  systemClock,
  type SessionStore,
  type StoredSession,
} from '@noctcore/auth';
import {
  authCounters,
  authSessions,
  deleteExpiredAuthRows,
  DrizzleCounterStore,
  DrizzleSessionStore,
  type AuthDrizzleDatabase,
} from '../src';
import { databaseUrl, DRIVERS, nodePostgres, rowsOf } from './support/database';

function session(overrides: Partial<StoredSession> = {}): StoredSession {
  const now = Date.now();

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
    userAgent: 'postgres',
    attributes: { role: 'member' },
    ...overrides,
  };
}

/** Sets a row's end relative to the database clock. */
async function endIn(db: AuthDrizzleDatabase, id: string, offset: string): Promise<void> {
  await db
    .update(authSessions)
    .set({ validUntil: sql`now() + ${offset}::interval` })
    .where(eq(authSessions.id, id));
}

describe.skipIf(!databaseUrl)('postgres session and counter stores', () => {
  for (const driver of DRIVERS) {
    describe(`what ${driver.name} stores`, () => {
      const open = driver.open();

      afterAll(async () => {
        await open.close();
      });

      const sessions = new DrizzleSessionStore({ db: open.db });

      it('gives up on a create stuck behind the epoch row lock after its lock timeout, and the limits end with it', async () => {
        const holder = driver.open();

        const bounded = new DrizzleSessionStore({
          db: open.db,
          transaction: { lockTimeoutMs: 200, statementTimeoutMs: 1_000 },
        });

        const s = session();

        // The epoch row exists and another connection holds its lock.
        await bounded.create(session({ userId: s.userId }), 60_000);

        let started = 0;

        const outcome = await holder.db.transaction(async (tx) => {
          await tx.execute(
            sql`SELECT 1 FROM auth_session_epoch WHERE user_id = ${s.userId} FOR UPDATE`,
          );

          started = performance.now();

          return bounded.create(s, 60_000).then(
            () => 'created',
            (error: unknown) => (error as { code?: string }).code,
          );
        });

        await holder.close();

        // Two waits of 200 ms: the first timed out and the create was tried once more.
        expect(outcome).toBe('55P03');
        expect(performance.now() - started).toBeGreaterThanOrEqual(390);
        expect(performance.now() - started).toBeLessThan(3_000);
        expect(await bounded.get(s.id)).toBeNull();

        // SET LOCAL: the pooled connection keeps no limit after the transaction.
        const [after] = await rowsOf<{ lock: string }>(
          open.db.execute(sql`SELECT current_setting('lock_timeout') AS "lock"`),
        );

        expect(after?.lock).toBe('0');
      });

      it('tries a create once more when its lock wait times out, and it succeeds once the lock is free', async () => {
        const holder = driver.open();

        // Its own pool, so the spy counts this store's transactions only.
        const own = driver.open();
        const transaction = own.db.transaction.bind(own.db);

        let retrying = () => {};

        let released = () => {};

        const retried = new Promise<void>((resolve) => (retrying = resolve));
        const free = new Promise<void>((resolve) => (released = resolve));

        // The second attempt starts only once the holder has committed: no
        // timing window, however slow the runner.
        const attempts = vi.spyOn(own.db, 'transaction').mockImplementation((async (
          ...args: Parameters<typeof transaction>
        ) => {
          if (attempts.mock.calls.length === 2) {
            retrying();
            await free;
          }

          return transaction(...args);
        }) as typeof transaction);

        const bounded = new DrizzleSessionStore({
          db: own.db,
          transaction: { lockTimeoutMs: 500, statementTimeoutMs: 10_000 },
        });

        const s = session();

        await bounded.create(session({ userId: s.userId }), 60_000);
        attempts.mockClear();

        const created = await holder.db.transaction(async (tx) => {
          await tx.execute(
            sql`SELECT 1 FROM auth_session_epoch WHERE user_id = ${s.userId} FOR UPDATE`,
          );

          const pending = bounded.create(s, 60_000);

          // Held until the first wait timed out and the create tried again.
          await retried;

          return { pending };
        });

        // Committed: the lock is free, and the second attempt may start.
        released();

        expect((await created.pending).fenced).not.toBe(true);
        expect(attempts).toHaveBeenCalledTimes(2);
        await holder.close();

        expect((await bounded.get(s.id))?.id).toBe(s.id);
        await own.close();
      });

      it('rethrows a create the database refuses for another reason, without trying again', async () => {
        // No tables on this search_path: the create is refused with 42P01.
        const elsewhere = driver.open({ settings: { search_path: 'auth_drizzle_no_tables' } });
        const attempts = vi.spyOn(elsewhere.db, 'transaction');
        const store = new DrizzleSessionStore({ db: elsewhere.db });

        await expect(store.create(session(), 60_000)).rejects.toMatchObject({ code: '42P01' });
        expect(attempts).toHaveBeenCalledTimes(1);
        await elsewhere.close();
      });

      it('takes a burst of creates for one user queued behind its epoch row for 2.5 s, on the default limits', async () => {
        // Sixty creates queue for ten pooled connections: the test's own
        // two-second wait for a free connection is not what is measured here.
        const burst = driver.open({ poolWaitMs: 30_000 });
        const holder = driver.open();
        const store = new DrizzleSessionStore({ db: burst.db });
        const userId = uniqueId('user');

        await store.create(session({ userId }), 60_000);

        // Another transaction holds the user's epoch row for longer than the
        // old 2000 ms lock timeout, as a stalled create in a burst does.
        const results = await holder.db.transaction(async (tx) => {
          await tx.execute(
            sql`SELECT 1 FROM auth_session_epoch WHERE user_id = ${userId} FOR UPDATE`,
          );

          const pending = Promise.allSettled(
            Array.from({ length: 60 }, () =>
              store.create(session({ userId }), 60_000, { maxPerUser: 5 }),
            ),
          );

          await new Promise((resolve) => setTimeout(resolve, 2_500));

          return { pending };
        });

        const settled = await results.pending;

        expect(settled.filter((r) => r.status === 'rejected')).toEqual([]);
        expect(await store.listByUser(userId)).toHaveLength(5);
        await holder.close();
        await burst.close();
      });

      /** The lock and statement timeouts in force, as PostgreSQL prints them. */
      const limitsIn = async (db: AuthDrizzleDatabase) =>
        (
          await rowsOf<{ lock: string; statement: string }>(
            db.execute(
              sql`SELECT current_setting('lock_timeout') AS "lock", current_setting('statement_timeout') AS "statement"`,
            ),
          )
        )[0];

      it("puts the app transaction's limits back after a create in its savepoint", async () => {
        const after = await open.db.transaction(async (tx) => {
          await tx.execute(sql`SET LOCAL lock_timeout = '10s'`);

          const inner = new DrizzleSessionStore({ db: tx });

          await inner.create(session(), 60_000);

          return limitsIn(tx);
        });

        expect(after).toEqual({ lock: '10s', statement: '0' });
      });

      it('keeps a stricter lock timeout already in force', async () => {
        const holder = driver.open();
        const s = session();

        await sessions.create(session({ userId: s.userId }), 60_000);

        let started = 0;

        const outcome = await holder.db.transaction(async (lock) => {
          await lock.execute(
            sql`SELECT 1 FROM auth_session_epoch WHERE user_id = ${s.userId} FOR UPDATE`,
          );

          return open.db
            .transaction(async (tx) => {
              // Stricter than the store's 5000 ms default: it stays.
              await tx.execute(sql`SET LOCAL lock_timeout = '200ms'`);
              started = performance.now();

              return new DrizzleSessionStore({ db: tx }).create(s, 60_000);
            })
            .then(
              () => 'created',
              (error: unknown) => (error as { code?: string }).code,
            );
        });

        await holder.close();

        expect(outcome).toBe('55P03');
        expect(performance.now() - started).toBeLessThan(1_500);
      });

      it('refuses a transaction limit that is not a positive integer', () => {
        for (const value of [0, -1, 1.5, Number.NaN])
          expect(
            () => new DrizzleSessionStore({ db: open.db, transaction: { lockTimeoutMs: value } }),
          ).toThrow(/transaction\.lockTimeoutMs must be a positive integer/u);

        expect(
          () => new DrizzleSessionStore({ db: open.db, transaction: { statementTimeoutMs: 0 } }),
        ).toThrow(/transaction\.statementTimeoutMs/u);
      });

      it('refuses a statement limit that is not above the lock limit, the default included', () => {
        for (const transaction of [
          { lockTimeoutMs: 1_000, statementTimeoutMs: 1_000 },
          { lockTimeoutMs: 2_000, statementTimeoutMs: 1_000 },
          { lockTimeoutMs: 10_000 },
          { statementTimeoutMs: 5_000 },
        ]) {
          const build = () => new DrizzleSessionStore({ db: open.db, transaction });

          expect(build).toThrow(AuthConfigError);

          expect(build).toThrow(
            new AuthConfigError(
              `DrizzleSessionStore: transaction.statementTimeoutMs (${transaction.statementTimeoutMs ?? '10000, default'}) must be greater than transaction.lockTimeoutMs (${transaction.lockTimeoutMs ?? '5000, default'})`,
            ),
          );
        }

        expect(
          () =>
            new DrizzleSessionStore({
              db: open.db,
              transaction: { lockTimeoutMs: 999, statementTimeoutMs: 1_000 },
            }),
        ).not.toThrow();
      });

      it('deletes any number of ids in one statement, bound as one array parameter', async () => {
        const s = session();

        await sessions.create(s, 60_000);

        // More ids than PostgreSQL's 65 535 bind parameters: one parameter per
        // id could not even be sent.
        const ids = Array.from({ length: 70_000 }, (_, i) => `missing-${i}`);

        expect(await sessions.delete(s.userId, [...ids, s.id])).toEqual([s.id]);
        expect(await sessions.get(s.id)).toBeNull();
      });

      it('stores the exact numbers, attributes as a JSON object, and none at all', async () => {
        const odd = session({
          createdAt: 1_700_000_000_000.5,
          idleTimeoutMs: 40 * 24 * 3600_000,
          attributes: { nested: { list: [1, 'two', null] }, flag: true },
        });

        await sessions.create(odd, 60_000);
        expect(await sessions.get(odd.id)).toEqual(odd);

        const [stored] = await open.db
          .select({ kind: sql<string>`jsonb_typeof(${authSessions.attributes})` })
          .from(authSessions)
          .where(eq(authSessions.id, odd.id));

        // An object, not a JSON string holding one: the driver did not encode it twice.
        expect(stored?.kind).toBe('object');

        const bare = session({ attributes: undefined });

        await sessions.create(bare, 60_000);
        expect((await sessions.get(bare.id))?.attributes).toBeNull();
      });

      it('turns the remaining window into resetAt on the injected clock', async () => {
        const frozen = new DrizzleCounterStore({ db: open.db, clock: { now: () => 1_000 } });
        const key = uniqueId('counter');
        const first = await frozen.increment(key, 10_000);

        expect(first.count).toBe(1);
        expect(first.resetAt).toBeGreaterThan(1_000 + 9_000);
        expect(first.resetAt).toBeLessThanOrEqual(1_000 + 10_000);
        expect((await frozen.get(key))?.resetAt).toBeLessThanOrEqual(first.resetAt);
      });
    });
  }

  const main = nodePostgres();
  const strict = nodePostgres({ settings: { default_transaction_isolation: 'serializable' } });

  afterAll(async () => {
    await Promise.all([main.close(), strict.close()]);
  });

  const sessions = new DrizzleSessionStore({ db: main.db });
  const counters = new DrizzleCounterStore({ db: main.db });

  it('runs the create transaction at READ COMMITTED, whatever the database default', async () => {
    const seen: string[] = [];
    const real = strict.db;

    const spy = Object.create(real, {
      transaction: {
        value: ((fn, config) =>
          real.transaction(async (tx) => {
            const [row] = await rowsOf<{ level: string }>(
              tx.execute(sql`SELECT current_setting('transaction_isolation') AS "level"`),
            );

            seen.push(String(row?.level));

            return fn(tx);
          }, config)) satisfies AuthDrizzleDatabase['transaction'],
      },
    }) as AuthDrizzleDatabase;

    const [outside] = await rowsOf<{ level: string }>(
      real.execute(sql`SELECT current_setting('transaction_isolation') AS "level"`),
    );

    expect(outside?.level).toBe('serializable');

    const s = session();

    await new DrizzleSessionStore({ db: spy }).create(s, 60_000, { maxPerUser: 10 });
    expect(seen).toEqual(['read committed']);
    expect(await sessions.get(s.id)).toEqual(s);
  });

  it('declares no epoch TTL and no session limit: an epoch row is kept for good', () => {
    expect((sessions as SessionStore).epochTtlMs).toBeUndefined();
    expect((sessions as SessionStore).maxSessionTtlMs).toBeUndefined();
  });

  it('writes nothing for a session on an old epoch, or one ahead of the epoch, and says it fenced', async () => {
    const userId = uniqueId('user');

    await sessions.bumpEpoch(userId);

    for (const epoch of [0, 2]) {
      const stale = session({ userId, epoch });

      expect(await sessions.create(stale, 60_000, { maxPerUser: 10 })).toEqual({
        evicted: [],
        fenced: true,
      });

      expect(await sessions.get(stale.id)).toBeNull();
    }

    const current = session({ userId, epoch: 1 });

    await sessions.create(current, 60_000);
    expect(await sessions.get(current.id)).toEqual(current);
  });

  it('caps inside create: evicts the oldest live sessions, oldest first, never the new one', async () => {
    const userId = uniqueId('user');
    const base = Date.now();
    const made: StoredSession[] = [];

    for (let i = 0; i < 4; i++) {
      const s = session({ userId, createdAt: base + i, lastActiveAt: base + i });

      made.push(s);
      expect(await sessions.create(s, 60_000, { maxPerUser: 4 })).toEqual({ evicted: [] });
    }

    const newest = session({ userId, createdAt: base + 10, lastActiveAt: base + 10 });

    expect(await sessions.create(newest, 60_000, { maxPerUser: 2 })).toEqual({
      evicted: [made[0]?.id, made[1]?.id, made[2]?.id],
    });

    expect((await sessions.listByUser(userId)).map((s) => s.id)).toEqual([made[3]?.id, newest.id]);

    const uncapped = session({ userId, createdAt: base + 20, lastActiveAt: base + 20 });

    expect(await sessions.create(uncapped, 60_000, { maxPerUser: null })).toEqual({ evicted: [] });
    expect(await sessions.listByUser(userId)).toHaveLength(3);
  });

  it('reports evictions of sessions created in the same ms oldest first, then by id', async () => {
    const userId = uniqueId('user');
    const at = Date.now() - 100;
    const ids = ['sid_c', 'sid_a', 'sid_b'].map((p) => `${p}_${uniqueId('x')}`);

    for (const id of ids)
      await sessions.create(session({ id, userId, createdAt: at, lastActiveAt: at }), 60_000);

    const newest = session({ userId });

    expect(await sessions.create(newest, 60_000, { maxPerUser: 1 })).toEqual({
      evicted: [...ids].sort(),
    });
  });

  it('orders sessions created in the same ms by id, byte for byte', async () => {
    const userId = uniqueId('user');
    const at = Date.now();
    const ids = ['sid_b', 'sid_B', 'sid_a'].map((p) => `${p}_${uniqueId('x')}`);

    for (const id of ids) await sessions.create(session({ id, userId, createdAt: at }), 60_000);

    expect((await sessions.listByUser(userId)).map((s) => s.id)).toEqual([...ids].sort());
  });

  it('counts only live sessions against the cap: idle ones and sessions on an old epoch keep no slot', async () => {
    const userId = uniqueId('user');
    const now = Date.now();
    const revoked = session({ userId, createdAt: now - 20, lastActiveAt: now - 20 });

    await sessions.create(revoked, 60_000);
    await sessions.bumpEpoch(userId);

    const idle = session({
      userId,
      epoch: 1,
      createdAt: now - 10,
      lastActiveAt: now - 31 * 60_000,
    });

    const live = session({ userId, epoch: 1, createdAt: now - 5, lastActiveAt: now - 5 });

    await sessions.create(idle, 60_000);
    await sessions.create(live, 60_000);

    const fresh = session({ userId, epoch: 1, createdAt: now, lastActiveAt: now });

    expect(await sessions.create(fresh, 60_000, { maxPerUser: 2 })).toEqual({ evicted: [] });
    expect(await sessions.listByUser(userId)).toHaveLength(4);
  });

  it('gives no slot to a session past its expiresAt on the app clock, though its row is still live', async () => {
    const userId = uniqueId('user');
    const now = Date.now();

    const ended = session({
      userId,
      createdAt: now - 20,
      lastActiveAt: now - 20,
      expiresAt: now - 1,
    });

    const live = session({ userId, createdAt: now - 10, lastActiveAt: now - 10 });

    await sessions.create(ended, 60_000);
    await sessions.create(live, 60_000);

    const fresh = session({ userId, createdAt: now, lastActiveAt: now });

    expect(await sessions.create(fresh, 60_000, { maxPerUser: 2 })).toEqual({ evicted: [] });
    expect((await sessions.listByUser(userId)).map((s) => s.id)).toContain(live.id);
  });

  it('behind adoptLegacySessions, adopts nothing for a user who revoked every session since', async () => {
    const userId = uniqueId('user');
    const id = uniqueId('sid');
    const now = Date.now();

    const legacy = adoptLegacySessions(sessions, {
      maxTtl: '30d',
      take: (wanted) =>
        Promise.resolve(
          wanted === id
            ? {
                userId,
                createdAt: now - 1000,
                authenticatedAt: now - 1000,
                lastActiveAt: now - 1000,
                expiresAt: now + 60_000,
                idleTimeoutMs: 30 * 60_000,
                rememberMe: false,
              }
            : null,
        ),
    });

    await sessions.bumpEpoch(userId);

    expect(await legacy.get(id)).toBeNull();
    expect(await sessions.get(id)).toBeNull();
  });

  it('fences a sign-out whose delete fails: the token stops validating on this store', async () => {
    // Every call reaches the real store except the delete, which a store
    // outage or a row another table references would refuse.
    const refusing: SessionStore = {
      create: (s, ttl, options) => sessions.create(s, ttl, options),
      get: (id) => sessions.get(id),
      touch: (s) => sessions.touch(s),
      delete: async () => {
        throw new Error('delete refused');
      },
      listByUser: (userId) => sessions.listByUser(userId),
      getEpoch: (userId) => sessions.getEpoch(userId),
      bumpEpoch: (userId) => sessions.bumpEpoch(userId),
    };

    const manager = new SessionManager(refusing, {}, systemClock, cryptoRandom, silentLogger);
    const userId = uniqueId('user');

    const minted = await manager.mint({
      userId,
      attributes: {},
      rememberMe: false,
      persistentCookie: false,
      authenticatedAt: Date.now(),
      meta: { ip: '203.0.113.7' },
    });

    if (!minted.ok) throw new Error('mint failed');

    expect((await manager.endToken(minted.token))?.fenced).toBe(true);
    expect(await manager.validate(minted.token)).toEqual({ ok: false, reason: 'epoch' });
    // The row the delete refused is still stored, but on an old epoch: not touchable either.
    expect(await sessions.touch(minted.session)).toBe(false);
    expect(await sessions.delete(userId, [minted.session.id])).toEqual([minted.session.id]);
  });

  it('refuses a cap that is not a positive integer, writing nothing', async () => {
    for (const maxPerUser of [0, -1, 1.5]) {
      const s = session();

      await expect(sessions.create(s, 60_000, { maxPerUser })).rejects.toThrow(RangeError);
      expect(await sessions.get(s.id)).toBeNull();
    }
  });

  it('touch refuses a session of another user or epoch, and never changes those', async () => {
    const s = session();

    await sessions.create(s, 60_000);
    expect(await sessions.touch({ ...s, userId: uniqueId('user') })).toBe(false);
    expect(await sessions.touch({ ...s, epoch: 1 })).toBe(false);
    expect(await sessions.get(s.id)).toEqual(s);
  });

  it('delete removes only the sessions of the user it names, and reports no expired one', async () => {
    const s = session();

    await sessions.create(s, 60_000);
    expect(await sessions.delete(uniqueId('user'), [s.id])).toEqual([]);
    expect(await sessions.get(s.id)).toEqual(s);
    expect(await sessions.delete(s.userId, [])).toEqual([]);

    const ended = session();

    await sessions.create(ended, 60_000);
    await endIn(main.db, ended.id, '-1 second');
    expect(await sessions.delete(ended.userId, [ended.id, ended.id])).toEqual([]);
  });

  it('lives on the database clock: the app times far off change nothing', async () => {
    const s = session({ expiresAt: 0, createdAt: 0, lastActiveAt: 0, authenticatedAt: 0 });

    await sessions.create(s, 60_000);
    expect(await sessions.get(s.id)).toEqual(s);

    const [row] = await main.db
      .select({
        left: sql<number>`(extract(epoch FROM ${authSessions.validUntil} - now()) * 1000)::float8`,
      })
      .from(authSessions)
      .where(eq(authSessions.id, s.id));

    expect(row?.left).toBeGreaterThan(50_000);
    expect(row?.left).toBeLessThanOrEqual(60_000);
  });

  describe('deleteExpiredAuthRows', () => {
    it('deletes expired sessions and counters past the grace, in batches, and nothing live', async () => {
      const userId = uniqueId('user');
      const expired = [session({ userId }), session({ userId }), session({ userId })];
      const live = session({ userId });

      for (const s of expired) await sessions.create(s, 60_000);

      await sessions.create(live, 60_000);

      const ids = expired.map((s) => s.id);

      await main.db
        .update(authSessions)
        .set({ validUntil: sql`now() - interval '2 minutes'` })
        .where(inArray(authSessions.id, ids));

      const key = uniqueId('counter');

      await counters.increment(key, 60_000);

      await main.db
        .update(authCounters)
        .set({ validUntil: sql`now() - interval '2 minutes'` })
        .where(eq(authCounters.key, key));

      const deleted = await deleteExpiredAuthRows(main.db, { batchSize: 1 });

      expect(deleted.sessions).toBeGreaterThanOrEqual(3);
      expect(deleted.counters).toBeGreaterThanOrEqual(1);
      expect((await sessions.listByUser(userId)).map((s) => s.id)).toEqual([live.id]);

      const left = await main.db
        .select({ id: authSessions.id })
        .from(authSessions)
        .where(inArray(authSessions.id, ids));

      expect(left).toEqual([]);
    });

    it('keeps a row inside the grace, and sweeps only the tables it is given', async () => {
      const s = session();

      await sessions.create(s, 60_000);
      await endIn(main.db, s.id, '-10 seconds');

      const exists = async () =>
        (await main.db.select().from(authSessions).where(eq(authSessions.id, s.id))).length === 1;

      await deleteExpiredAuthRows(main.db);
      expect(await exists()).toBe(true);

      expect(await deleteExpiredAuthRows(main.db, { tables: ['counters'], graceMs: 0 })).toEqual({
        sessions: 0,
        counters: expect.any(Number) as number,
      });

      expect(await exists()).toBe(true);

      expect(
        (await deleteExpiredAuthRows(main.db, { tables: ['sessions'], graceMs: 0 })).counters,
      ).toBe(0);

      expect(await exists()).toBe(false);
    });

    it('refuses a batch size or grace it cannot use', async () => {
      await expect(deleteExpiredAuthRows(main.db, { batchSize: 0 })).rejects.toThrow(RangeError);
      await expect(deleteExpiredAuthRows(main.db, { batchSize: 1.5 })).rejects.toThrow(RangeError);
      await expect(deleteExpiredAuthRows(main.db, { graceMs: -1 })).rejects.toThrow(RangeError);

      await expect(deleteExpiredAuthRows(main.db, { graceMs: Number.NaN })).rejects.toThrow(
        RangeError,
      );
    });
  });
});
