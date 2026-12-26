// The Postgres session and counter stores against a real PostgreSQL: the
// conformance suites (with a second connection pool for the races), then what
// only this backend has: the isolation level, the store-side cap and epoch
// fence, the one clock, and the cleanup. Also the provider account store's
// `replaceTokens` on a SERIALIZABLE default, where a replace that loses to a
// concurrent write fails with a write conflict instead of matching nothing.
import { afterAll, describe, expect, it } from 'vitest';
import {
  counterStoreConformance,
  runConformance,
  sessionStoreConformance,
  uniqueId,
} from '@noctcore/auth/testing';
import {
  adoptLegacySessions,
  cryptoRandom,
  SessionManager,
  silentLogger,
  systemClock,
  type SessionStore,
  type StoredSession,
} from '@noctcore/auth';
import {
  deleteExpiredAuthRows,
  PrismaCounterStore,
  PrismaProviderAccountStore,
  PrismaSessionStore,
} from '../src';
import type { PrismaClient } from './generated/prisma/client';
import { databaseUrl, postgresClient } from './postgres';

/** The connections of the client whose replace waits on a row lock. */
const WAITER = 'replace-waiter';

const providerAccounts = (client: PrismaClient) =>
  new PrismaProviderAccountStore({
    client,
    account: client.authProviderAccount,
    owner: client.authProviderAccountOwner,
  });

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

describe.skipIf(!databaseUrl)('postgres session and counter stores', () => {
  const prisma = postgresClient();
  const second = postgresClient();
  // A database whose default is SERIALIZABLE: the create transaction must still run at READ COMMITTED.
  const strict = postgresClient('-c default_transaction_isolation=serializable');
  const waiter = postgresClient('-c default_transaction_isolation=serializable', WAITER);

  afterAll(async () => {
    await Promise.all([
      prisma.$disconnect(),
      second.$disconnect(),
      strict.$disconnect(),
      waiter.$disconnect(),
    ]);
  });

  const api = { describe, it };
  const sessions = new PrismaSessionStore({ client: prisma });

  runConformance(
    'postgres session store',
    sessionStoreConformance(sessions, {
      secondary: new PrismaSessionStore({ client: second }),
    }),
    api,
  );

  runConformance(
    'postgres session store on a SERIALIZABLE default',
    sessionStoreConformance(new PrismaSessionStore({ client: strict }), {
      secondary: new PrismaSessionStore({ client: second }),
    }).filter((c) => /cap|revoke-all/u.test(c.name)),
    api,
  );

  const counters = new PrismaCounterStore({ client: prisma });

  runConformance('postgres counter store', counterStoreConformance(counters), api);

  it('runs the create transaction at READ COMMITTED, whatever the database default', async () => {
    const seen: string[] = [];

    const spy = new PrismaSessionStore({
      client: {
        $queryRaw: strict.$queryRaw.bind(strict),
        $executeRaw: strict.$executeRaw.bind(strict),
        $transaction: (fn, options) =>
          strict.$transaction(async (tx) => {
            const rows = await tx.$queryRaw<{ level: string }[]>`
              SELECT current_setting('transaction_isolation') AS "level"`;

            seen.push(rows[0]?.level ?? '');

            return fn(tx);
          }, options),
      },
    });

    const [row] = await strict.$queryRaw<{ level: string }[]>`
      SELECT current_setting('transaction_isolation') AS "level"`;

    expect(row?.level).toBe('serializable');

    const s = session();

    await spy.create(s, 60_000, { maxPerUser: 10 });
    expect(seen).toEqual(['read committed']);
    expect(await sessions.get(s.id)).toEqual(s);
  });

  /** Resolves once a statement of the waiter client waits on a row lock. */
  async function waiterBlocked(): Promise<void> {
    for (let look = 0; look < 500; look++) {
      const [row] = await prisma.$queryRaw<{ waiting: number }[]>`
        SELECT count(*)::int AS "waiting" FROM pg_stat_activity
        WHERE application_name = ${WAITER} AND wait_event_type = 'Lock'`;

      if (row?.waiting) return;

      await new Promise((resolve) => setTimeout(resolve, 10));
    }

    throw new Error('the replace never waited on the row lock');
  }

  it('answers false for a replaceTokens that loses to a write committed while it waited, on a SERIALIZABLE default', async () => {
    const at = { userId: uniqueId('user'), provider: uniqueId('p'), subject: uniqueId('s') };
    const first = { accessToken: 'a1', refreshToken: 'r1', accessTokenExpiresAt: null };
    const second = { accessToken: 'a2', refreshToken: 'r2', accessTokenExpiresAt: null };

    await providerAccounts(prisma).link({ ...at, issuer: null, createdAt: Date.now(), ...first });

    let locked!: () => void;
    let commit!: () => void;
    const rowLocked = new Promise<void>((resolve) => (locked = resolve));
    const committed = new Promise<void>((resolve) => (commit = resolve));

    // Another write of the row, holding its lock until told to commit.
    const writer = prisma.$transaction(async (tx) => {
      await tx.authProviderAccount.updateMany({
        where: { provider: at.provider, subject: at.subject },
        data: second,
      });

      locked();
      await committed;
    });

    await rowLocked;

    const replace = providerAccounts(waiter).replaceTokens({
      ...at,
      expected: first,
      tokens: { accessToken: 'a3', refreshToken: 'r3', accessTokenExpiresAt: null },
    });

    await waiterBlocked();
    commit();
    await writer;

    expect(await replace).toBe(false);
    expect(await providerAccounts(prisma).find(at.provider, at.subject)).toMatchObject(second);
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

    // No cap, no evictions.
    const uncapped = session({ userId, createdAt: base + 20, lastActiveAt: base + 20 });

    expect(await sessions.create(uncapped, 60_000, { maxPerUser: null })).toEqual({ evicted: [] });
    expect(await sessions.listByUser(userId)).toHaveLength(3);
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

    // The app clock ran ahead of the database: the core already refuses this
    // one as expired, while its row's validUntil is still in the future.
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

    // At a cap of 2 the live session keeps its slot beside the new one.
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

    // The legacy session converts to epoch 0; the store fences it, so the
    // wrapper must not hand back a session it never stored.
    expect(await legacy.get(id)).toBeNull();
    expect(await sessions.get(id)).toBeNull();
  });

  it('refuses a cap that is not a positive integer, writing nothing', async () => {
    for (const maxPerUser of [0, -1, 1.5]) {
      const s = session();

      await expect(sessions.create(s, 60_000, { maxPerUser })).rejects.toThrow(RangeError);
      expect(await sessions.get(s.id)).toBeNull();
    }
  });

  it('stores the exact numbers and attributes, and none at all', async () => {
    const odd = session({
      createdAt: 1_700_000_000_000.5,
      idleTimeoutMs: 40 * 24 * 3600_000,
      attributes: { nested: { list: [1, 'two', null] }, flag: true },
    });

    await sessions.create(odd, 60_000);
    expect(await sessions.get(odd.id)).toEqual(odd);

    const bare = session({ attributes: undefined });

    await sessions.create(bare, 60_000);
    expect((await sessions.get(bare.id))?.attributes).toBeNull();
  });

  it('touch refuses a session of another user or epoch, and never changes those', async () => {
    const s = session();

    await sessions.create(s, 60_000);
    expect(await sessions.touch({ ...s, userId: uniqueId('user') })).toBe(false);
    expect(await sessions.touch({ ...s, epoch: 1 })).toBe(false);
    expect(await sessions.get(s.id)).toEqual(s);
  });

  it('delete removes only the sessions of the user it names', async () => {
    const s = session();

    await sessions.create(s, 60_000);
    expect(await sessions.delete(uniqueId('user'), [s.id])).toEqual([]);
    expect(await sessions.get(s.id)).toEqual(s);
    expect(await sessions.delete(s.userId, [])).toEqual([]);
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

  it('lives on the database clock: an injected app clock far off changes nothing', async () => {
    const s = session({ expiresAt: 0, createdAt: 0, lastActiveAt: 0, authenticatedAt: 0 });

    // The app's times say long expired; the row's life is the ttl on the database clock.
    await sessions.create(s, 60_000);
    expect(await sessions.get(s.id)).toEqual(s);

    const [row] = await prisma.$queryRaw<{ left: number }[]>`
      SELECT (extract(epoch FROM "validUntil" - now()) * 1000)::float8 AS "left"
      FROM "AuthSession" WHERE "id" = ${s.id}`;

    expect(row?.left).toBeGreaterThan(50_000);
    expect(row?.left).toBeLessThanOrEqual(60_000);
  });

  it('turns the remaining window into resetAt on the injected clock', async () => {
    const frozen = new PrismaCounterStore({ client: prisma, clock: { now: () => 1_000 } });
    const key = uniqueId('counter');
    const first = await frozen.increment(key, 10_000);

    expect(first.count).toBe(1);
    expect(first.resetAt).toBeGreaterThan(1_000 + 9_000);
    expect(first.resetAt).toBeLessThanOrEqual(1_000 + 10_000);
    expect((await frozen.get(key))?.resetAt).toBeLessThanOrEqual(first.resetAt);
  });

  describe('deleteExpiredAuthRows', () => {
    it('deletes expired sessions and counters past the grace, in batches, and nothing live', async () => {
      const userId = uniqueId('user');
      const expired = [session({ userId }), session({ userId }), session({ userId })];
      const live = session({ userId });

      for (const s of expired) await sessions.create(s, 60_000);

      await sessions.create(live, 60_000);

      const ids = expired.map((s) => s.id);

      await prisma.$executeRaw`
        UPDATE "AuthSession" SET "validUntil" = now() - interval '2 minutes'
        WHERE "id" = ANY(${ids}::text[])`;

      const key = uniqueId('counter');

      await counters.increment(key, 60_000);

      await prisma.$executeRaw`
        UPDATE "AuthCounter" SET "validUntil" = now() - interval '2 minutes' WHERE "key" = ${key}`;

      const deleted = await deleteExpiredAuthRows(prisma, { batchSize: 1 });

      expect(deleted.sessions).toBeGreaterThanOrEqual(3);
      expect(deleted.counters).toBeGreaterThanOrEqual(1);
      expect((await sessions.listByUser(userId)).map((s) => s.id)).toEqual([live.id]);

      const left = await prisma.$queryRaw<{ id: string }[]>`
        SELECT "id" FROM "AuthSession" WHERE "id" = ANY(${ids}::text[])`;

      expect(left).toEqual([]);
    });

    it('keeps a row inside the grace, and sweeps only the tables it is given', async () => {
      const s = session();

      await sessions.create(s, 60_000);

      await prisma.$executeRaw`
        UPDATE "AuthSession" SET "validUntil" = now() - interval '10 seconds' WHERE "id" = ${s.id}`;

      await deleteExpiredAuthRows(prisma);
      expect(await prisma.authSession.findUnique({ where: { id: s.id } })).not.toBeNull();

      expect(await deleteExpiredAuthRows(prisma, { tables: ['counters'], graceMs: 0 })).toEqual({
        sessions: 0,
        counters: expect.any(Number) as number,
      });

      expect(await prisma.authSession.findUnique({ where: { id: s.id } })).not.toBeNull();

      expect(
        (await deleteExpiredAuthRows(prisma, { tables: ['sessions'], graceMs: 0 })).counters,
      ).toBe(0);

      expect(await prisma.authSession.findUnique({ where: { id: s.id } })).toBeNull();
    });

    it('refuses a batch size or grace it cannot use', async () => {
      await expect(deleteExpiredAuthRows(prisma, { batchSize: 0 })).rejects.toThrow(RangeError);
      await expect(deleteExpiredAuthRows(prisma, { batchSize: 1.5 })).rejects.toThrow(RangeError);
      await expect(deleteExpiredAuthRows(prisma, { graceMs: -1 })).rejects.toThrow(RangeError);

      await expect(deleteExpiredAuthRows(prisma, { graceMs: Number.NaN })).rejects.toThrow(
        RangeError,
      );
    });
  });
});
