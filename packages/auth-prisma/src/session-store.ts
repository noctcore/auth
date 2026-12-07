/**
 * The `SessionStore` on PostgreSQL, through Prisma raw SQL, for an app that
 * runs without Redis. Tables: `AuthSession` and `AuthSessionEpoch` from
 * `prisma/auth.prisma`.
 *
 * - One clock: a row's life is `validUntil`, set from the database's `now()`
 *   at create and compared with `now()` on every read, touch and cleanup. The
 *   library's own times (`expiresAt`, `lastActiveAt`) are stored as data; the
 *   only check that reads one compares it with another of the library's times.
 * - Isolation: READ COMMITTED, the PostgreSQL default, set explicitly on the
 *   one transaction (`create`). Every other method is one statement, atomic
 *   on its own; a write is guarded in its `WHERE` and checked by row count.
 * - The epoch fence: `create` locks the user's epoch row (`FOR UPDATE`) and
 *   writes the session only when it carries that epoch. `bumpEpoch` updates
 *   the same row, so a revoke-all and a login serialize on it: the login
 *   either lands first (and the revoke-all walk sees its session) or reads
 *   the new epoch and writes nothing.
 * - The per-user cap: under the same lock, `create` deletes the user's oldest
 *   live sessions beyond `maxPerUser` (never the one it wrote) and returns
 *   them, so concurrent logins cannot leave one more than the cap.
 * - No resurrection: touch is an `UPDATE ... WHERE validUntil > now()` on the
 *   row's current epoch, never an upsert; an expired, deleted or revoked
 *   session stays gone.
 * - An epoch never lapses (its row is kept), so the store declares no
 *   `epochTtlMs` and no `maxSessionTtlMs`.
 */
import type {
  SessionCreateOptions,
  SessionCreateResult,
  SessionStore,
  StoredSession,
} from '@noctcore/auth';
import type { PrismaRawClient, PrismaSessionClient } from './delegates';

interface SessionRow {
  id: string;
  userId: string;
  epoch: number;
  createdAt: number;
  authenticatedAt: number;
  lastActiveAt: number;
  expiresAt: number;
  idleTimeoutMs: number;
  rememberMe: boolean;
  persistentCookie: boolean;
  ip: string;
  userAgent: string;
  attributes: unknown;
}

function toSession(row: SessionRow): StoredSession {
  return {
    id: row.id,
    userId: row.userId,
    createdAt: row.createdAt,
    authenticatedAt: row.authenticatedAt,
    lastActiveAt: row.lastActiveAt,
    expiresAt: row.expiresAt,
    idleTimeoutMs: row.idleTimeoutMs,
    epoch: row.epoch,
    rememberMe: row.rememberMe,
    persistentCookie: row.persistentCookie,
    ip: row.ip,
    userAgent: row.userAgent,
    attributes: row.attributes,
  };
}

/** The attributes as JSON text for a `::jsonb` parameter; `null` when there are none. */
function attributesJson(session: StoredSession): string {
  return JSON.stringify(session.attributes ?? null);
}

/** Oldest first, by `createdAt` and then by id: the session manager's eviction order. */
function olderFirst(a: { createdAt: number; id: string }, b: { createdAt: number; id: string }) {
  return a.createdAt - b.createdAt || (a.id < b.id ? -1 : 1);
}

export interface PrismaSessionStoreOptions {
  /** Your `PrismaClient` (raw SQL and interactive transactions). */
  readonly client: PrismaSessionClient;
  /**
   * Limits of the `create` transaction, in ms, passed to `$transaction`:
   * how long to wait for a connection (`maxWait`, Prisma's default 2 s) and
   * how long the transaction may run (`timeout`, Prisma's default 5 s).
   */
  readonly transaction?: { readonly maxWait?: number; readonly timeout?: number };
}

/** The `SessionStore` on PostgreSQL. */
export class PrismaSessionStore implements SessionStore {
  private readonly client: PrismaSessionClient;
  private readonly transaction: { readonly maxWait?: number; readonly timeout?: number };

  constructor(options: PrismaSessionStoreOptions) {
    this.client = options.client;
    this.transaction = options.transaction ?? {};
  }

  async create(
    session: StoredSession,
    ttlMs: number,
    options?: SessionCreateOptions,
  ): Promise<SessionCreateResult> {
    const cap = options?.maxPerUser ?? null;
    const lifetimeMs = Math.max(1, Math.ceil(ttlMs));

    // The session manager checks this at startup; a direct caller gets the same rule.
    if (cap !== null && (!Number.isInteger(cap) || cap < 1))
      throw new RangeError(
        'PrismaSessionStore.create: maxPerUser must be a positive integer or null',
      );

    return this.client.$transaction(
      async (tx) => {
        if (!(await lockCurrentEpoch(tx, session))) return { evicted: [], fenced: true };

        await tx.$executeRaw`
          INSERT INTO "AuthSession" (
            "id", "userId", "epoch", "createdAt", "authenticatedAt", "lastActiveAt",
            "expiresAt", "idleTimeoutMs", "rememberMe", "persistentCookie", "ip",
            "userAgent", "attributes", "validUntil"
          ) VALUES (
            ${session.id}, ${session.userId}, ${session.epoch}, ${session.createdAt}::float8,
            ${session.authenticatedAt}::float8, ${session.lastActiveAt}::float8,
            ${session.expiresAt}::float8, ${session.idleTimeoutMs}::float8,
            ${session.rememberMe}, ${session.persistentCookie}, ${session.ip},
            ${session.userAgent}, ${attributesJson(session)}::jsonb,
            now() + ${lifetimeMs}::float8 * interval '1 millisecond'
          )`;

        if (cap === null) return { evicted: [] };

        return { evicted: await evictBeyondCap(tx, session, cap) };
      },
      { isolationLevel: 'ReadCommitted', ...this.transaction },
    );
  }

  async get(id: string): Promise<StoredSession | null> {
    const rows = await this.client.$queryRaw<SessionRow[]>`
      SELECT "id", "userId", "epoch", "createdAt", "authenticatedAt", "lastActiveAt",
             "expiresAt", "idleTimeoutMs", "rememberMe", "persistentCookie", "ip",
             "userAgent", "attributes"
      FROM "AuthSession"
      WHERE "id" = ${id} AND "validUntil" > now()`;

    const row = rows[0];

    return row ? toSession(row) : null;
  }

  async touch(session: StoredSession): Promise<boolean> {
    // Only a live row of this user, on the epoch it was written with, which
    // is still the user's epoch: a revoke-all that committed first leaves its
    // sessions untouchable even before its walk deletes them. `validUntil`
    // never moves.
    const changed = await this.client.$executeRaw`
      UPDATE "AuthSession" SET
        "createdAt" = ${session.createdAt}::float8,
        "authenticatedAt" = ${session.authenticatedAt}::float8,
        "lastActiveAt" = ${session.lastActiveAt}::float8,
        "expiresAt" = ${session.expiresAt}::float8,
        "idleTimeoutMs" = ${session.idleTimeoutMs}::float8,
        "rememberMe" = ${session.rememberMe},
        "persistentCookie" = ${session.persistentCookie},
        "ip" = ${session.ip},
        "userAgent" = ${session.userAgent},
        "attributes" = ${attributesJson(session)}::jsonb
      WHERE "id" = ${session.id}
        AND "userId" = ${session.userId}
        AND "epoch" = ${session.epoch}
        AND "validUntil" > now()
        AND "epoch" = COALESCE(
          (SELECT e."epoch" FROM "AuthSessionEpoch" e WHERE e."userId" = ${session.userId}),
          0
        )`;

    return changed === 1;
  }

  async delete(userId: string, ids: readonly string[]): Promise<string[]> {
    const unique = [...new Set(ids)];

    if (unique.length === 0) return [];

    // One statement: of two racing deletes of one row, only the one whose
    // DELETE removed it gets it back. An expired row is deleted too, but not
    // reported: it had already ended.
    const rows = await this.client.$queryRaw<{ id: string; live: boolean }[]>`
      DELETE FROM "AuthSession"
      WHERE "userId" = ${userId} AND "id" = ANY(${unique}::text[])
      RETURNING "id", "validUntil" > now() AS "live"`;

    const removed = new Set(rows.filter((row) => row.live).map((row) => row.id));

    return unique.filter((id) => removed.has(id));
  }

  async listByUser(userId: string): Promise<StoredSession[]> {
    const rows = await this.client.$queryRaw<SessionRow[]>`
      SELECT "id", "userId", "epoch", "createdAt", "authenticatedAt", "lastActiveAt",
             "expiresAt", "idleTimeoutMs", "rememberMe", "persistentCookie", "ip",
             "userAgent", "attributes"
      FROM "AuthSession"
      WHERE "userId" = ${userId} AND "validUntil" > now()
      ORDER BY "createdAt", "id" COLLATE "C"`;

    return rows.map(toSession);
  }

  async getEpoch(userId: string): Promise<number> {
    const rows = await this.client.$queryRaw<{ epoch: number }[]>`
      SELECT "epoch" FROM "AuthSessionEpoch" WHERE "userId" = ${userId}`;

    return rows[0]?.epoch ?? 0;
  }

  async bumpEpoch(userId: string): Promise<number> {
    // Takes the row lock a racing `create` holds or waits for, so the two
    // serialize: each concurrent bump gets its own value.
    const rows = await this.client.$queryRaw<{ epoch: number }[]>`
      INSERT INTO "AuthSessionEpoch" ("userId", "epoch") VALUES (${userId}, 1)
      ON CONFLICT ("userId") DO UPDATE SET "epoch" = "AuthSessionEpoch"."epoch" + 1
      RETURNING "epoch"`;

    return Number(rows[0]?.epoch);
  }
}

/**
 * Creates the user's epoch row if it is missing, then locks it for the rest
 * of the transaction. True when the session carries the current epoch. Under
 * READ COMMITTED each later statement reads a fresh snapshot, taken after the
 * lock was granted, so it sees every session a create before it committed.
 */
async function lockCurrentEpoch(tx: PrismaRawClient, session: StoredSession): Promise<boolean> {
  await tx.$executeRaw`
    INSERT INTO "AuthSessionEpoch" ("userId", "epoch") VALUES (${session.userId}, 0)
    ON CONFLICT ("userId") DO NOTHING`;

  const rows = await tx.$queryRaw<{ epoch: number }[]>`
    SELECT "epoch" FROM "AuthSessionEpoch" WHERE "userId" = ${session.userId} FOR UPDATE`;

  return rows[0]?.epoch === session.epoch;
}

/**
 * Deletes the user's oldest live sessions beyond `cap`, never `self`, and
 * returns their ids, oldest first. Live as the session manager counts it:
 * on the current epoch, unexpired on the database clock (the row is still
 * readable), and unexpired and not idle on the library's own clock
 * (`expiresAt`, and `lastActiveAt + idleTimeoutMs`, against the new
 * session's `lastActiveAt`, the instant of this mint). A session the manager
 * would refuse as expired or idle never takes a slot, so clock skew between
 * the app and the database cannot leave the user below the cap.
 *
 * Those two checks use the minting instance's clock. With several app
 * instances whose clocks differ, a session the minting instance already sees
 * as expired or idle keeps no slot while an instance whose clock is behind
 * still accepts it, so the user can briefly hold the cap plus such sessions.
 * It lasts at most the skew between the instances.
 */
async function evictBeyondCap(
  tx: PrismaRawClient,
  self: StoredSession,
  cap: number,
): Promise<string[]> {
  const rows = await tx.$queryRaw<{ id: string; createdAt: number }[]>`
    DELETE FROM "AuthSession"
    WHERE "id" IN (
      SELECT "id" FROM "AuthSession"
      WHERE "userId" = ${self.userId}
        AND "id" <> ${self.id}
        AND "epoch" = ${self.epoch}
        AND "validUntil" > now()
        AND "expiresAt" > ${self.lastActiveAt}::float8
        AND "lastActiveAt" + "idleTimeoutMs" > ${self.lastActiveAt}::float8
      ORDER BY "createdAt" DESC, "id" COLLATE "C" DESC
      OFFSET ${cap - 1}
    )
    RETURNING "id", "createdAt"`;

  return rows.sort(olderFirst).map((row) => row.id);
}
