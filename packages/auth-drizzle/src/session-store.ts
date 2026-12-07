/**
 * The `SessionStore` on PostgreSQL through Drizzle, for an app that runs
 * without Redis. Tables: `auth_session` and `auth_session_epoch`.
 *
 * - One clock: a row's life is `valid_until`, set from the database's `now()`
 *   at create and compared with `now()` on every read, touch and cleanup. The
 *   library's own times (`expiresAt`, `lastActiveAt`) are stored as data; the
 *   only check that reads one compares it with another of the library's times.
 * - Isolation: READ COMMITTED, the PostgreSQL default, set explicitly on the
 *   one transaction (`create`). Every other method is one statement, atomic
 *   on its own; a write is guarded in its WHERE and checked by the rows it
 *   returned.
 * - Bounded: the transaction sets its own `lock_timeout` and
 *   `statement_timeout` (`SET LOCAL`, through `set_config`), so a create
 *   stuck behind another holder of the user's epoch row gives up instead of
 *   waiting without end. A create whose lock wait timed out is tried once
 *   more, so in the worst case it holds a pooled connection for about two
 *   lock waits (10 s on the defaults) and checks one out twice. Both limits
 *   are per statement, not a cap on the whole transaction. A stricter limit
 *   already in force (set on the role, the database or the session) is kept,
 *   never raised. When the
 *   store runs inside the app's own transaction (a savepoint), the limits it
 *   set are put back after `create`, so they do not outlive it there.
 * - The epoch fence: `create` creates the user's epoch row if it is missing
 *   (INSERT ... ON CONFLICT DO NOTHING), locks it (`FOR UPDATE`) and writes
 *   the session only when it carries that epoch. `bumpEpoch` updates the same
 *   row, so a revoke-all and a login serialize on it: the login either lands
 *   first (and the revoke-all walk sees its session) or reads the new epoch
 *   and writes nothing.
 * - The per-user cap: under the same lock, `create` deletes the user's oldest
 *   live sessions beyond `maxPerUser` (never the one it wrote) and returns
 *   them, so concurrent logins cannot leave one more than the cap.
 * - No resurrection: touch is an UPDATE guarded by `valid_until > now()` on
 *   the row's current epoch, never an upsert; an expired, deleted or revoked
 *   session stays gone.
 * - An epoch never lapses (its row is kept), so the store declares no
 *   `epochTtlMs` and no `maxSessionTtlMs`.
 */
import { and, asc, desc, eq, inArray, is, ne, sql, type SQL } from 'drizzle-orm';
import { PgTransaction } from 'drizzle-orm/pg-core';
import { AuthConfigError } from '@noctcore/auth';
import type {
  SessionCreateOptions,
  SessionCreateResult,
  SessionStore,
  StoredSession,
} from '@noctcore/auth';
import { endAfter, isLive } from './clock-sql';
import type { AuthDrizzleDatabase } from './database';
import { guarded, sqlState } from './errors';
import { authSessionEpochs as e, authSessions as s } from './tables';

const STORE = 'session store';

/** The session columns, without `valid_until`: that one is the store's, never the library's. */
const sessionColumns = {
  id: s.id,
  userId: s.userId,
  epoch: s.epoch,
  createdAt: s.createdAt,
  authenticatedAt: s.authenticatedAt,
  lastActiveAt: s.lastActiveAt,
  expiresAt: s.expiresAt,
  idleTimeoutMs: s.idleTimeoutMs,
  rememberMe: s.rememberMe,
  persistentCookie: s.persistentCookie,
  ip: s.ip,
  userAgent: s.userAgent,
  attributes: s.attributes,
};

type SessionRow = { [K in keyof typeof sessionColumns]: (typeof s.$inferSelect)[K] };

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
    attributes: row.attributes ?? null,
  };
}

/** What `create` and `touch` write: the library's fields, attributes as stored JSON (null when none). */
function dataOf(session: StoredSession) {
  return {
    createdAt: session.createdAt,
    authenticatedAt: session.authenticatedAt,
    lastActiveAt: session.lastActiveAt,
    expiresAt: session.expiresAt,
    idleTimeoutMs: session.idleTimeoutMs,
    rememberMe: session.rememberMe,
    persistentCookie: session.persistentCookie,
    ip: session.ip,
    userAgent: session.userAgent,
    attributes: session.attributes ?? null,
  };
}

/** Oldest first, by `createdAt` and then by id: the session manager's eviction order. */
function olderFirst(a: { createdAt: number; id: string }, b: { createdAt: number; id: string }) {
  return a.createdAt - b.createdAt || (a.id < b.id ? -1 : 1);
}

/** Ids compared byte for byte, whatever the database's collation. */
const byteOrder = sql`${s.id} COLLATE "C"`;

export interface DrizzleSessionStoreOptions {
  /** Your Drizzle database (node-postgres or postgres.js). */
  readonly db: AuthDrizzleDatabase;
  /**
   * Time limits of the one transaction (`create`), in ms, set with
   * `SET LOCAL` so they end with it. `lockTimeoutMs` bounds each wait for a
   * lock (the user's epoch row), `statementTimeoutMs` each statement; neither
   * caps the transaction as a whole. Default 5000 and 10000: the statement
   * limit stays above the lock limit, since a lock wait counts toward its
   * statement. A stricter value already in force is kept. Inside your own
   * transaction the previous values are put back after `create`.
   *
   * A create whose lock wait times out (SQLSTATE 55P03) is tried once more:
   * the transaction rolled back, so nothing was written. A create stuck
   * behind the user's epoch row can so hold a pooled connection for about
   * twice `lockTimeoutMs` (10 s on the defaults): leave the pool room for
   * the logins of one user that can queue at once, or lower the limits.
   *
   * `statementTimeoutMs` must be greater than `lockTimeoutMs`, or the
   * constructor throws. A `statement_timeout` set on the role or the
   * database below the lock limit is kept, and then a long lock wait ends
   * as a statement timeout (57014), which is not tried again.
   */
  readonly transaction?: {
    readonly lockTimeoutMs?: number;
    readonly statementTimeoutMs?: number;
  };
}

/** PostgreSQL's lock_not_available: a lock wait that ran past `lock_timeout`. */
const LOCK_NOT_AVAILABLE = '55P03';

/** A time limit in ms: a positive integer. */
function limitMs(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;

  if (!Number.isInteger(value) || value < 1)
    throw new RangeError(`DrizzleSessionStore: transaction.${name} must be a positive integer`);

  return value;
}

/** The `SessionStore` on PostgreSQL. */
export class DrizzleSessionStore implements SessionStore {
  private readonly db: AuthDrizzleDatabase;
  private readonly lockTimeoutMs: number;
  private readonly statementTimeoutMs: number;
  /** Set when `db` is the app's own transaction: `create` then runs in a savepoint. */
  private readonly nested: boolean;

  constructor(options: DrizzleSessionStoreOptions) {
    this.db = options.db;
    this.lockTimeoutMs = limitMs(options.transaction?.lockTimeoutMs, 5_000, 'lockTimeoutMs');

    this.statementTimeoutMs = limitMs(
      options.transaction?.statementTimeoutMs,
      10_000,
      'statementTimeoutMs',
    );

    // A lock wait counts toward its statement: at or below the lock limit the
    // statement timeout ends the wait first, and the create is never retried.
    if (this.statementTimeoutMs <= this.lockTimeoutMs) {
      const shown = (value: number, given: number | undefined) =>
        given === undefined ? `${value}, default` : `${value}`;

      throw new AuthConfigError(
        `DrizzleSessionStore: transaction.statementTimeoutMs (${shown(this.statementTimeoutMs, options.transaction?.statementTimeoutMs)}) must be greater than transaction.lockTimeoutMs (${shown(this.lockTimeoutMs, options.transaction?.lockTimeoutMs)})`,
      );
    }

    this.nested = is(options.db, PgTransaction);
  }

  async create(
    session: StoredSession,
    ttlMs: number,
    options?: SessionCreateOptions,
  ): Promise<SessionCreateResult> {
    const cap = options?.maxPerUser ?? null;

    // The session manager checks this at startup; a direct caller gets the same rule.
    if (cap !== null && (!Number.isInteger(cap) || cap < 1))
      throw new RangeError(
        'DrizzleSessionStore.create: maxPerUser must be a positive integer or null',
      );

    const attempt = () =>
      this.db.transaction(
        async (tx) => {
          const before = await setLimits(tx, this.lockTimeoutMs, this.statementTimeoutMs);
          const result = await createIn(tx, session, ttlMs, cap);

          // In a savepoint the limits would outlive it in the app's
          // transaction; a failed savepoint rolls them back on its own.
          if (this.nested && before)
            await tx.execute(
              sql`SELECT set_config('lock_timeout', ${before.lock}, true), set_config('statement_timeout', ${before.statement}, true)`,
            );

          return result;
        },
        { isolationLevel: 'read committed' },
      );

    return guarded(STORE, 'create', async () => {
      try {
        return await attempt();
      } catch (error) {
        // A burst of creates for one user queues on its epoch row. A wait
        // that timed out rolled the transaction back, so nothing was
        // written: try once more, then give up.
        if (sqlState(error) !== LOCK_NOT_AVAILABLE) throw error;

        return attempt();
      }
    });
  }

  async get(id: string): Promise<StoredSession | null> {
    const rows = await guarded(STORE, 'lookup', () =>
      this.db
        .select(sessionColumns)
        .from(s)
        .where(and(eq(s.id, id), isLive(s.validUntil)))
        .limit(1),
    );

    const row = rows[0];

    return row ? toSession(row) : null;
  }

  async touch(session: StoredSession): Promise<boolean> {
    // Only a live row of this user, on the epoch it was written with, which
    // is still the user's epoch: a revoke-all that committed first leaves its
    // sessions untouchable even before its walk deletes them. `valid_until`
    // never moves.
    const rows = await guarded(STORE, 'touch', () =>
      this.db
        .update(s)
        .set(dataOf(session))
        .where(
          and(
            eq(s.id, session.id),
            eq(s.userId, session.userId),
            eq(s.epoch, session.epoch),
            isLive(s.validUntil),
            sql`${s.epoch} = COALESCE((SELECT ${e.epoch} FROM ${e} WHERE ${e.userId} = ${session.userId}), 0)`,
          ),
        )
        .returning({ id: s.id }),
    );

    return rows.length === 1;
  }

  async delete(userId: string, ids: readonly string[]): Promise<string[]> {
    const unique = [...new Set(ids)];

    if (unique.length === 0) return [];

    // One statement: of two racing deletes of one row, only the one whose
    // DELETE removed it gets it back. An expired row is deleted too, but not
    // reported: it had already ended.
    const rows = await guarded(STORE, 'delete', () =>
      this.db
        .delete(s)
        // The ids go as one array parameter, however many there are.
        .where(and(eq(s.userId, userId), sql`${s.id} = ANY(${sql.param(unique)}::text[])`))
        .returning({ id: s.id, live: sql<boolean>`${isLive(s.validUntil)}` }),
    );

    const removed = new Set(rows.filter((row) => row.live).map((row) => row.id));

    return unique.filter((id) => removed.has(id));
  }

  async listByUser(userId: string): Promise<StoredSession[]> {
    const rows = await guarded(STORE, 'list', () =>
      this.db
        .select(sessionColumns)
        .from(s)
        .where(and(eq(s.userId, userId), isLive(s.validUntil)))
        .orderBy(asc(s.createdAt), asc(byteOrder)),
    );

    return rows.map(toSession);
  }

  async getEpoch(userId: string): Promise<number> {
    const rows = await guarded(STORE, 'epoch read', () =>
      this.db.select({ epoch: e.epoch }).from(e).where(eq(e.userId, userId)).limit(1),
    );

    return rows[0]?.epoch ?? 0;
  }

  async bumpEpoch(userId: string): Promise<number> {
    // Takes the row lock a racing `create` holds or waits for, so the two
    // serialize: each concurrent bump gets its own value.
    const rows = await guarded(STORE, 'epoch bump', () =>
      this.db
        .insert(e)
        .values({ userId, epoch: 1 })
        .onConflictDoUpdate({ target: e.userId, set: { epoch: sql`${e.epoch} + 1` } })
        .returning({ epoch: e.epoch }),
    );

    return Number(rows[0]?.epoch);
  }
}

/**
 * Creates the user's epoch row if it is missing, then locks it for the rest
 * of the transaction. True when the session carries the current epoch. Under
 * READ COMMITTED each later statement reads a fresh snapshot, taken after the
 * lock was granted, so it sees every session a create before it committed.
 */
async function lockCurrentEpoch(tx: AuthDrizzleDatabase, session: StoredSession): Promise<boolean> {
  await tx.insert(e).values({ userId: session.userId, epoch: 0 }).onConflictDoNothing();

  const rows = await tx
    .select({ epoch: e.epoch })
    .from(e)
    .where(eq(e.userId, session.userId))
    .for('update');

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
  tx: AuthDrizzleDatabase,
  self: StoredSession,
  cap: number,
): Promise<string[]> {
  const beyondCap = tx
    .select({ id: s.id })
    .from(s)
    .where(
      and(
        eq(s.userId, self.userId),
        ne(s.id, self.id),
        eq(s.epoch, self.epoch),
        isLive(s.validUntil),
        sql`${s.expiresAt} > ${self.lastActiveAt}::float8`,
        sql`${s.lastActiveAt} + ${s.idleTimeoutMs} > ${self.lastActiveAt}::float8`,
      ),
    )
    .orderBy(desc(s.createdAt), desc(byteOrder))
    .offset(cap - 1);

  const rows = await tx
    .delete(s)
    .where(inArray(s.id, beyondCap))
    .returning({ id: s.id, createdAt: s.createdAt });

  return rows.sort(olderFirst).map((row) => row.id);
}

/** The writes of `create`, under the epoch row lock. */
async function createIn(
  tx: AuthDrizzleDatabase,
  session: StoredSession,
  ttlMs: number,
  cap: number | null,
): Promise<SessionCreateResult> {
  if (!(await lockCurrentEpoch(tx, session))) return { evicted: [], fenced: true };

  await tx.insert(s).values({
    id: session.id,
    userId: session.userId,
    epoch: session.epoch,
    ...dataOf(session),
    validUntil: endAfter(ttlMs),
  });

  if (cap === null) return { evicted: [] };

  return { evicted: await evictBeyondCap(tx, session, cap) };
}

/** `limit` unless `current` (ms, 0 for none) is already stricter, as text for `set_config`. */
function tighter(current: SQL, limit: number): SQL {
  return sql`(CASE WHEN ${current} = 0 OR ${current} > ${limit}::int THEN ${limit}::int ELSE ${current} END)::text`;
}

/**
 * Sets the transaction's lock and statement timeouts (`SET LOCAL`, through
 * `set_config`), keeping a stricter value already in force, and answers the
 * values in force before, in ms.
 */
async function setLimits(
  tx: AuthDrizzleDatabase,
  lockMs: number,
  statementMs: number,
): Promise<{ lock: string; statement: string } | undefined> {
  const result: unknown = await tx.execute(sql`
    SELECT before.lock::text AS "lock", before.statement::text AS "statement",
      set_config('lock_timeout', ${tighter(sql`before.lock`, lockMs)}, true),
      set_config('statement_timeout', ${tighter(sql`before.statement`, statementMs)}, true)
    FROM (SELECT
      (SELECT setting::int FROM pg_settings WHERE name = 'lock_timeout') AS lock,
      (SELECT setting::int FROM pg_settings WHERE name = 'statement_timeout') AS statement
    ) AS before`);

  // node-postgres answers { rows }, postgres.js the rows themselves.
  const rows = Array.isArray(result) ? result : (result as { rows: unknown[] }).rows;

  return rows[0] as { lock: string; statement: string } | undefined;
}
