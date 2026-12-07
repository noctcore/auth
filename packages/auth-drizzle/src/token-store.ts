/**
 * The `TokenStore` on `auth_token`. Consume is a DELETE ... RETURNING, so only
 * one caller ever gets a token; the attempt cap is an UPDATE whose WHERE
 * carries the cap (and the hash, for a code check); an extend is an UPDATE
 * that matches no missing or expired row, never an upsert.
 */
import { and, eq, gt, inArray, lt, sql } from 'drizzle-orm';
import type { StoredToken, TokenStore } from '@noctcore/auth';
import type { AuthDrizzleDatabase } from './database';
import { guarded } from './errors';
import { authTokens as t } from './tables';

const STORE = 'token store';

type TokenRow = typeof t.$inferSelect;

function toToken(row: TokenRow | undefined): StoredToken | null {
  if (!row) return null;

  const data = row.data && typeof row.data === 'object' && !Array.isArray(row.data) ? row.data : {};

  return {
    purpose: row.purpose,
    userId: row.userId,
    hash: row.hash,
    expiresAt: row.expiresAt.getTime(),
    attempts: row.attempts,
    data,
  };
}

const tokenColumns = {
  purpose: t.purpose,
  userId: t.userId,
  hash: t.hash,
  expiresAt: t.expiresAt,
  attempts: t.attempts,
  data: t.data,
  createdAt: t.createdAt,
};

export interface DrizzleTokenStoreOptions {
  /** Your Drizzle database (node-postgres or postgres.js). */
  readonly db: AuthDrizzleDatabase;
}

/** The `TokenStore` on `auth_token`. */
export class DrizzleTokenStore implements TokenStore {
  private readonly db: AuthDrizzleDatabase;

  constructor(options: DrizzleTokenStoreOptions) {
    this.db = options.db;
  }

  async put(token: StoredToken): Promise<void> {
    const values = {
      hash: token.hash,
      expiresAt: new Date(token.expiresAt),
      attempts: token.attempts,
      data: { ...token.data },
    };

    // One statement: of two first puts for one user and purpose, the second
    // updates the row the first inserted.
    await guarded(STORE, 'put', () =>
      this.db
        .insert(t)
        .values({ userId: token.userId, purpose: token.purpose, ...values })
        .onConflictDoUpdate({ target: [t.userId, t.purpose], set: values }),
    );
  }

  async find(purpose: string, hash: string): Promise<StoredToken | null> {
    const rows = await guarded(STORE, 'lookup', () =>
      this.db
        .select(tokenColumns)
        .from(t)
        .where(and(eq(t.purpose, purpose), eq(t.hash, hash)))
        .limit(1),
    );

    return toToken(rows[0]);
  }

  async findByUser(purpose: string, userId: string): Promise<StoredToken | null> {
    const rows = await guarded(STORE, 'lookup', () =>
      this.db
        .select(tokenColumns)
        .from(t)
        .where(and(eq(t.userId, userId), eq(t.purpose, purpose)))
        .limit(1),
    );

    return toToken(rows[0]);
  }

  async consume(purpose: string, hash: string): Promise<StoredToken | null> {
    // The delete returns the row it removed, so only one caller ever gets it.
    const rows = await guarded(STORE, 'consume', () =>
      this.db
        .delete(t)
        .where(and(eq(t.purpose, purpose), eq(t.hash, hash)))
        .returning(tokenColumns),
    );

    return toToken(rows[0]);
  }

  async extendExpiry(
    purpose: string,
    hash: string,
    expiresAt: number,
    now: number,
  ): Promise<boolean> {
    // An update, not an upsert: a row consumed meanwhile is not created
    // again, and one that expired meanwhile is not matched.
    const rows = await guarded(STORE, 'extend', () =>
      this.db
        .update(t)
        .set({ expiresAt: new Date(expiresAt) })
        .where(and(eq(t.purpose, purpose), eq(t.hash, hash), gt(t.expiresAt, new Date(now))))
        .returning({ hash: t.hash }),
    );

    return rows.length > 0;
  }

  async incrementAttempts(purpose: string, userId: string, max: number): Promise<number | null> {
    const rows = await guarded(STORE, 'attempt count', () =>
      this.db
        .update(t)
        .set({ attempts: sql`${t.attempts} + 1` })
        .where(and(eq(t.userId, userId), eq(t.purpose, purpose), lt(t.attempts, max)))
        .returning({ attempts: t.attempts }),
    );

    return rows[0]?.attempts ?? null;
  }

  async incrementAttemptsByHash(
    purpose: string,
    hash: string,
    max: number,
  ): Promise<number | null> {
    // Keyed on the hash that was read: a row replaced by a resend is another
    // hash and is never charged.
    const rows = await guarded(STORE, 'attempt count', () =>
      this.db
        .update(t)
        .set({ attempts: sql`${t.attempts} + 1` })
        .where(and(eq(t.purpose, purpose), eq(t.hash, hash), lt(t.attempts, max)))
        .returning({ attempts: t.attempts }),
    );

    return rows[0]?.attempts ?? null;
  }

  async deleteByUser(userId: string, purposes?: readonly string[]): Promise<void> {
    if (purposes?.length === 0) return;

    await guarded(STORE, 'delete', () =>
      this.db
        .delete(t)
        .where(
          purposes
            ? and(eq(t.userId, userId), inArray(t.purpose, [...purposes]))
            : eq(t.userId, userId),
        ),
    );
  }
}
