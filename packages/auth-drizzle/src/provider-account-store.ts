/**
 * The OAuth plugin's store on `auth_provider_account` and
 * `auth_provider_account_owner`.
 *
 * - `link` is one `INSERT ... ON CONFLICT DO NOTHING RETURNING` (at READ
 *   COMMITTED, whatever the database's default): the primary
 *   key (provider, subject) and the unique (user, provider) key refuse a
 *   second link, also a concurrent one, which gets no row back and answers
 *   false. A unique violation is never thrown.
 * - `unlink` and `unlinkAll` run in one READ COMMITTED transaction. They
 *   first read the user's accounts in one statement; when that read already
 *   decides the answer (`missing`, `last`, or no account for `unlinkAll`),
 *   they return it and write nothing. Otherwise they take the user's owner
 *   row lock (an upsert, so the row is created then, also when a concurrent
 *   unlink turns out to remove the account first), read the accounts again
 *   under it and decide on that read. Removals for one user therefore run one at a time, and each
 *   decides on the accounts the one before it left: of two concurrent
 *   unlinks of a user's last two accounts with `requireAnother`, the second
 *   sees one account left and answers `last`. The owner row's version is
 *   bumped by every unlink that removed an account. The row stays after the
 *   user's last account goes (a user id and a number): delete it with the
 *   user if you want none left.
 * - `unlinkAll` deletes every row of the user with `DELETE ... RETURNING`,
 *   so the providers it names are exactly the rows it removed, an account
 *   linked a moment earlier included.
 * - `replaceTokens` is one `UPDATE ... RETURNING` (at READ COMMITTED,
 *   whatever the database's default) whose `WHERE` names the user, the
 *   provider, the subject and the exact tokens it expects: PostgreSQL
 *   re-checks the `WHERE` after a concurrent update of the row commits, so
 *   of two replaces of the same tokens one gets a row back and the other
 *   none.
 *
 * The rows have no foreign key to your user table: call `unlinkAll(userId)`
 * when you delete a user.
 *
 * Inside your own transaction (`db` is a Drizzle transaction) the store's
 * transactions are savepoints and run at your transaction's isolation level:
 * at REPEATABLE READ or SERIALIZABLE a link, an unlink or a `replaceTokens`
 * that races another can fail with a serialization error (40001) instead of
 * conflicting (a replace, instead of answering false).
 */
import { and, eq, isNull, sql, type AnyColumn, type SQL } from 'drizzle-orm';
import type {
  ProviderAccountStore,
  ReplaceTokensInput,
  StoredProviderAccount,
  StoredProviderTokens,
  UnlinkResult,
} from '@noctcore/auth';
import type { AuthDrizzleDatabase } from './database';
import { guarded } from './errors';
import { authProviderAccountOwners as o, authProviderAccounts as a } from './tables';

const STORE = 'provider account store';

type AccountRow = typeof a.$inferSelect;

/** One transaction of the store, whichever driver runs it. */
type Transaction = Parameters<Parameters<AuthDrizzleDatabase['transaction']>[0]>[0];

function toAccount(row: AccountRow): StoredProviderAccount {
  return {
    provider: row.provider,
    subject: row.subject,
    userId: row.userId,
    issuer: row.issuer,
    createdAt: row.createdAt.getTime(),
    accessToken: row.accessToken,
    refreshToken: row.refreshToken,
    accessTokenExpiresAt: row.accessTokenExpiresAt?.getTime() ?? null,
  };
}

function tokenColumns(tokens: StoredProviderTokens) {
  return {
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    accessTokenExpiresAt:
      tokens.accessTokenExpiresAt === null ? null : new Date(tokens.accessTokenExpiresAt),
  };
}

/** The column holds `value`: `IS NULL` for null, as `=` never matches a null. */
function holds(column: AnyColumn, value: string | Date | null): SQL {
  return value === null ? isNull(column) : eq(column, value);
}

/** Takes the user's owner row lock, creating the row on a first unlink; held until commit. */
async function lockOwner(tx: Transaction, userId: string): Promise<void> {
  await tx
    .insert(o)
    .values({ userId })
    .onConflictDoUpdate({ target: o.userId, set: { version: sql`${o.version}` } });
}

/** The answer the user's accounts give, or `remove` when the account goes. */
function decide(
  rows: readonly { provider: string; subject: string }[],
  input: { readonly provider: string; readonly requireAnother: boolean; readonly subject?: string },
): UnlinkResult | 'remove' {
  const row = rows.find((one) => one.provider === input.provider);

  if (!row || (input.subject !== undefined && row.subject !== input.subject)) return 'missing';
  if (input.requireAnother && rows.length < 2) return 'last';

  return 'remove';
}

async function bumpVersion(tx: Transaction, userId: string): Promise<void> {
  await tx
    .update(o)
    .set({ version: sql`${o.version} + 1` })
    .where(eq(o.userId, userId));
}

export interface DrizzleProviderAccountStoreOptions {
  /** Your Drizzle database (node-postgres or postgres.js). */
  readonly db: AuthDrizzleDatabase;
}

/** The `ProviderAccountStore` on `auth_provider_account`. */
export class DrizzleProviderAccountStore implements ProviderAccountStore {
  private readonly db: AuthDrizzleDatabase;

  constructor(options: DrizzleProviderAccountStoreOptions) {
    this.db = options.db;
  }

  async find(provider: string, subject: string): Promise<StoredProviderAccount | null> {
    const rows = await guarded(STORE, 'lookup', () =>
      this.db
        .select()
        .from(a)
        .where(and(eq(a.provider, provider), eq(a.subject, subject)))
        .limit(1),
    );

    return rows[0] ? toAccount(rows[0]) : null;
  }

  async listByUser(userId: string): Promise<StoredProviderAccount[]> {
    const rows = await guarded(STORE, 'list', () =>
      this.db.select().from(a).where(eq(a.userId, userId)),
    );

    return rows.map(toAccount);
  }

  async link(account: StoredProviderAccount): Promise<boolean> {
    // Either key taken (the subject linked to anyone, or the user's account
    // of this provider): no row comes back.
    // READ COMMITTED even on a SERIALIZABLE default, where a concurrent link
    // would fail with a serialization error instead of conflicting.
    const rows = await guarded(STORE, 'link', () =>
      this.db.transaction(
        (tx) =>
          tx
            .insert(a)
            .values({
              provider: account.provider,
              subject: account.subject,
              userId: account.userId,
              issuer: account.issuer,
              createdAt: new Date(account.createdAt),
              ...tokenColumns(account),
            })
            .onConflictDoNothing()
            .returning({ provider: a.provider }),
        { isolationLevel: 'read committed' },
      ),
    );

    return rows.length > 0;
  }

  async unlink(input: {
    readonly userId: string;
    readonly provider: string;
    readonly requireAnother: boolean;
    readonly subject?: string;
  }): Promise<UnlinkResult> {
    const { userId, provider } = input;

    return guarded(STORE, 'unlink', () =>
      this.db.transaction(
        async (tx): Promise<UnlinkResult> => {
          const accounts = () =>
            tx
              .select({ provider: a.provider, subject: a.subject })
              .from(a)
              .where(eq(a.userId, userId));

          // One statement, one snapshot: an answer that removes nothing writes nothing.
          const first = decide(await accounts(), input);

          if (first !== 'remove') return first;

          await lockOwner(tx, userId);

          // Read again under the lock: every removal for this user before it has committed.
          const decided = decide(await accounts(), input);

          if (decided !== 'remove') return decided;

          await tx.delete(a).where(and(eq(a.userId, userId), eq(a.provider, provider)));
          await bumpVersion(tx, userId);

          return 'unlinked';
        },
        { isolationLevel: 'read committed' },
      ),
    );
  }

  async unlinkAll(userId: string): Promise<string[]> {
    return guarded(STORE, 'unlink', () =>
      this.db.transaction(
        async (tx) => {
          const [any] = await tx
            .select({ provider: a.provider })
            .from(a)
            .where(eq(a.userId, userId))
            .limit(1);

          // No account: nothing to remove, nothing written.
          if (!any) return [];

          await lockOwner(tx, userId);

          // Every row of the user, also one linked since: recovery leaves none behind.
          const removed = await tx
            .delete(a)
            .where(eq(a.userId, userId))
            .returning({ provider: a.provider });

          if (removed.length > 0) await bumpVersion(tx, userId);

          return removed.map((row) => row.provider);
        },
        { isolationLevel: 'read committed' },
      ),
    );
  }

  async setTokens(provider: string, subject: string, tokens: StoredProviderTokens): Promise<void> {
    await guarded(STORE, 'token update', () =>
      this.db
        .update(a)
        .set(tokenColumns(tokens))
        .where(and(eq(a.provider, provider), eq(a.subject, subject))),
    );
  }

  async replaceTokens(input: ReplaceTokensInput): Promise<boolean> {
    const expected = tokenColumns(input.expected);

    // READ COMMITTED even on a SERIALIZABLE default, where a concurrent
    // replace would fail with a serialization error instead of matching no row.
    const rows = await guarded(STORE, 'token update', () =>
      this.db.transaction(
        (tx) =>
          tx
            .update(a)
            .set(tokenColumns(input.tokens))
            .where(
              and(
                eq(a.provider, input.provider),
                eq(a.subject, input.subject),
                eq(a.userId, input.userId),
                holds(a.accessToken, expected.accessToken),
                holds(a.refreshToken, expected.refreshToken),
                holds(a.accessTokenExpiresAt, expected.accessTokenExpiresAt),
              ),
            )
            .returning({ provider: a.provider }),
        { isolationLevel: 'read committed' },
      ),
    );

    return rows.length > 0;
  }
}
