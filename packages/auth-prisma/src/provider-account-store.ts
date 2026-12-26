/**
 * The OAuth plugin's store on the `AuthProviderAccount` and
 * `AuthProviderAccountOwner` tables from `prisma/auth.prisma`.
 *
 * - `link` is one insert: the primary key (provider, subject) and the unique
 *   (userId, provider) index refuse a second link, and a concurrent one fails
 *   with P2002 and answers false.
 * - `unlink` reads the owner row's version, the account and (with
 *   `requireAnother`) the count of the user's other accounts, then commits
 *   the version bump, guarded on the version it read, and the delete in one
 *   transaction. If another unlink of the user committed in between, the
 *   version no longer matches, the transaction rolls back, and the decision
 *   is made again on fresh rows. In PostgreSQL the guarded update also waits
 *   for a concurrent one on the same row and re-checks its `where` after that
 *   one commits, so two unlinks of a user's last two accounts cannot both
 *   commit at any isolation level.
 * - `replaceTokens` is one `updateMany` whose `where` names the user, the
 *   provider, the subject and the exact tokens it expects. On PostgreSQL at
 *   READ COMMITTED (its default) the statement re-checks its `where` after a
 *   concurrent update of the row commits, so of two replaces of the same
 *   tokens one updates a row and the other none. At REPEATABLE READ or
 *   SERIALIZABLE the second fails with a serialization error instead, which
 *   Prisma reports as P2034 (a write conflict or a deadlock, on any
 *   database): the store sends the statement again after a short pause
 *   (`REPLACE_BACKOFF_MS` times the try, plus a random extra of less than
 *   `REPLACE_BACKOFF_MS`), and the new statement reads the row as committed,
 *   so a replace that lost answers false and a refresh gets an answer, not an
 *   error. After three such failures in a row it throws.
 */
import type {
  ProviderAccountStore,
  ReplaceTokensInput,
  StoredProviderAccount,
  StoredProviderTokens,
  UnlinkResult,
} from '@noctcore/auth';
import type { PrismaProviderAccountDelegates } from './delegates';
import { P2002, P2025, P2034, prismaCode } from './prisma-errors';

interface AccountRow {
  provider: string;
  subject: string;
  userId: string;
  issuer: string | null;
  createdAt: Date;
  accessToken: string | null;
  refreshToken: string | null;
  accessTokenExpiresAt: Date | null;
}

/** Retries before an unlink that keeps losing the race to other unlinks of its user gives up. */
const MAX_ATTEMPTS = 50;

/** Tries of a `replaceTokens` statement that keeps failing with a write conflict before it throws. */
const REPLACE_ATTEMPTS = 3;

/** The pause before another try of a `replaceTokens` statement, per try already made; jitter adds less than one more of it. */
const REPLACE_BACKOFF_MS = 20;

/** The pause after try `attempt` of a replace that hit a write conflict, jittered so racing replaces spread out. */
function replaceBackoff(attempt: number): Promise<void> {
  const ms = REPLACE_BACKOFF_MS * attempt + Math.floor(Math.random() * REPLACE_BACKOFF_MS);

  return new Promise((resolve) => setTimeout(resolve, ms));
}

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

/** The `ProviderAccountStore` on the OAuth tables from `prisma/auth.prisma`. */
export class PrismaProviderAccountStore implements ProviderAccountStore {
  constructor(private readonly delegates: PrismaProviderAccountDelegates) {}

  async find(provider: string, subject: string): Promise<StoredProviderAccount | null> {
    const row = (await this.delegates.account.findUnique({
      where: { provider_subject: { provider, subject } },
    })) as AccountRow | null;

    return row ? toAccount(row) : null;
  }

  async listByUser(userId: string): Promise<StoredProviderAccount[]> {
    const rows = (await this.delegates.account.findMany({ where: { userId } })) as AccountRow[];

    return rows.map(toAccount);
  }

  async link(account: StoredProviderAccount): Promise<boolean> {
    try {
      await this.delegates.account.create({
        data: {
          provider: account.provider,
          subject: account.subject,
          userId: account.userId,
          issuer: account.issuer,
          createdAt: new Date(account.createdAt),
          ...tokenColumns(account),
        },
      });

      return true;
    } catch (error) {
      if (prismaCode(error) === P2002) return false;

      throw error;
    }
  }

  async unlink(input: {
    readonly userId: string;
    readonly provider: string;
    readonly requireAnother: boolean;
    readonly subject?: string;
  }): Promise<UnlinkResult> {
    const { userId, provider } = input;
    const key = { userId_provider: { userId, provider } };

    for (let attempt = 1; ; attempt++) {
      // The version first: an unlink that commits after this read fails the guard.
      const version = await this.versionOf(userId);
      const row = (await this.delegates.account.findUnique({ where: key })) as AccountRow | null;

      if (!row) return 'missing';
      if (input.subject !== undefined && row.subject !== input.subject) return 'missing';

      if (input.requireAnother) {
        const others = await this.delegates.account.count({
          where: { userId, provider: { not: provider } },
        });

        if (others === 0) return 'last';
      }

      if (await this.commit(userId, version, this.delegates.account.delete({ where: key })))
        return 'unlinked';

      if (attempt >= MAX_ATTEMPTS)
        throw new Error(`Provider account unlink lost the race ${MAX_ATTEMPTS} times; try again`);
    }
  }

  async unlinkAll(userId: string): Promise<string[]> {
    for (let attempt = 1; ; attempt++) {
      const version = await this.versionOf(userId);
      const rows = (await this.delegates.account.findMany({ where: { userId } })) as AccountRow[];

      if (rows.length === 0) return [];

      // Every row of the user, also one linked since the read: recovery leaves none behind.
      if (
        await this.commit(userId, version, this.delegates.account.deleteMany({ where: { userId } }))
      )
        return rows.map((row) => row.provider);

      if (attempt >= MAX_ATTEMPTS)
        throw new Error(
          `Provider account unlinkAll lost the race ${MAX_ATTEMPTS} times; try again`,
        );
    }
  }

  async setTokens(provider: string, subject: string, tokens: StoredProviderTokens): Promise<void> {
    await this.delegates.account.updateMany({
      where: { provider, subject },
      data: tokenColumns(tokens),
    });
  }

  async replaceTokens(input: ReplaceTokensInput): Promise<boolean> {
    for (let attempt = 1; ; attempt++) {
      try {
        // A null in the `where` matches a null column.
        const { count } = await this.delegates.account.updateMany({
          where: {
            provider: input.provider,
            subject: input.subject,
            userId: input.userId,
            ...tokenColumns(input.expected),
          },
          data: tokenColumns(input.tokens),
        });

        return count > 0;
      } catch (error) {
        if (prismaCode(error) !== P2034 || attempt >= REPLACE_ATTEMPTS) throw error;
      }

      await replaceBackoff(attempt);
    }
  }

  /** The owner row's version, or null when the user has never unlinked. */
  private async versionOf(userId: string): Promise<number | null> {
    const row = (await this.delegates.owner.findUnique({ where: { userId } })) as {
      version: number;
    } | null;

    return row ? row.version : null;
  }

  /** Bumps the version it read and applies `write` in one transaction; false when another unlink won. */
  private async commit(
    userId: string,
    version: number | null,
    write: PromiseLike<unknown>,
  ): Promise<boolean> {
    const bump =
      version === null
        ? this.delegates.owner.create({ data: { userId, version: 1 } })
        : this.delegates.owner.update({
            where: { userId, version },
            data: { version: version + 1 },
          });

    try {
      await this.delegates.client.$transaction([bump, write]);

      return true;
    } catch (error) {
      const kind = prismaCode(error);

      // P2025: the version moved, or the account went. P2002: a concurrent
      // first unlink created the owner row. Either way, decide again.
      if (kind === P2025 || kind === P2002) return false;

      throw error;
    }
  }
}
