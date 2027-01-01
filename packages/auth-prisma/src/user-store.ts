/**
 * The `UserStore` on a Prisma model. Guarded writes put the guard in the
 * `where` of one `updateMany`, so a compare-and-set is a single statement.
 * An app's own `writeWhere` goes in the same `where`, so an account the app
 * closed between a hook's check and the write still refuses the write.
 */
import type {
  AccountState,
  AddPendingActionResult,
  AuthUser,
  DeleteUserOptions,
  DeleteUserResult,
  DisableAccountResult,
  DisabledAccount,
  DisabledFrom,
  DisabledTransitionResult,
  EmailChangeResult,
  EnableAccountResult,
  Logger,
  NormalizedEmail,
  RemovePendingActionResult,
  UserStore,
  WithPasswordHash,
} from '@noctcore/auth';
import type { PrismaUserDelegate } from './delegates';
import { isValidationError, P2002, P2034, prismaCode, withoutPrismaMessage } from './prisma-errors';
import { copyWriteWhere, freshWhere } from './write-guard';

/** Column names on your user model. */
export interface UserFields {
  readonly id?: string;
  readonly email?: string;
  readonly emailVerified?: string;
  readonly passwordHash?: string;
  /** A nullable timestamp marking soft deletion; null to disable soft deletion. Default `deletedAt`. */
  readonly deletedAt?: string | null;
  /**
   * A nullable timestamp marking an account `auth.accounts.disable` closed.
   * Off by default (null): name the column to give the store the disabled
   * state, with `disabledReason` and `disabledBy` beside it.
   */
  readonly disabledAt?: string | null;
  /** The nullable text column for the app's reason code. Default `disabledReason` (with `disabledAt`). */
  readonly disabledReason?: string;
  /** The nullable text column for who disabled the account. Default `disabledBy` (with `disabledAt`). */
  readonly disabledBy?: string;
  /**
   * The nullable text column for the id of a deletion request or erasure
   * (account deletion). Off unless named, with `disabledAt`: name it to give
   * the store `transitionDisabled`, which the deletion flows need. Adding it
   * needs no backfill: a row without an id reads as a state with none.
   */
  readonly disabledRef?: string;
  /**
   * The nullable text column for the account's pending actions
   * (`auth.accounts.requireAction`): the names sorted and joined by single
   * spaces, null for none. Off unless named: name it to give the store
   * `findPendingActions`, `addPendingAction` and `removePendingAction`.
   * Adding it needs no backfill: a null reads as no actions.
   */
  readonly pendingActions?: string;
}

/**
 * Tries of a pending-action write whose compare-and-set lost to another
 * write of the same column (or hit a write conflict, P2034) before it
 * throws. Each lost try means another write landed, so N writers racing on
 * one account all land within N tries.
 */
const ACTION_WRITE_TRIES = 10;

/** The pause after lost try `attempt`, per try already made; jitter adds less than one more of it. */
const ACTION_BACKOFF_MS = 5;

function actionBackoff(attempt: number): Promise<void> {
  const ms = ACTION_BACKOFF_MS * attempt + Math.floor(Math.random() * ACTION_BACKOFF_MS);

  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** The stored pending actions as a list: sorted, each once; null and '' read as none. */
function parseActions(value: unknown): readonly string[] {
  if (typeof value !== 'string' || value === '') return [];

  return [...new Set(value.split(' ').filter((name) => name !== ''))].sort();
}

/** A list as stored: sorted and joined, or null when empty. */
function formatActions(actions: readonly string[]): string | null {
  return actions.length === 0 ? null : actions.join(' ');
}

/** The column names of the disabled state, when the store has it. */
interface DisabledColumns {
  readonly at: string;
  readonly reason: string;
  readonly by: string;
  /** The request id column, with `fields.disabledRef`; null without it. */
  readonly ref: string | null;
}

export interface PrismaUserStoreOptions<U extends AuthUser> {
  /** `prisma.user`, or whichever model holds your accounts. */
  readonly delegate: PrismaUserDelegate;
  readonly fields?: UserFields;
  /** Extra columns to read for your user type. */
  readonly select?: Readonly<Record<string, true>>;
  /** Maps a row (mapped fields plus `select`) to your user type. Default: the four auth fields. */
  readonly toUser?: (row: Record<string, unknown>) => U;
  /** Extra values for required columns of a new user (a tenant, a display name). */
  readonly createData?: (input: { email: NormalizedEmail }) => Record<string, unknown>;
  /**
   * Told once, as a warning, when Prisma refuses the skipped insert and the
   * store switches to `create` for good (SQLite, a nested `createData`). Pass
   * the logger you give `createAuth`. Default: silent. A logger that throws or
   * rejects is ignored: the sign-up goes on.
   */
  readonly logger?: Pick<Logger, 'warn'>;
  /**
   * A Prisma `where` that a row must also match to take a credential write:
   * a new password hash (`setPasswordHash`), a verified address
   * (`markEmailVerified`) and an email change (`changeEmail`). For an app that
   * closes accounts on a column of its own, such as `{ closedAt: null }`: the
   * condition is part of the same UPDATE, so an account closed after your
   * `beforePasswordReset` hook ran still refuses the new password, and the
   * flow answers it as a refused write (`invalid_token` from a reset).
   *
   * Reads are left alone: lookups and login still find the row, so refuse a
   * closed account at sign-in in your own hooks. An email revert (the
   * `changeEmail` that also clears the password) is not guarded: it only takes
   * access away, so a closed account can still be reverted by its owner. A
   * rehash after login is guarded like any password write, so a closed
   * account keeps its old hash. Combined with the store's own conditions
   * through `AND`, so it can narrow the write but never widen it.
   *
   * Checked, copied and frozen when the store is built (see write-guard.ts
   * for what is refused: an empty object or an `undefined` anywhere inside, an
   * empty `AND` or `NOT` list), and copied again for each write. A column
   * name Prisma does not know is not caught there: the first guarded write
   * throws, with Prisma's message (which prints the new hash) left out.
   * Default none.
   */
  readonly writeWhere?: Readonly<Record<string, unknown>>;
}

/**
 * Never rejects, so nobody has to await it: a logger that throws must not
 * fail the sign-up, and an async one that rejects must not end the process.
 */
async function warn(logger: Pick<Logger, 'warn'> | undefined, message: string): Promise<void> {
  try {
    // Typed to return nothing, but an async logger returns a promise.
    const told: unknown = logger?.warn(message);

    await told;
  } catch {
    // The logger is the last place to report to.
  }
}

/** A user row as selected: the mapped auth columns plus your `select`. */
type UserRow = Record<string, unknown>;

/** The `UserStore` on a Prisma model. */
export class PrismaUserStore<U extends AuthUser = AuthUser> implements UserStore<U> {
  private readonly f: Required<
    Pick<UserFields, 'id' | 'email' | 'emailVerified' | 'passwordHash'>
  > & {
    deletedAt: string | null;
  };
  private readonly selectWithHash: Record<string, true>;
  /** False once Prisma refused the bulk insert (SQLite, nested `createData`). */
  private bulkInsert = true;
  private readonly selectUser: Record<string, true>;
  /** The app's `writeWhere`, checked and copied at construction. */
  private readonly writeWhere: Readonly<Record<string, unknown>> | undefined;
  /** The disabled state's columns, with `fields.disabledAt`. */
  private readonly disabledColumns: DisabledColumns | null = null;
  /** The pending actions column, with `fields.pendingActions`. */
  private readonly actionsColumn: string | null = null;

  /** Set only with `fields.disabledAt`: the disabled state (`auth.accounts`). */
  readonly findDisabled?: (id: string) => Promise<DisabledAccount | null>;
  readonly disableAccount?: (id: string, state: DisabledAccount) => Promise<DisableAccountResult>;
  readonly enableAccount?: (id: string) => Promise<EnableAccountResult>;
  readonly transitionDisabled?: (
    id: string,
    from: DisabledFrom | null,
    to: DisabledAccount | null,
  ) => Promise<DisabledTransitionResult>;
  readonly findAccountState?: (id: string) => Promise<AccountState | null>;
  /** Set only with `fields.pendingActions`: the account's pending actions. */
  readonly findPendingActions?: (id: string) => Promise<readonly string[] | null>;
  readonly addPendingAction?: (id: string, action: string) => Promise<AddPendingActionResult>;
  readonly removePendingAction?: (id: string, action: string) => Promise<RemovePendingActionResult>;

  constructor(private readonly options: PrismaUserStoreOptions<U>) {
    const fields = options.fields ?? {};

    this.writeWhere = copyWriteWhere(options.writeWhere);

    this.f = {
      id: fields.id ?? 'id',
      email: fields.email ?? 'email',
      emailVerified: fields.emailVerified ?? 'emailVerified',
      passwordHash: fields.passwordHash ?? 'passwordHash',
      deletedAt: fields.deletedAt === undefined ? 'deletedAt' : fields.deletedAt,
    };

    this.selectUser = {
      ...options.select,
      [this.f.id]: true,
      [this.f.email]: true,
      [this.f.emailVerified]: true,
    };

    this.selectWithHash = { ...this.selectUser, [this.f.passwordHash]: true };

    if (fields.pendingActions) {
      const column = fields.pendingActions;

      this.actionsColumn = column;
      this.findPendingActions = (id) => this.readActions(column, id);

      this.addPendingAction = (id, action) =>
        this.moveAction(column, id, action, 'add') as Promise<AddPendingActionResult>;

      this.removePendingAction = (id, action) =>
        this.moveAction(column, id, action, 'remove') as Promise<RemovePendingActionResult>;
    }

    if (!fields.disabledAt) return;

    const columns: DisabledColumns = {
      at: fields.disabledAt,
      reason: fields.disabledReason ?? 'disabledReason',
      by: fields.disabledBy ?? 'disabledBy',
      ref: fields.disabledRef ?? null,
    };

    this.disabledColumns = columns;

    this.findDisabled = (id) => this.readDisabled(columns, id);
    this.disableAccount = (id, state) => this.writeDisabled(columns, id, state);
    this.enableAccount = (id) => this.clearDisabled(columns, id);
    this.findAccountState = (id) => this.readAccountState(columns, id);

    // The deletion flows bind every state they write to its request id.
    if (columns.ref !== null)
      this.transitionDisabled = (id, from, to) => this.moveDisabled(columns, id, from, to);
  }

  /** The columns a disabled state is read from. */
  private disabledSelect(c: DisabledColumns): Record<string, true> {
    return { [c.at]: true, [c.reason]: true, [c.by]: true, ...(c.ref ? { [c.ref]: true } : {}) };
  }

  /** The columns a state writes (null clears them), its request id with `fields.disabledRef`. */
  private disabledData(c: DisabledColumns, state: DisabledAccount | null): Record<string, unknown> {
    const ref = c.ref ? { [c.ref]: state?.ref ?? null } : {};

    return state
      ? {
          [c.at]: new Date(state.disabledAt),
          [c.reason]: state.reason,
          [c.by]: state.actor,
          ...ref,
        }
      : { [c.at]: null, [c.reason]: null, [c.by]: null, ...ref };
  }

  /** The disabled columns of a row as the port's state, or null when clear. */
  private toDisabled(c: DisabledColumns, row: UserRow): DisabledAccount | null {
    const at = row[c.at];

    if (!(at instanceof Date)) return null;

    const reason = row[c.reason];
    const by = row[c.by];
    const ref = c.ref ? row[c.ref] : null;

    return {
      disabledAt: at.getTime(),
      reason: typeof reason === 'string' ? reason : '',
      actor: typeof by === 'string' ? by : null,
      ...(typeof ref === 'string' ? { ref } : {}),
    };
  }

  private async readDisabled(c: DisabledColumns, id: string): Promise<DisabledAccount | null> {
    const row = (await this.options.delegate.findFirst({
      where: this.live({ [this.f.id]: id, [c.at]: { not: null } }),
      select: this.disabledSelect(c),
    })) as UserRow | null;

    return row ? this.toDisabled(c, row) : null;
  }

  /**
   * One read: null when there is no live user, else its disabled state and,
   * with `fields.pendingActions`, its pending actions.
   */
  private async readAccountState(c: DisabledColumns, id: string): Promise<AccountState | null> {
    const actions = this.actionsColumn;

    const row = (await this.options.delegate.findFirst({
      where: this.live({ [this.f.id]: id }),
      select: {
        [this.f.id]: true,
        ...this.disabledSelect(c),
        ...(actions ? { [actions]: true } : {}),
      },
    })) as UserRow | null;

    if (!row) return null;

    const disabled = this.toDisabled(c, row);

    return actions ? { disabled, pendingActions: parseActions(row[actions]) } : { disabled };
  }

  /** The live user's pending actions, or null when there is no live user. */
  private async readActions(column: string, id: string): Promise<readonly string[] | null> {
    const row = (await this.options.delegate.findFirst({
      where: this.live({ [this.f.id]: id }),
      select: { [this.f.id]: true, [column]: true },
    })) as UserRow | null;

    return row ? parseActions(row[column]) : null;
  }

  /**
   * Adds or removes one action: a compare-and-set on the column's stored
   * value (the value read is in the `where` of the same UPDATE), so a write
   * that raced another one of the column changes no row and is tried again
   * on the new value, after a short jittered pause. A write conflict
   * (P2034, at REPEATABLE READ or SERIALIZABLE) counts as a lost try.
   * Nothing is written when the action is already in (or already out of)
   * the list. Throws after `ACTION_WRITE_TRIES` lost tries.
   */
  private async moveAction(
    column: string,
    id: string,
    action: string,
    move: 'add' | 'remove',
  ): Promise<AddPendingActionResult | RemovePendingActionResult> {
    for (let attempt = 1; attempt <= ACTION_WRITE_TRIES; attempt += 1) {
      const row = (await this.options.delegate.findFirst({
        where: this.live({ [this.f.id]: id }),
        select: { [this.f.id]: true, [column]: true },
      })) as UserRow | null;

      if (!row) return 'missing';

      const stored = row[column];
      const current = parseActions(stored);
      const has = current.includes(action);

      if (move === 'add' ? has : !has) return 'already';

      const next =
        move === 'add'
          ? parseActions([...current, action].join(' '))
          : current.filter((name) => name !== action);

      try {
        const written = await this.guardedUpdate('pending actions', {
          where: this.live({
            [this.f.id]: id,
            [column]: typeof stored === 'string' ? stored : null,
          }),
          data: { [column]: formatActions(next) },
        });

        if (written) return move === 'add' ? 'added' : 'removed';
      } catch (error) {
        if (prismaCode(error) !== P2034) throw error;
      }

      if (attempt < ACTION_WRITE_TRIES) await actionBackoff(attempt);
    }

    throw new Error('PrismaUserStore: the pending actions kept changing under the write');
  }

  /**
   * A compare-and-set on the stored reason and request id: `from` null
   * matches an open account, a state matches a disabled one with that reason
   * and that id (null: no id). On no write, whether the user is there at all.
   */
  private async moveDisabled(
    c: DisabledColumns,
    id: string,
    from: DisabledFrom | null,
    to: DisabledAccount | null,
  ): Promise<DisabledTransitionResult> {
    const guard = from === null ? { [c.at]: null } : this.disabledGuard(c, from);

    const written = await this.guardedUpdate('disabled state', {
      where: this.live({ [this.f.id]: id, ...guard }),
      data: this.disabledData(c, to),
    });

    if (written) return 'done';

    return (await this.exists(id)) ? 'stale' : 'missing';
  }

  /**
   * The stored state `from` names: its reason and its request id. A row
   * disabled outside the library may hold no reason: it reads as ''
   * (`toDisabled`), so '' matches a NULL reason too.
   */
  private disabledGuard(c: DisabledColumns, from: DisabledFrom): Record<string, unknown> {
    const reason =
      from.reason === ''
        ? { OR: [{ [c.reason]: '' }, { [c.reason]: null }] }
        : { [c.reason]: from.reason };

    return {
      [c.at]: { not: null },
      ...reason,
      ...(c.ref ? { [c.ref]: from.ref } : {}),
    };
  }

  /** A compare-and-set on the state being clear; on no write, whether the user is there at all. */
  private async writeDisabled(
    c: DisabledColumns,
    id: string,
    state: DisabledAccount,
  ): Promise<DisableAccountResult> {
    const written = await this.guardedUpdate('disabled state', {
      where: this.live({ [this.f.id]: id, [c.at]: null }),
      data: this.disabledData(c, state),
    });

    if (written) return 'disabled';

    return (await this.exists(id)) ? 'already' : 'missing';
  }

  private async clearDisabled(c: DisabledColumns, id: string): Promise<EnableAccountResult> {
    const cleared = await this.guardedUpdate('disabled state', {
      where: this.live({ [this.f.id]: id, [c.at]: { not: null } }),
      data: this.disabledData(c, null),
    });

    if (cleared) return 'enabled';

    return (await this.exists(id)) ? 'already' : 'missing';
  }

  private async exists(id: string): Promise<boolean> {
    const row: unknown = await this.options.delegate.findFirst({
      where: this.live({ [this.f.id]: id }),
      select: { [this.f.id]: true },
    });

    return row !== null && row !== undefined;
  }

  private live(where: Record<string, unknown>): Record<string, unknown> {
    return this.f.deletedAt ? { ...where, [this.f.deletedAt]: null } : where;
  }

  /** `live`, narrowed by the app's `writeWhere` for a credential write. */
  private writable(where: Record<string, unknown>): Record<string, unknown> {
    const live = this.live(where);

    // A fresh copy per write: an extension that changes this call's `where`
    // cannot change the next one.
    return this.writeWhere ? { AND: [live, freshWhere(this.writeWhere)] } : live;
  }

  private toUser(row: UserRow): U {
    if (this.options.toUser) return this.options.toUser(row);

    return {
      id: String(row[this.f.id]),
      email: String(row[this.f.email]),
      emailVerified: Boolean(row[this.f.emailVerified]),
    } as U;
  }

  private withHash(row: UserRow | null): WithPasswordHash<U> | null {
    if (!row) return null;

    const hash = row[this.f.passwordHash];

    return { ...this.toUser(row), passwordHash: typeof hash === 'string' ? hash : null };
  }

  async findCredentialByEmail(email: NormalizedEmail): Promise<WithPasswordHash<U> | null> {
    const row = (await this.options.delegate.findFirst({
      where: this.live({ [this.f.email]: email }),
      select: this.selectWithHash,
    })) as UserRow | null;

    return this.withHash(row);
  }

  async findCredentialById(id: string): Promise<WithPasswordHash<U> | null> {
    const row = (await this.options.delegate.findFirst({
      where: this.live({ [this.f.id]: id }),
      select: this.selectWithHash,
    })) as UserRow | null;

    return this.withHash(row);
  }

  async findById(id: string): Promise<U | null> {
    const row = (await this.options.delegate.findFirst({
      where: this.live({ [this.f.id]: id }),
      select: this.selectUser,
    })) as UserRow | null;

    return row ? this.toUser(row) : null;
  }

  /**
   * Inserts the user, or answers null when the address (or another unique
   * column) is taken.
   *
   * Where Prisma accepts `createManyAndReturn` with `skipDuplicates`
   * (PostgreSQL and CockroachDB), a taken address is an insert that skips the
   * duplicate and returns no row, not a failed statement. A failed statement
   * makes the driver's next query on that pool slower (about 3 ms measured on
   * PostgreSQL through `@prisma/adapter-pg`), and at sign-up that next query
   * would tell a taken address from a new one.
   *
   * Everywhere else it uses `create` and reads a unique violation (P2002) as
   * taken: on a delegate without `createManyAndReturn` (MySQL, SQL Server),
   * and when Prisma refuses the bulk insert with a validation error, which it
   * does on SQLite (no `skipDuplicates`) and for a `createData` with nested
   * writes or relation fields (a bulk insert takes plain columns only). That
   * refusal happens in the client, before any statement, and the store
   * remembers it, so later sign-ups go straight to `create`.
   */
  async create(input: { email: NormalizedEmail; passwordHash: string | null }): Promise<U | null> {
    const data = {
      ...this.options.createData?.(input),
      [this.f.email]: input.email,
      [this.f.passwordHash]: input.passwordHash,
    };

    if (this.bulkInsert && this.options.delegate.createManyAndReturn) {
      try {
        const rows = (await this.options.delegate.createManyAndReturn({
          data: [data],
          skipDuplicates: true,
          select: this.selectUser,
        })) as UserRow[];

        const [row] = rows;

        return row ? this.toUser(row) : null;
      } catch (error) {
        if (!isValidationError(error)) throw withoutPrismaMessage(error, 'insert');

        this.bulkInsert = false;

        // No error text: a Prisma validation message prints the whole call,
        // the new user's password hash included.
        void warn(
          this.options.logger,
          'Prisma user store: the skipped insert was refused, so sign-up uses create from now on',
        );
      }
    }

    try {
      const row = (await this.options.delegate.create({
        data,
        select: this.selectUser,
      })) as UserRow;

      return this.toUser(row);
    } catch (error) {
      if (prismaCode(error) === P2002) return null;

      throw withoutPrismaMessage(error, 'insert');
    }
  }

  async setPasswordHash(
    id: string,
    passwordHash: string,
    options: { readonly expected?: string | null; readonly email?: NormalizedEmail } = {},
  ): Promise<boolean> {
    // With `expected` (and `email`), the hash (and address) checks are part of
    // the same UPDATE: a compare-and-set. A null `expected` is `IS NULL`.
    const guard = {
      ...(options.expected === undefined ? {} : { [this.f.passwordHash]: options.expected }),
      ...(options.email === undefined ? {} : { [this.f.email]: options.email }),
    };

    return this.guardedUpdate('password hash', {
      where: this.writable({ [this.f.id]: id, ...guard }),
      data: { [this.f.passwordHash]: passwordHash },
    });
  }

  async markEmailVerified(id: string, email: NormalizedEmail): Promise<boolean> {
    return this.guardedUpdate('verified mark', {
      where: this.writable({ [this.f.id]: id, [this.f.email]: email }),
      data: { [this.f.emailVerified]: true },
    });
  }

  async changeEmail(
    id: string,
    change: {
      readonly from: NormalizedEmail;
      readonly to: NormalizedEmail;
      readonly clearPassword?: boolean;
    },
  ): Promise<EmailChangeResult> {
    // The old address is in the WHERE of the same UPDATE (a compare-and-set),
    // and the unique index on the email column refuses a taken address. A
    // revert (`clearPassword`) only takes access away, so `writeWhere` does
    // not hold it back.
    const where = { [this.f.id]: id, [this.f.email]: change.from };

    try {
      const { count } = await this.options.delegate.updateMany({
        where: change.clearPassword ? this.live(where) : this.writable(where),
        data: {
          [this.f.email]: change.to,
          [this.f.emailVerified]: true,
          ...(change.clearPassword ? { [this.f.passwordHash]: null } : {}),
        },
      });

      return count > 0 ? 'changed' : 'stale';
    } catch (error) {
      if (prismaCode(error) === P2002) return 'taken';

      throw withoutPrismaMessage(error, 'email change');
    }
  }

  /**
   * Why `deleteUser` would throw for this setup, or null: a tombstone needs
   * the `deletedAt` column, a hard delete a delegate with `deleteMany`. The
   * deletion flows ask before writing anything.
   */
  deleteUserProblem(options: { readonly tombstone: boolean }): string | null {
    if (options.tombstone)
      return this.f.deletedAt
        ? null
        : 'PrismaUserStore: a tombstone needs the deletedAt column (fields.deletedAt)';

    return typeof this.options.delegate.deleteMany === 'function'
      ? null
      : 'PrismaUserStore: deleteUser needs a delegate with deleteMany';
  }

  /**
   * Deletes the live row in one `deleteMany` guarded on the id (and on not
   * being soft-deleted), or with `tombstone` soft-deletes it in one
   * `updateMany`: `deletedAt` set, the address replaced, the password hash,
   * the disabled state and the pending actions cleared; every other column
   * stays. The `deletedAt` time is the one the core passes (its clock). A
   * tombstone needs the `deletedAt` column (`fields.deletedAt` not null).
   */
  async deleteUser(id: string, options: DeleteUserOptions = {}): Promise<DeleteUserResult> {
    const where = this.live({ [this.f.id]: id });

    const problem = this.deleteUserProblem({ tombstone: options.tombstone !== undefined });

    if (problem) throw new Error(problem);

    if (options.tombstone) {
      const deletedAt = this.f.deletedAt as string;

      const written = await this.guardedUpdate('tombstone', {
        where,
        data: {
          [deletedAt]: new Date(options.tombstone.deletedAt),
          [this.f.email]: options.tombstone.email,
          [this.f.passwordHash]: null,
          ...this.clearedDisabled(),
          ...(this.actionsColumn ? { [this.actionsColumn]: null } : {}),
        },
      });

      return written ? 'deleted' : 'missing';
    }

    // Checked above (`deleteUserProblem`); called on the delegate, which
    // Prisma needs as `this`.
    const delegate = this.options.delegate as Required<PrismaUserDelegate>;

    try {
      const { count } = await delegate.deleteMany({ where });

      return count > 0 ? 'deleted' : 'missing';
    } catch (error) {
      throw withoutPrismaMessage(error, 'user delete');
    }
  }

  /** The disabled state's columns set to null, when the store has them. */
  private clearedDisabled(): Record<string, unknown> {
    const c = this.disabledColumns;

    return c ? this.disabledData(c, null) : {};
  }

  /** One guarded `updateMany`; true when it changed a row. Prisma's message never leaves. */
  private async guardedUpdate(
    write: string,
    args: { where: Record<string, unknown>; data: Record<string, unknown> },
  ): Promise<boolean> {
    try {
      const { count } = await this.options.delegate.updateMany(args);

      return count > 0;
    } catch (error) {
      throw withoutPrismaMessage(error, write);
    }
  }
}
