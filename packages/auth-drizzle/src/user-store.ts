/**
 * The `UserStore` on your Drizzle user table. Every credential write is one
 * guarded UPDATE whose WHERE carries the guard (live row, the expected hash
 * or address, your `writeWhere`), checked by the rows it returned. Sign-up is
 * an INSERT ... ON CONFLICT DO NOTHING, so a taken address is an insert that
 * returned no row, never a failed statement.
 */
import {
  and,
  eq,
  getTableColumns,
  is,
  isNotNull,
  isNull,
  or,
  sql,
  SQL,
  type AnyColumn,
  type SQLWrapper,
} from 'drizzle-orm';
import { getTableConfig, type PgColumn, type PgTable } from 'drizzle-orm/pg-core';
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
  NormalizedEmail,
  RemovePendingActionResult,
  UserStore,
  WithPasswordHash,
} from '@noctcore/auth';
import type { AuthDrizzleDatabase } from './database';
import { guarded, sqlState, UNIQUE_VIOLATION, withoutStatement } from './errors';

const STORE = 'user store';

/** The columns of your user table the store reads and writes. */
export interface DrizzleUserColumns {
  readonly id: PgColumn;
  readonly email: PgColumn;
  readonly emailVerified: PgColumn;
  readonly passwordHash: PgColumn;
  /** A nullable timestamp marking soft deletion; `null` to disable soft deletion. */
  readonly deletedAt: PgColumn | null;
  /**
   * A nullable timestamp marking an account `auth.accounts.disable` closed
   * (`authDisabledColumns()`). Off unless mapped: map it to give the store
   * the disabled state, with `disabledReason` and `disabledBy` beside it.
   */
  readonly disabledAt?: PgColumn;
  /** The nullable text column of the app's reason code. Default: the table's `disabledReason`. */
  readonly disabledReason?: PgColumn;
  /** The nullable text column of who disabled the account. Default: the table's `disabledBy`. */
  readonly disabledBy?: PgColumn;
  /**
   * The nullable text column of the id of a deletion request or erasure
   * (account deletion; `authDeletionColumns()` adds it). Off unless mapped,
   * with `disabledAt` mapped too: the store never reads or writes it
   * otherwise, and then has no `transitionDisabled`, which the deletion flows
   * need.
   */
  readonly disabledRef?: PgColumn;
  /**
   * The nullable text column of the account's pending actions
   * (`auth.accounts.requireAction`; `authPendingActionsColumns()` adds it):
   * the names joined by single spaces, null for none. Off unless mapped:
   * map it to give the store `findPendingActions`, `addPendingAction` and
   * `removePendingAction`.
   */
  readonly pendingActions?: PgColumn;
}

/** The stored pending actions as a list: sorted, each once; null and '' read as none. */
function parseActions(value: unknown): readonly string[] {
  if (typeof value !== 'string' || value === '') return [];

  return [...new Set(value.split(' ').filter((name) => name !== ''))].sort();
}

/** The stored pending actions as a SQL text array ('' for none, dropped by the callers). */
function storedNames(column: PgColumn): SQL {
  return sql`string_to_array(coalesce(${column}, ''), ' ')`;
}

/** The columns of the disabled state, when the store has it. */
interface DisabledColumns {
  readonly at: PgColumn;
  readonly reason: PgColumn;
  readonly by: PgColumn;
  /** The request id column; null on a table without one. */
  readonly ref: PgColumn | null;
}

export interface DrizzleUserStoreOptions<U extends AuthUser> {
  /** Your Drizzle database (node-postgres or postgres.js). */
  readonly db: AuthDrizzleDatabase;
  /** Your user table. */
  readonly table: PgTable;
  /**
   * The column map, for a table whose columns are not the `authUserColumns()`
   * keys: `{ passwordHash: users.password, deletedAt: null }`. Each column
   * left out is the table's column of that key (`table.id`, `table.email`,
   * `table.emailVerified`, `table.passwordHash`, `table.deletedAt`). Every
   * column must belong to `table`, and the password hash column must be none
   * of the others and none of `select`'s: the store refuses the map otherwise.
   */
  readonly columns?: Partial<DrizzleUserColumns>;
  /**
   * Extra columns of `table` to read for your user type, by the key `toUser`
   * reads them under. Never the password hash column.
   */
  readonly select?: Readonly<Record<string, PgColumn>>;
  /** Maps a row (`id`, `email`, `emailVerified` plus `select`) to your user type. */
  readonly toUser?: (row: Record<string, unknown>) => U;
  /**
   * Extra values for required columns of a new user (a tenant, a display
   * name), keyed by your table's property keys as in `db.insert(table).values()`.
   */
  readonly createData?: (input: { email: NormalizedEmail }) => Record<string, unknown>;
  /**
   * A Drizzle condition a row must also match to take a credential write: a
   * new password hash, a verified mark and an email change. For an app that
   * closes accounts on a column of its own, such as `isNull(users.closedAt)`:
   * it is part of the same UPDATE, so an account closed after your hooks ran
   * still refuses the write. Reads, login and an email revert (which only
   * takes access away) are left alone. Combined with the store's own
   * conditions through AND, so it can narrow a write but never widen it.
   */
  readonly writeWhere?: SQLWrapper;
  /**
   * The store requires the email to be unique across the whole table: two
   * sign-ups of one address at once are decided by that index (the loser's
   * INSERT conflicts and returns no row), and every lookup is by the email
   * alone. The store reads it from your Drizzle definition, not from the
   * database: `.unique()`, a `unique()` or `uniqueIndex()` on the email
   * alone, or the email as the primary key. It refuses a table without one,
   * and does not count a key over the email and another column (a
   * `(tenant, email)` key lets one address sign up once per tenant, and a
   * lookup by email could then find either account) or a partial unique
   * index (`.where(...)`), which leaves some rows unchecked.
   *
   * Set this only when an index that makes the email alone unique exists in
   * the database but not in the Drizzle table, such as a unique index on
   * `lower(email)` created by hand. Setting it for a per-tenant or partial
   * key breaks the store's guarantees.
   */
  readonly emailUniqueInDatabase?: boolean;
}

type Row = Record<string, unknown>;

/** The disabled columns of a row (`at`, `reason`, `by`) as the port's state, or null when clear. */
function toDisabled(row: Row): DisabledAccount | null {
  const { at, reason, by, ref } = row;

  if (!(at instanceof Date)) return null;

  return {
    disabledAt: at.getTime(),
    reason: typeof reason === 'string' ? reason : '',
    actor: typeof by === 'string' ? by : null,
    ...(typeof ref === 'string' ? { ref } : {}),
  };
}

/** The `UserStore` on your Drizzle user table. */
export class DrizzleUserStore<U extends AuthUser = AuthUser> implements UserStore<U> {
  private readonly db: AuthDrizzleDatabase;
  private readonly table: PgTable;
  private readonly c: DrizzleUserColumns;
  /** The property key of each mapped column, for `values()` and `set()`. */
  private readonly key: (column: PgColumn) => string;
  private readonly selectUser: Record<string, PgColumn>;
  private readonly selectWithHash: Record<string, PgColumn>;
  private readonly writeWhere: SQLWrapper | undefined;

  /** Set only with `columns.disabledAt`: the disabled state (`auth.accounts`). */
  readonly findDisabled?: (id: string) => Promise<DisabledAccount | null>;
  readonly disableAccount?: (id: string, state: DisabledAccount) => Promise<DisableAccountResult>;
  readonly enableAccount?: (id: string) => Promise<EnableAccountResult>;
  readonly transitionDisabled?: (
    id: string,
    from: DisabledFrom | null,
    to: DisabledAccount | null,
  ) => Promise<DisabledTransitionResult>;
  readonly findAccountState?: (id: string) => Promise<AccountState | null>;
  /** Set only with `columns.pendingActions`: the account's pending actions. */
  readonly findPendingActions?: (id: string) => Promise<readonly string[] | null>;
  readonly addPendingAction?: (id: string, action: string) => Promise<AddPendingActionResult>;
  readonly removePendingAction?: (id: string, action: string) => Promise<RemovePendingActionResult>;

  constructor(private readonly options: DrizzleUserStoreOptions<U>) {
    this.db = options.db;
    this.table = options.table;

    const own = getTableColumns(options.table) as Record<string, PgColumn>;
    const keys = new Map(Object.entries(own).map(([key, column]) => [column, key]));
    const map = options.columns ?? {};

    const pick = (name: keyof DrizzleUserColumns): PgColumn => {
      const column = map[name] ?? own[name];

      if (!column)
        throw new TypeError(
          `DrizzleUserStore: the table has no "${name}" column; map it in columns.${name}`,
        );

      return column;
    };

    this.c = {
      id: pick('id'),
      email: pick('email'),
      emailVerified: pick('emailVerified'),
      passwordHash: pick('passwordHash'),
      deletedAt: map.deletedAt === null ? null : pick('deletedAt'),
      ...(map.disabledAt
        ? {
            disabledAt: map.disabledAt,
            disabledReason: pick('disabledReason'),
            disabledBy: pick('disabledBy'),
            ...(map.disabledRef ? { disabledRef: map.disabledRef } : {}),
          }
        : {}),
      ...(map.pendingActions ? { pendingActions: map.pendingActions } : {}),
    };

    const select = options.select ?? {};

    for (const [name, column] of [
      ...Object.entries(this.c),
      ...Object.entries(select).map(([k, v]) => [`select.${k}`, v] as const),
    ]) {
      if (column !== null && !keys.has(column as PgColumn))
        throw new TypeError(`DrizzleUserStore: ${name} is not a column of the user table`);
    }

    // Every mapped column was found in `keys` above.
    this.key = (column) => keys.get(column) as string;
    this.writeWhere = checkWriteWhere(options.writeWhere);

    refuseSelectedHash(this.c, select);

    if (options.emailUniqueInDatabase !== true) requireUniqueEmail(options.table, this.c.email);

    this.selectUser = {
      ...select,
      id: this.c.id,
      email: this.c.email,
      emailVerified: this.c.emailVerified,
    };

    this.selectWithHash = { ...this.selectUser, passwordHash: this.c.passwordHash };

    const actions = this.c.pendingActions;

    if (actions) {
      this.findPendingActions = (id) => this.readActions(actions, id);
      this.addPendingAction = (id, action) => this.addAction(actions, id, action);
      this.removePendingAction = (id, action) => this.removeAction(actions, id, action);
    }

    const { disabledAt, disabledReason, disabledBy, disabledRef } = this.c;

    if (!disabledAt || !disabledReason || !disabledBy) return;

    const columns: DisabledColumns = {
      at: disabledAt,
      reason: disabledReason,
      by: disabledBy,
      ref: disabledRef ?? null,
    };

    this.findDisabled = (id) => this.readDisabled(columns, id);
    this.disableAccount = (id, state) => this.writeDisabled(columns, id, state);
    this.enableAccount = (id) => this.clearDisabled(columns, id);
    this.findAccountState = (id) => this.readAccountState(columns, id);

    // The deletion flows bind every state they write to its request id.
    const { ref } = columns;

    if (ref)
      this.transitionDisabled = (id, from, to) => this.moveDisabled(columns, ref, id, from, to);
  }

  /** The columns a disabled state is read from. */
  private disabledFields(c: DisabledColumns): Record<string, PgColumn> {
    return { at: c.at, reason: c.reason, by: c.by, ...(c.ref ? { ref: c.ref } : {}) };
  }

  /** The values a state writes (null clears them), its request id with the column. */
  private disabledValues(
    c: DisabledColumns,
    state: DisabledAccount | null,
  ): Record<string, unknown> {
    return {
      [this.key(c.at)]: state ? new Date(state.disabledAt) : null,
      [this.key(c.reason)]: state ? state.reason : null,
      [this.key(c.by)]: state ? state.actor : null,
      ...(c.ref ? { [this.key(c.ref)]: state?.ref ?? null } : {}),
    };
  }

  private async readDisabled(c: DisabledColumns, id: string): Promise<DisabledAccount | null> {
    const row = await this.findOne(
      this.disabledFields(c),
      this.live(eq(this.c.id, id), isNotNull(c.at)),
    );

    return row ? toDisabled(row) : null;
  }

  /**
   * One read: null when there is no live user, else its disabled state and,
   * with `columns.pendingActions`, its pending actions.
   */
  private async readAccountState(c: DisabledColumns, id: string): Promise<AccountState | null> {
    const actions = this.c.pendingActions;

    const row = await this.findOne(
      { id: this.c.id, ...this.disabledFields(c), ...(actions ? { actions } : {}) },
      this.live(eq(this.c.id, id)),
    );

    if (!row) return null;

    const disabled = toDisabled(row);

    return actions ? { disabled, pendingActions: parseActions(row['actions']) } : { disabled };
  }

  /** The live user's pending actions, or null when there is no live user. */
  private async readActions(column: PgColumn, id: string): Promise<readonly string[] | null> {
    const row = await this.findOne(
      { id: this.c.id, actions: column },
      this.live(eq(this.c.id, id)),
    );

    return row ? parseActions(row['actions']) : null;
  }

  /**
   * Adds one action in one UPDATE: the new list is computed from the row's
   * value in the SET, and the WHERE takes only a row without the action, so
   * concurrent writes of the row queue on its lock and each sees the last
   * one's list (READ COMMITTED). On no row, whether the user is there at all.
   */
  private async addAction(
    column: PgColumn,
    id: string,
    action: string,
  ): Promise<AddPendingActionResult> {
    const names = storedNames(column);

    const written = await this.update(
      'pending actions',
      {
        [this.key(column)]:
          sql`(select string_agg(name, ' ' order by name collate "C") from (select unnest(${names}) union select ${action}::text) as t(name) where name <> '')`,
      },
      this.live(eq(this.c.id, id), sql`not (${action}::text = any(${names}))`),
    );

    if (written) return 'added';

    return (await this.exists(id)) ? 'already' : 'missing';
  }

  /**
   * Takes one action off in one UPDATE, the other actions kept from the
   * row's value in the SET (null once none is left); the WHERE takes only a
   * row with the action. On no row, whether the user is there at all.
   */
  private async removeAction(
    column: PgColumn,
    id: string,
    action: string,
  ): Promise<RemovePendingActionResult> {
    const names = storedNames(column);

    const written = await this.update(
      'pending actions',
      {
        [this.key(column)]:
          sql`(select string_agg(name, ' ' order by name collate "C") from (select distinct unnest(${names})) as t(name) where name <> '' and name <> ${action}::text)`,
      },
      this.live(eq(this.c.id, id), sql`${action}::text = any(${names})`),
    );

    if (written) return 'removed';

    return (await this.exists(id)) ? 'already' : 'missing';
  }

  /**
   * A compare-and-set on the stored reason and request id: `from` null
   * matches an open account, a state matches a disabled one with that reason
   * and that id (null: no id). On no write, whether the user is there at all.
   */
  private async moveDisabled(
    c: DisabledColumns,
    ref: PgColumn,
    id: string,
    from: DisabledFrom | null,
    to: DisabledAccount | null,
  ): Promise<DisabledTransitionResult> {
    // A row disabled outside the library may hold no reason: it reads as ''
    // (`toDisabled`), so '' matches a NULL reason too.
    const guard =
      from === null
        ? isNull(c.at)
        : and(
            isNotNull(c.at),
            from.reason === '' ? or(eq(c.reason, ''), isNull(c.reason)) : eq(c.reason, from.reason),
            from.ref === null ? isNull(ref) : eq(ref, from.ref),
          );

    const written = await this.update(
      'disabled state',
      this.disabledValues(c, to),
      this.live(eq(this.c.id, id), guard),
    );

    if (written) return 'done';

    return (await this.exists(id)) ? 'stale' : 'missing';
  }

  /** A compare-and-set on the state being clear; on no write, whether the user is there at all. */
  private async writeDisabled(
    c: DisabledColumns,
    id: string,
    state: DisabledAccount,
  ): Promise<DisableAccountResult> {
    const written = await this.update(
      'disabled state',
      this.disabledValues(c, state),
      this.live(eq(this.c.id, id), isNull(c.at)),
    );

    if (written) return 'disabled';

    return (await this.exists(id)) ? 'already' : 'missing';
  }

  private async clearDisabled(c: DisabledColumns, id: string): Promise<EnableAccountResult> {
    const cleared = await this.update(
      'disabled state',
      this.disabledValues(c, null),
      this.live(eq(this.c.id, id), isNotNull(c.at)),
    );

    if (cleared) return 'enabled';

    return (await this.exists(id)) ? 'already' : 'missing';
  }

  private async exists(id: string): Promise<boolean> {
    return (await this.findOne({ id: this.c.id }, this.live(eq(this.c.id, id)))) !== undefined;
  }

  /** The condition plus "not soft-deleted". */
  private live(...conditions: (SQL | undefined)[]): SQL | undefined {
    return and(...conditions, this.c.deletedAt ? isNull(this.c.deletedAt) : undefined);
  }

  /** `live`, narrowed by the app's `writeWhere`, for a credential write. */
  private writable(...conditions: (SQL | undefined)[]): SQL | undefined {
    return and(this.live(...conditions), this.writeWhere?.getSQL());
  }

  private toUser(row: Row): U {
    if (this.options.toUser) return this.options.toUser(row);

    return {
      id: String(row['id']),
      email: String(row['email']),
      emailVerified: Boolean(row['emailVerified']),
    } as U;
  }

  private withHash(row: Row | undefined): WithPasswordHash<U> | null {
    if (!row) return null;

    // The hash never reaches `toUser`: it is added to what that returns.
    const { passwordHash: hash, ...rest } = row;

    return { ...this.toUser(rest), passwordHash: typeof hash === 'string' ? hash : null };
  }

  private async findOne(selection: Record<string, PgColumn>, where: SQL | undefined) {
    const rows = await guarded(STORE, 'lookup', () =>
      this.db.select(selection).from(this.table).where(where).limit(1),
    );

    return rows[0] as Row | undefined;
  }

  async findCredentialByEmail(email: NormalizedEmail): Promise<WithPasswordHash<U> | null> {
    return this.withHash(
      await this.findOne(this.selectWithHash, this.live(eq(this.c.email, email))),
    );
  }

  async findCredentialById(id: string): Promise<WithPasswordHash<U> | null> {
    return this.withHash(await this.findOne(this.selectWithHash, this.live(eq(this.c.id, id))));
  }

  async findById(id: string): Promise<U | null> {
    const row = await this.findOne(this.selectUser, this.live(eq(this.c.id, id)));

    return row ? this.toUser(row) : null;
  }

  /**
   * Inserts the user, or answers null when the address (or another unique
   * column) is taken. ON CONFLICT DO NOTHING makes a taken address an insert
   * that returns no row: a failed statement would cost the pool's next query
   * time, and at sign-up that time would tell a taken address from a new one.
   */
  async create(input: { email: NormalizedEmail; passwordHash: string | null }): Promise<U | null> {
    const values = {
      ...this.options.createData?.(input),
      [this.key(this.c.email)]: input.email,
      [this.key(this.c.passwordHash)]: input.passwordHash,
    };

    const rows = await guarded(STORE, 'insert', () =>
      this.db
        .insert(this.table)
        .values(values as never)
        .onConflictDoNothing()
        .returning(this.selectUser),
    );

    const row = rows[0] as Row | undefined;

    return row ? this.toUser(row) : null;
  }

  async setPasswordHash(
    id: string,
    passwordHash: string,
    options: { readonly expected?: string | null; readonly email?: NormalizedEmail } = {},
  ): Promise<boolean> {
    const { expected, email } = options;

    // With `expected` (and `email`), the hash (and address) checks are part
    // of the same UPDATE: a compare-and-set.
    const guard =
      expected === undefined
        ? undefined
        : expected === null
          ? isNull(this.c.passwordHash)
          : eq(this.c.passwordHash, expected);

    const sameAddress = email === undefined ? undefined : eq(this.c.email, email);

    return this.update(
      'password hash write',
      { [this.key(this.c.passwordHash)]: passwordHash },
      this.writable(eq(this.c.id, id), guard, sameAddress),
    );
  }

  async markEmailVerified(id: string, email: NormalizedEmail): Promise<boolean> {
    return this.update(
      'verified mark',
      { [this.key(this.c.emailVerified)]: true },
      this.writable(eq(this.c.id, id), eq(this.c.email, email)),
    );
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
    const match = [eq(this.c.id, id), eq(this.c.email, change.from)];

    try {
      const changed = await this.update(
        'email change',
        {
          [this.key(this.c.email)]: change.to,
          [this.key(this.c.emailVerified)]: true,
          ...(change.clearPassword ? { [this.key(this.c.passwordHash)]: null } : {}),
        },
        change.clearPassword ? this.live(...match) : this.writable(...match),
        false,
      );

      return changed ? 'changed' : 'stale';
    } catch (error) {
      if (sqlState(error) === UNIQUE_VIOLATION) return 'taken';

      throw withoutStatement(error, STORE, 'email change');
    }
  }

  /**
   * Why `deleteUser` would throw for this setup, or null: a tombstone needs
   * the `deletedAt` column. The deletion flows ask before writing anything.
   */
  deleteUserProblem(options: { readonly tombstone: boolean }): string | null {
    return options.tombstone && !this.c.deletedAt
      ? 'DrizzleUserStore: a tombstone needs the deletedAt column'
      : null;
  }

  /**
   * Deletes the live row in one guarded DELETE, or with `tombstone`
   * soft-deletes it in one guarded UPDATE: `deletedAt` set (to the time the
   * core passes, from its clock), the address replaced, the password hash,
   * the disabled state and the pending actions cleared; every other column
   * stays. A tombstone needs the `deletedAt` column (`columns.deletedAt` not
   * null).
   */
  async deleteUser(id: string, options: DeleteUserOptions = {}): Promise<DeleteUserResult> {
    const where = this.live(eq(this.c.id, id));

    if (options.tombstone) {
      const { deletedAt, disabledAt, disabledReason, disabledBy, disabledRef, pendingActions } =
        this.c;

      if (!deletedAt) throw new TypeError(this.deleteUserProblem({ tombstone: true }) as string);

      const cleared = [disabledAt, disabledReason, disabledBy, disabledRef, pendingActions].filter(
        (column): column is PgColumn => column !== undefined,
      );

      const written = await this.update(
        'tombstone',
        {
          [this.key(deletedAt)]: new Date(options.tombstone.deletedAt),
          [this.key(this.c.email)]: options.tombstone.email,
          [this.key(this.c.passwordHash)]: null,
          ...Object.fromEntries(cleared.map((column) => [this.key(column), null])),
        },
        where,
      );

      return written ? 'deleted' : 'missing';
    }

    const rows = await guarded(STORE, 'user delete', () =>
      this.db.delete(this.table).where(where).returning({ id: this.c.id }),
    );

    return rows.length > 0 ? 'deleted' : 'missing';
  }

  /** One guarded UPDATE; true when it changed a row. */
  private async update(
    write: string,
    values: Record<string, unknown>,
    where: SQL | undefined,
    sanitize = true,
  ): Promise<boolean> {
    const run = () =>
      this.db
        .update(this.table)
        .set(values as never)
        .where(where)
        .returning({ id: this.c.id });

    const rows = sanitize ? await guarded(STORE, write, run) : await run();

    return rows.length > 0;
  }
}

/** The SQL name of a column, for comparing two columns of one table. */
const nameOf = (column: AnyColumn) => column.name;

/**
 * Refuses a column map that would put the password hash where the store reads
 * a user (an id, an address, the verified flag, the soft-delete mark or one of
 * the app's `select` columns): that column would hand the hash to every
 * caller that reads a user, `toUser` included.
 */
function refuseSelectedHash(
  columns: DrizzleUserColumns,
  select: Readonly<Record<string, PgColumn>>,
): void {
  const hashColumn = nameOf(columns.passwordHash);

  const others = [
    ['id', columns.id],
    ['email', columns.email],
    ['emailVerified', columns.emailVerified],
    ['deletedAt', columns.deletedAt],
    ['disabledAt', columns.disabledAt ?? null],
    ['disabledReason', columns.disabledReason ?? null],
    ['disabledBy', columns.disabledBy ?? null],
    ['disabledRef', columns.disabledRef ?? null],
    ['pendingActions', columns.pendingActions ?? null],
    ...Object.entries(select).map(([key, column]) => [`select.${key}`, column] as const),
  ] as const;

  for (const [name, column] of others) {
    if (column !== null && nameOf(column) === hashColumn)
      throw new TypeError(
        `DrizzleUserStore: ${name} is the password hash column; the hash is read only by the credential lookups`,
      );
  }

  if ('passwordHash' in select)
    throw new TypeError('DrizzleUserStore: select may not use the key "passwordHash"');
}

/**
 * Refuses a table whose Drizzle definition does not make the email column
 * unique on its own: without that index two sign-ups of one address at once
 * would both insert, and one address would belong to two accounts. A key
 * over more columns and a partial index do not count.
 */
function requireUniqueEmail(table: PgTable, email: PgColumn): void {
  const config = getTableConfig(table);

  // Keys and indexes name their columns by SQL name (an index on an
  // expression such as lower(email) names none, and does not count here).
  const alone = (columns: readonly unknown[]) =>
    columns.length === 1 &&
    typeof columns[0] === 'object' &&
    columns[0] !== null &&
    !is(columns[0], SQL) &&
    (columns[0] as { name?: unknown }).name === email.name;

  const unique =
    email.isUnique ||
    email.primary ||
    config.uniqueConstraints.some((key) => alone(key.columns)) ||
    config.primaryKeys.some((key) => alone(key.columns)) ||
    // A partial index leaves the rows outside its WHERE unchecked.
    config.indexes.some(
      (index) => index.config.unique && !index.config.where && alone(index.config.columns),
    );

  if (!unique)
    throw new TypeError(
      `DrizzleUserStore: the email column "${email.name}" has no unique index in the Drizzle table; sign-up relies on it to refuse a second account for one address. Add .unique() (or a uniqueIndex on it alone, without a where); a key with another column such as a tenant does not count. Set emailUniqueInDatabase only when such an index exists in the database but not in the Drizzle table`,
    );
}

/** Checks `writeWhere` is a Drizzle condition. */
function checkWriteWhere(where: SQLWrapper | undefined): SQLWrapper | undefined {
  if (where === undefined) return undefined;

  const getSQL: unknown =
    typeof where === 'object' && where !== null ? (where as Partial<SQLWrapper>).getSQL : undefined;

  if (typeof getSQL !== 'function' || !is(where.getSQL(), SQL))
    throw new TypeError(
      'DrizzleUserStore: writeWhere must be a Drizzle condition, such as isNull(users.closedAt)',
    );

  return where;
}
