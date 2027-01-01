// The user store's column map, checked when the store is built: no column of
// another table, nothing missing, and never the password hash where the store
// reads a user. No database: building a store sends no statement.
import type { sql } from 'drizzle-orm';
import { isNull } from 'drizzle-orm';
import {
  boolean,
  index,
  pgTable,
  primaryKey,
  text,
  timestamp,
  unique,
  uniqueIndex,
} from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';
import { drizzle } from 'drizzle-orm/pg-proxy';
import {
  authDeletionColumns,
  authDisabledColumns,
  authPendingActionsColumns,
  authUserColumns,
  DrizzleUserStore,
  type AuthDrizzleDatabase,
} from '../src';
import { accounts, users } from './support/schema';

const db = {} as AuthDrizzleDatabase;

/** A database that answers no rows and keeps every statement it was sent. */
function recordingDatabase() {
  const sent: { sql: string; params: unknown[] }[] = [];

  const recorder = drizzle(async (text, params) => {
    sent.push({ sql: text, params });

    return { rows: [] };
  });

  return { db: recorder, sent };
}

const accountColumns = {
  id: accounts.accountId,
  email: accounts.mail,
  emailVerified: accounts.confirmed,
  passwordHash: accounts.digest,
  deletedAt: accounts.removedAt,
};

describe('the user store column map', () => {
  it('takes the authUserColumns() keys by default, and a full map onto other names', () => {
    expect(() => new DrizzleUserStore({ db, table: users })).not.toThrow();

    expect(
      () => new DrizzleUserStore({ db, table: accounts, columns: accountColumns }),
    ).not.toThrow();

    expect(
      () =>
        new DrizzleUserStore({
          db,
          table: accounts,
          columns: { ...accountColumns, deletedAt: null },
          select: { tenant: accounts.tenant },
          writeWhere: isNull(accounts.removedAt),
        }),
    ).not.toThrow();
  });

  it('has the disabled state only with disabledAt mapped, and needs its reason and actor columns', () => {
    const off = new DrizzleUserStore({ db, table: users });

    expect([
      off.findDisabled,
      off.disableAccount,
      off.enableAccount,
      off.transitionDisabled,
      off.findAccountState,
    ]).toEqual([undefined, undefined, undefined, undefined, undefined]);

    expect(
      () => new DrizzleUserStore({ db, table: users, columns: { disabledAt: users.disabledAt } }),
    ).not.toThrow();

    // The deletion flows need the request id column: without it, no state moves.
    const { disabledAt, disabledReason, disabledBy } = authDisabledColumns();

    const noRef = pgTable('no_ref_users', {
      ...authUserColumns(),
      disabledAt,
      disabledReason,
      disabledBy,
    });

    const withRef = new DrizzleUserStore({
      db,
      table: users,
      columns: { disabledAt: users.disabledAt },
    });

    const withoutRef = new DrizzleUserStore({
      db,
      table: noRef,
      columns: { disabledAt: noRef.disabledAt },
    });

    expect(withRef.transitionDisabled).toBeUndefined();
    expect(withoutRef.findDisabled).toBeTypeOf('function');
    expect(withoutRef.transitionDisabled).toBeUndefined();

    // Only a mapped id column turns it on: a table that has one is not enough.
    const mapped = new DrizzleUserStore({
      db,
      table: users,
      columns: { disabledAt: users.disabledAt, disabledRef: users.disabledRef },
    });

    expect(mapped.transitionDisabled).toBeTypeOf('function');

    expect(
      () =>
        new DrizzleUserStore({
          db,
          table: users,
          columns: { disabledAt: users.disabledAt, disabledRef: accounts.tenant },
        }),
    ).toThrow(/disabledRef is not a column of the user table/u);

    expect(
      () =>
        new DrizzleUserStore({
          db,
          table: accounts,
          columns: { ...accountColumns, disabledAt: accounts.removedAt },
        }),
    ).toThrow(/columns\.disabledReason/u);

    expect(
      () =>
        new DrizzleUserStore({
          db,
          table: users,
          columns: { disabledAt: users.disabledAt, disabledBy: users.passwordHash },
        }),
    ).toThrow(/disabledBy is the password hash column/u);
  });

  it('keeps authDisabledColumns() to the three columns of the disabled state', () => {
    // Apps spread it into tables migrated before account deletion: a new
    // column here would be read by every validation on a database without it.
    expect(Object.keys(authDisabledColumns())).toEqual([
      'disabledAt',
      'disabledReason',
      'disabledBy',
    ]);

    expect(Object.keys(authDeletionColumns())).toEqual(['disabledRef']);
  });

  it('never sends disabled_ref unless it is mapped', async () => {
    const { db: recorder, sent } = recordingDatabase();

    const store = new DrizzleUserStore({
      db: recorder,
      table: users,
      columns: { disabledAt: users.disabledAt },
    });

    const state = { disabledAt: 1_000, reason: 'banned', actor: null, ref: 'r1' };

    await store.findDisabled?.('u1');
    await store.findAccountState?.('u1');
    await store.disableAccount?.('u1', state);
    await store.enableAccount?.('u1');
    await store.deleteUser('u1', { tombstone: { email: 'gone', deletedAt: 1_000 } });

    expect(sent.length).toBeGreaterThan(4);
    expect(sent.filter((statement) => statement.sql.includes('disabled_ref'))).toEqual([]);
  });

  it('moves the state only on its request id, and a tombstone clears the id', async () => {
    const { db: recorder, sent } = recordingDatabase();

    const store = new DrizzleUserStore({
      db: recorder,
      table: users,
      columns: { disabledAt: users.disabledAt, disabledRef: users.disabledRef },
    });

    await store.transitionDisabled?.('u1', { reason: 'deletion', ref: 'r1' }, null);
    await store.transitionDisabled?.('u1', { reason: 'deletion', ref: null }, null);
    await store.deleteUser('u1', { tombstone: { email: 'gone', deletedAt: 1_000 } });

    const updates = sent.filter((statement) => statement.sql.startsWith('update'));

    const [byId, noId, tombstone] = updates.map(({ sql: text, params }) => ({
      where: text.slice(text.indexOf(' where ')),
      set: text.slice(0, text.indexOf(' where ')),
      params,
    }));

    expect(byId?.where).toMatch(/"disabled_ref" = \$\d+/u);
    expect(byId?.params).toContain('r1');
    expect(noId?.where).toMatch(/"disabled_ref" is null/u);
    expect(tombstone?.set).toMatch(/"disabled_ref" = \$\d+/u);
  });

  it('keeps authPendingActionsColumns() to the one column of the pending actions', () => {
    expect(Object.keys(authPendingActionsColumns())).toEqual(['pendingActions']);
  });

  it('has no pending actions and never sends pending_actions unless it is mapped', async () => {
    const { db: recorder, sent } = recordingDatabase();

    const store = new DrizzleUserStore({
      db: recorder,
      table: users,
      columns: { disabledAt: users.disabledAt },
    });

    expect(store.findPendingActions).toBeUndefined();
    expect(store.addPendingAction).toBeUndefined();
    expect(store.removePendingAction).toBeUndefined();

    await store.findById('u1');
    await store.findAccountState?.('u1');
    await store.deleteUser('u1', { tombstone: { email: 'gone', deletedAt: 1_000 } });

    expect(sent.length).toBeGreaterThan(2);
    expect(sent.filter((statement) => statement.sql.includes('pending_actions'))).toEqual([]);
  });

  it('writes an action in one guarded UPDATE, reads it with the state, and a tombstone clears it', async () => {
    const { db: recorder, sent } = recordingDatabase();

    const store = new DrizzleUserStore({
      db: recorder,
      table: users,
      columns: { disabledAt: users.disabledAt, pendingActions: users.pendingActions },
    });

    await store.findAccountState?.('u1');
    await store.addPendingAction?.('u1', 'accept-terms');
    await store.removePendingAction?.('u1', 'accept-terms');
    await store.deleteUser('u1', { tombstone: { email: 'gone', deletedAt: 1_000 } });

    const [state] = sent;
    const updates = sent.filter((statement) => statement.sql.startsWith('update'));

    const [add, remove, tombstone] = updates.map(({ sql: text, params }) => ({
      where: text.slice(text.indexOf(' where ')),
      set: text.slice(0, text.indexOf(' where ')),
      params,
    }));

    expect(state?.sql).toMatch(/^select .*"pending_actions"/u);
    expect(add?.set).toMatch(/"pending_actions" = \(select string_agg/u);

    expect(add?.where).toMatch(
      /not \(\$\d+::text = any\(string_to_array\(coalesce\("users"\."pending_actions"/u,
    );

    expect(add?.params).toContain('accept-terms');
    expect(remove?.where).toMatch(/\$\d+::text = any\(string_to_array/u);
    expect(remove?.where).not.toMatch(/not \(/u);
    expect(tombstone?.set).toMatch(/"pending_actions" = \$\d+/u);
  });

  it('refuses a pending actions column of another table or the password hash', () => {
    expect(
      () =>
        new DrizzleUserStore({ db, table: users, columns: { pendingActions: accounts.tenant } }),
    ).toThrow(/pendingActions is not a column of the user table/u);

    expect(
      () =>
        new DrizzleUserStore({ db, table: users, columns: { pendingActions: users.passwordHash } }),
    ).toThrow(/pendingActions is the password hash column/u);
  });

  it('refuses a table without a column it needs, naming the key to map', () => {
    expect(() => new DrizzleUserStore({ db, table: accounts })).toThrow(/columns\.id/u);

    const noSoftDelete = pgTable('plain', {
      id: text('id').primaryKey(),
      email: text('email').notNull().unique(),
      emailVerified: boolean('email_verified').notNull(),
      passwordHash: text('password_hash'),
    });

    expect(() => new DrizzleUserStore({ db, table: noSoftDelete })).toThrow(/columns\.deletedAt/u);

    expect(
      () => new DrizzleUserStore({ db, table: noSoftDelete, columns: { deletedAt: null } }),
    ).not.toThrow();
  });

  it('refuses a column of another table', () => {
    expect(
      () =>
        new DrizzleUserStore({
          db,
          table: accounts,
          columns: { ...accountColumns, passwordHash: users.passwordHash },
        }),
    ).toThrow(/passwordHash is not a column of the user table/u);

    expect(
      () => new DrizzleUserStore({ db, table: users, select: { other: accounts.tenant } }),
    ).toThrow(/select\.other is not a column/u);
  });

  it.each([
    ['the id', { id: accounts.digest }],
    ['the email', { email: accounts.digest }],
    ['the verified flag', { emailVerified: accounts.digest }],
    ['the soft-delete mark', { deletedAt: accounts.digest }],
  ])('refuses the password hash column as %s', (_, columns) => {
    expect(
      () =>
        new DrizzleUserStore({ db, table: accounts, columns: { ...accountColumns, ...columns } }),
    ).toThrow(/is the password hash column/u);
  });

  it('refuses the password hash among the selected columns, under any key', () => {
    expect(
      () => new DrizzleUserStore({ db, table: users, select: { secret: users.passwordHash } }),
    ).toThrow(/select\.secret is the password hash column/u);

    expect(
      () => new DrizzleUserStore({ db, table: users, select: { passwordHash: users.displayName } }),
    ).toThrow(/may not use the key "passwordHash"/u);
  });

  it('refuses a second table column whose SQL name is the hash column', () => {
    // Two keys onto one SQL column: reading `alias` would read the hash.
    const doubled = pgTable('doubled', {
      ...authUserColumns(),
      alias: text('password_hash'),
      createdAt: timestamp('created_at'),
    });

    expect(
      () => new DrizzleUserStore({ db, table: doubled, select: { alias: doubled.alias } }),
    ).toThrow(/select\.alias is the password hash column/u);
  });

  it('refuses an email column with no unique index, unless the index is only in the database', () => {
    const columns = () => ({
      id: text('id').notNull(),
      email: text('email').notNull(),
      emailVerified: boolean('email_verified').notNull(),
      passwordHash: text('password_hash'),
      deletedAt: timestamp('deleted_at'),
      tenant: text('tenant').notNull(),
    });

    const loose = pgTable('loose', columns(), (t) => [
      index('loose_email_idx').on(t.email),
      unique('loose_tenant_email_key').on(t.tenant, t.email),
      uniqueIndex('loose_email_tenant_idx').on(t.email, t.tenant),
    ]);

    expect(() => new DrizzleUserStore({ db, table: loose })).toThrow(
      /the email column "email" has no unique index/u,
    );

    expect(
      () => new DrizzleUserStore({ db, table: loose, emailUniqueInDatabase: true }),
    ).not.toThrow();

    // A partial unique index leaves the rows outside its WHERE unchecked.
    const partial = pgTable('partial', columns(), (t) => [
      uniqueIndex('partial_email_idx').on(t.email).where(isNull(t.deletedAt)),
    ]);

    expect(() => new DrizzleUserStore({ db, table: partial })).toThrow(
      /a key with another column such as a tenant does not count/u,
    );

    const tables = [
      pgTable('by_column', { ...columns(), email: text('email').notNull().unique() }),
      pgTable('by_constraint', columns(), (t) => [unique('by_constraint_email').on(t.email)]),
      pgTable('by_index', columns(), (t) => [uniqueIndex('by_index_email').on(t.email)]),
      pgTable('by_key', { ...columns(), email: text('email').primaryKey() }),
      pgTable('by_composite_key', columns(), (t) => [primaryKey({ columns: [t.email] })]),
    ];

    for (const table of tables) expect(() => new DrizzleUserStore({ db, table })).not.toThrow();
  });

  it('refuses a writeWhere that is not a Drizzle condition', () => {
    for (const writeWhere of [{ closedAt: null }, 'closed_at IS NULL', 1]) {
      expect(
        () =>
          new DrizzleUserStore({
            db,
            table: users,
            writeWhere: writeWhere as unknown as ReturnType<typeof sql>,
          }),
      ).toThrow(/writeWhere must be a Drizzle condition/u);
    }
  });

  it('refuses a tombstone without the deletedAt column, before any statement', async () => {
    const store = new DrizzleUserStore({
      db,
      table: accounts,
      columns: { ...accountColumns, deletedAt: null },
    });

    expect(store.deleteUserProblem({ tombstone: true })).toMatch(
      /a tombstone needs the deletedAt column/u,
    );

    expect(store.deleteUserProblem({ tombstone: false })).toBeNull();

    expect(
      new DrizzleUserStore({ db, table: users }).deleteUserProblem({ tombstone: true }),
    ).toBeNull();

    await expect(
      store.deleteUser('u1', { tombstone: { email: 'x', deletedAt: 1 } }),
    ).rejects.toThrow(/a tombstone needs the deletedAt column/u);
  });
});
