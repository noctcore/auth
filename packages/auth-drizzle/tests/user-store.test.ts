// The user store's column map, checked when the store is built: no column of
// another table, nothing missing, and never the password hash where the store
// reads a user. No database: building a store sends no statement.
import type { sql } from 'drizzle-orm';
import { isNull } from 'drizzle-orm';
import { boolean, pgTable, text, timestamp } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';
import { authUserColumns, DrizzleUserStore, type AuthDrizzleDatabase } from '../src';
import { accounts, users } from './support/schema';

const db = {} as AuthDrizzleDatabase;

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

  it('refuses a table without a column it needs, naming the key to map', () => {
    expect(() => new DrizzleUserStore({ db, table: accounts })).toThrow(/columns\.id/u);

    const noSoftDelete = pgTable('plain', {
      id: text('id').primaryKey(),
      email: text('email').notNull(),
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
});
