// The test schema: a user table built from authUserColumns() with columns of
// the app's own, and a legacy table whose columns the user store reaches
// through a column map. `USER_TABLES_SQL` creates both; the global setup runs
// it after the package's migration.
import { randomUUID } from 'node:crypto';
import { boolean, pgTable, text, timestamp } from 'drizzle-orm/pg-core';
import { authDisabledColumns, authUserColumns } from '../../src';

export const users = pgTable('users', {
  ...authUserColumns(),
  ...authDisabledColumns(),
  displayName: text('display_name'),
  closedAt: timestamp('closed_at', { withTimezone: true }),
});

/** An existing table with its own column names, reached through the column map. */
export const accounts = pgTable('legacy_accounts', {
  accountId: text('account_id')
    .primaryKey()
    .$defaultFn(() => randomUUID()),
  mail: text('mail').notNull().unique(),
  confirmed: boolean('confirmed').notNull().default(false),
  digest: text('pw_digest'),
  removedAt: timestamp('removed_at', { withTimezone: true }),
  tenant: text('tenant').notNull(),
});

export const USER_TABLES_SQL = `
CREATE TABLE users (
  id text PRIMARY KEY NOT NULL,
  email text NOT NULL UNIQUE,
  email_verified boolean DEFAULT false NOT NULL,
  password_hash text,
  deleted_at timestamp (3) with time zone,
  disabled_at timestamp (3) with time zone,
  disabled_reason text,
  disabled_by text,
  disabled_ref text,
  display_name text,
  closed_at timestamp with time zone
);
CREATE TABLE legacy_accounts (
  account_id text PRIMARY KEY NOT NULL,
  mail text NOT NULL UNIQUE,
  confirmed boolean DEFAULT false NOT NULL,
  pw_digest text,
  removed_at timestamp with time zone,
  tenant text NOT NULL
);
`;
