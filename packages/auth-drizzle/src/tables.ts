/**
 * The Drizzle tables of @noctcore/auth-drizzle (PostgreSQL). Export them from
 * your schema file so drizzle-kit migrates them with the rest of your tables,
 * or apply the package's `migrations/*.sql` files in order.
 *
 * - Your user table stays yours: spread `authUserColumns()` into it, or hand
 *   the user store a column map onto the table you already have.
 * - The other tables are the library's: keep their table and column names,
 *   because the stores (and the migration check) name them.
 *
 * Columns that hold a secret's hash, which your own queries should never
 * select: the user table's password hash, `auth_token.hash` and
 * `auth_session.id` (the SHA-256 of the session token). A Drizzle
 * `db.select().from(table)` and a relational query without `columns` select
 * every column, so name the columns you read.
 */
import { randomUUID } from 'node:crypto';
import {
  boolean,
  doublePrecision,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  unique,
} from 'drizzle-orm/pg-core';

/**
 * The auth columns for a new user table, to spread into your own `pgTable`
 * next to your columns: `pgTable('users', { ...authUserColumns(), name: text() })`.
 * The email is unique and compared byte for byte (PostgreSQL's default,
 * deterministic collation: not `citext`).
 */
export function authUserColumns() {
  return {
    id: text('id')
      .primaryKey()
      .$defaultFn(() => randomUUID()),
    email: text('email').notNull().unique(),
    emailVerified: boolean('email_verified').notNull().default(false),
    passwordHash: text('password_hash'),
    deletedAt: timestamp('deleted_at', { withTimezone: true, precision: 3 }),
  };
}

/**
 * The disabled state's columns (`auth.accounts.disable`), to spread into your
 * user table beside `authUserColumns()` and hand to the user store as
 * `columns: { disabledAt: users.disabledAt }`. Nullable, so adding them to a
 * table with rows needs no backfill: `ALTER TABLE ... ADD COLUMN` three
 * times, which drizzle-kit generates. The reason and the actor are admin
 * data: select them only for a support page.
 */
export function authDisabledColumns() {
  return {
    disabledAt: timestamp('disabled_at', { withTimezone: true, precision: 3 }),
    disabledReason: text('disabled_reason'),
    disabledBy: text('disabled_by'),
  };
}

/**
 * The column account deletion needs beside the disabled state: the id of a
 * deletion request or erasure, which binds each deletion job to its request.
 * Spread it into your user table beside `authDisabledColumns()`, migrate (one
 * nullable `ALTER TABLE ... ADD COLUMN`, no backfill), and hand it to the
 * user store as `columns: { disabledAt: users.disabledAt, disabledRef:
 * users.disabledRef }`. Off unless mapped: the store never reads or writes it
 * otherwise.
 */
export function authDeletionColumns() {
  return {
    disabledRef: text('disabled_ref'),
  };
}

/**
 * The column of the account's pending actions (`auth.accounts.requireAction`):
 * the names joined by single spaces, null for none. Spread it into your user
 * table, migrate (one nullable `ALTER TABLE ... ADD COLUMN`, no backfill),
 * and hand it to the user store as `columns: { pendingActions:
 * users.pendingActions }`. Off unless mapped: the store never reads or writes
 * it otherwise.
 */
export function authPendingActionsColumns() {
  return {
    pendingActions: text('pending_actions'),
  };
}

/**
 * One-time tokens. Rows hold only a SHA-256 (links) or an HMAC (codes), never
 * the token. One live token per user and purpose, enforced by the primary key.
 */
export const authTokens = pgTable(
  'auth_token',
  {
    purpose: text('purpose').notNull(),
    userId: text('user_id').notNull(),
    hash: text('hash').notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true, precision: 3 }).notNull(),
    attempts: integer('attempts').notNull().default(0),
    data: jsonb('data').$type<Record<string, string>>().notNull().default({}),
    createdAt: timestamp('created_at', { withTimezone: true, precision: 3 }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: 'auth_token_pkey', columns: [t.userId, t.purpose] }),
    unique('auth_token_purpose_hash_key').on(t.purpose, t.hash),
    index('auth_token_expires_at_idx').on(t.expiresAt),
  ],
);

/**
 * Sessions, for an app without Redis. The id is the SHA-256 of the session
 * token. `validUntil` is the end of a row on the DATABASE clock: every read,
 * touch and the cleanup compare it with `now()`. The other times are the
 * library's own milliseconds, stored exactly in a float8.
 */
export const authSessions = pgTable(
  'auth_session',
  {
    id: text('id').primaryKey(),
    userId: text('user_id').notNull(),
    epoch: integer('epoch').notNull(),
    createdAt: doublePrecision('created_at').notNull(),
    authenticatedAt: doublePrecision('authenticated_at').notNull(),
    lastActiveAt: doublePrecision('last_active_at').notNull(),
    expiresAt: doublePrecision('expires_at').notNull(),
    idleTimeoutMs: doublePrecision('idle_timeout_ms').notNull(),
    rememberMe: boolean('remember_me').notNull(),
    persistentCookie: boolean('persistent_cookie').notNull(),
    ip: text('ip').notNull(),
    userAgent: text('user_agent').notNull(),
    attributes: jsonb('attributes').$type<unknown>(),
    validUntil: timestamp('valid_until', { withTimezone: true, precision: 6 }).notNull(),
  },
  (t) => [
    index('auth_session_user_id_created_at_idx').on(t.userId, t.createdAt),
    index('auth_session_valid_until_idx').on(t.validUntil),
  ],
);

/**
 * One row per user, bumped by every revoke-all and kept for good, so an epoch
 * never lapses: keep it when the user is deleted too (no foreign key with
 * `ON DELETE CASCADE`), since a deleted epoch reads as 0 again.
 */
export const authSessionEpochs = pgTable('auth_session_epoch', {
  userId: text('user_id').primaryKey(),
  epoch: integer('epoch').notNull().default(0),
});

/** Fixed-window counters for rate limits and the login lockout. Every row has an end. */
export const authCounters = pgTable(
  'auth_counter',
  {
    key: text('key').primaryKey(),
    count: integer('count').notNull(),
    validUntil: timestamp('valid_until', { withTimezone: true, precision: 6 }).notNull(),
  },
  (t) => [index('auth_counter_valid_until_idx').on(t.validUntil)],
);

/**
 * Accounts at identity providers linked to a local user, for the OAuth plugin
 * (`@noctcore/auth/oauth`). The primary key gives a provider subject one
 * user, the unique (user, provider) key gives a user one account per
 * provider. The tokens, when the app keeps them, are stored as the app's
 * cipher wrote them. No foreign key to your user table: call
 * `unlinkAll(userId)` when you delete a user.
 */
export const authProviderAccounts = pgTable(
  'auth_provider_account',
  {
    provider: text('provider').notNull(),
    subject: text('subject').notNull(),
    userId: text('user_id').notNull(),
    issuer: text('issuer'),
    createdAt: timestamp('created_at', { withTimezone: true, precision: 3 }).notNull(),
    accessToken: text('access_token'),
    refreshToken: text('refresh_token'),
    accessTokenExpiresAt: timestamp('access_token_expires_at', {
      withTimezone: true,
      precision: 3,
    }),
  },
  (t) => [
    primaryKey({ name: 'auth_provider_account_pkey', columns: [t.provider, t.subject] }),
    unique('auth_provider_account_user_id_provider_key').on(t.userId, t.provider),
  ],
);

/**
 * One row per user an unlink found an account of to remove: removals for one
 * user take its lock in turn. It stays after the user's last account goes.
 */
export const authProviderAccountOwners = pgTable('auth_provider_account_owner', {
  userId: text('user_id').primaryKey(),
  // Bumped by every unlink that removed an account.
  version: integer('version').notNull().default(0),
});

/**
 * Every table the package owns, for a schema file: `export * from` works too.
 * It includes the OAuth plugin's two tables, so an app without OAuth that
 * spreads it migrates them as well (export the tables one by one to leave them out).
 */
export const authTables = {
  authTokens,
  authSessions,
  authSessionEpochs,
  authCounters,
  authProviderAccounts,
  authProviderAccountOwners,
} as const;
