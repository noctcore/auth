import { boolean, pgTable, text, timestamp } from 'drizzle-orm/pg-core';
import { authUserColumns } from '@noctcore/auth-drizzle';

// The library's tables, exported from your schema so drizzle-kit migrates
// them with yours. Keep their names: the stores write these tables.
export {
  authCounters,
  authSessionEpochs,
  authSessions,
  authTokens,
} from '@noctcore/auth-drizzle';

// Only with the OAuth plugin: the provider account store's tables.
export { authProviderAccountOwners, authProviderAccounts } from '@noctcore/auth-drizzle';

// A new user table: the auth columns (id, email, email_verified,
// password_hash, deleted_at) next to your own.
export const users = pgTable('users', {
  ...authUserColumns(),
  displayName: text('display_name'),
  closedAt: timestamp('closed_at', { withTimezone: true }),
});

// Or an existing table, with its own column names. The store takes a column
// map for it (see db.ts).
export const accounts = pgTable('accounts', {
  accountId: text('account_id').primaryKey(),
  mail: text('mail').notNull().unique(),
  confirmed: boolean('confirmed').notNull().default(false),
  pwDigest: text('pw_digest'),
  removedAt: timestamp('removed_at', { withTimezone: true }),
});
