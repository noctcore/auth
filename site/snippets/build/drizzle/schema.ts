import { boolean, pgTable, text, timestamp } from 'drizzle-orm/pg-core';
import { authUserColumns } from '@noctcore/auth-drizzle';

// The library's tables. A copied migrations/meta holds every one of these in
// the latest snapshot, so this file exports all six. Leave the two OAuth
// tables out only when 0001_provider_accounts.sql, meta/0001_snapshot.json
// and that journal entry are left out together. Keep their names: the stores
// write these tables.
export {
  authCounters,
  authSessionEpochs,
  authSessions,
  authTokens,
} from '@noctcore/auth-drizzle';

// The OAuth tables. Required when the copied meta/ still has 0001.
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
