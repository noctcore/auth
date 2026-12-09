import { pgTable, text, timestamp } from 'drizzle-orm/pg-core';
import { authUserColumns } from '@noctcore/auth-drizzle';

// The library's tables, exported from your schema so drizzle-kit migrates them
// with yours. Keep their names: the stores write these tables.
export { authCounters, authSessionEpochs, authSessions, authTokens } from '@noctcore/auth-drizzle';

// Your user table: the columns the store needs (id, email, email_verified,
// password_hash, deleted_at) next to your own.
export const users = pgTable('users', {
  ...authUserColumns(),
  displayName: text('display_name'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});
