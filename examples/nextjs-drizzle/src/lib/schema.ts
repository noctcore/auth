// The app's tables, as Drizzle sees them. drizzle/0002_users.sql creates
// `users`; drizzle/0000 and 0001 are the package's own migrations, copied as
// they ship.
import { randomUUID } from 'node:crypto';
import { boolean, pgTable, text, timestamp } from 'drizzle-orm/pg-core';

// The library's tables. The stores import them from the package themselves;
// they are exported here so the app's own queries (and drizzle-kit, should you
// add it) see every table in one schema file.
export {
  authCounters,
  authProviderAccountOwners,
  authProviderAccounts,
  authSessionEpochs,
  authSessions,
  authTokens,
} from '@noctcore/auth-drizzle';

/**
 * The app's own user table. The user store maps its auth columns in
 * src/lib/auth.ts; `role` is read on every request that needs it and never copied
 * into a session. `password_hash` holds the Argon2id hash: never select it in
 * your own queries.
 */
export const users = pgTable('users', {
  id: text('id')
    .primaryKey()
    .$defaultFn(() => randomUUID()),
  // Unique on its own: two sign-ups of one address at once are decided by it.
  email: text('email').notNull().unique(),
  emailVerified: boolean('email_verified').notNull().default(false),
  passwordHash: text('password_hash'),
  role: text('role').notNull().default('member'),
  deletedAt: timestamp('deleted_at', { withTimezone: true, precision: 3 }),
  createdAt: timestamp('created_at', { withTimezone: true, precision: 3 }).notNull().defaultNow(),
});
