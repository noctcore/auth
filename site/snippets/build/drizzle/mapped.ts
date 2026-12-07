import { DrizzleUserStore } from '@noctcore/auth-drizzle';
import { db } from './auth';
import { accounts } from './schema';

// An existing table keeps its names. The map is checked when the store is
// built: every column must belong to `accounts`, and the password hash column
// may not be one the store reads for a user.
export const users = new DrizzleUserStore({
  db,
  table: accounts,
  columns: {
    id: accounts.accountId,
    email: accounts.mail,
    emailVerified: accounts.confirmed,
    passwordHash: accounts.pwDigest,
    deletedAt: accounts.removedAt,
  },
});
