/**
 * @noctcore/auth-drizzle: Drizzle ORM user and one-time token stores for
 * @noctcore/auth, PostgreSQL session and counter stores for an app without
 * Redis, and the OAuth plugin's provider account store.
 *
 * The stores take your Drizzle database (node-postgres or postgres.js) and
 * use the query builder only, so every value is a bound parameter. Every
 * write that must not happen twice is one conditional statement: a taken
 * address is an insert that returned no row, a credential write is an UPDATE
 * with its guard in the WHERE and checked by the rows it returned, consume
 * is a DELETE ... RETURNING, and the attempt cap is an UPDATE whose WHERE
 * carries the cap.
 */
import type { AuthUser } from '@noctcore/auth';
import { DrizzleTokenStore } from './token-store';
import { DrizzleUserStore, type DrizzleUserStoreOptions } from './user-store';

export type { AuthDrizzleDatabase } from './database';
export {
  checkMigrationSql,
  LIBRARY_TABLES,
  type CheckMigrationOptions,
  type MigrationProblem,
  type ProtectedTable,
} from './check-migrations';
export { deleteExpiredAuthRows, type DeletedRows, type DeleteExpiredOptions } from './cleanup';
export { DrizzleCounterStore, type DrizzleCounterStoreOptions } from './counter-store';
export {
  DrizzleProviderAccountStore,
  type DrizzleProviderAccountStoreOptions,
} from './provider-account-store';
export { DrizzleSessionStore, type DrizzleSessionStoreOptions } from './session-store';
export {
  authCounters,
  authProviderAccountOwners,
  authProviderAccounts,
  authSessionEpochs,
  authSessions,
  authTables,
  authDeletionColumns,
  authDisabledColumns,
  authPendingActionsColumns,
  authTokens,
  authUserColumns,
} from './tables';
export { DrizzleTokenStore, type DrizzleTokenStoreOptions } from './token-store';
export {
  DrizzleUserStore,
  type DrizzleUserColumns,
  type DrizzleUserStoreOptions,
} from './user-store';

/** The user and token stores on one database. */
export function drizzleStores<U extends AuthUser = AuthUser>(options: DrizzleUserStoreOptions<U>) {
  return {
    users: new DrizzleUserStore<U>(options),
    tokens: new DrizzleTokenStore({ db: options.db }),
  };
}
