// The full store conformance suite against a real PostgreSQL, on both
// drivers: the user store on an authUserColumns() table and on a legacy table
// through a column map, the token store, and the session and counter stores
// (with a second pool for the races, and on a SERIALIZABLE default).
import { eq, sql } from 'drizzle-orm';
import { afterAll, describe, it } from 'vitest';
import {
  counterStoreConformance,
  runConformance,
  sessionStoreConformance,
  tokenStoreConformance,
  userStoreConformance,
} from '@noctcore/auth/testing';
import {
  DrizzleCounterStore,
  DrizzleSessionStore,
  DrizzleTokenStore,
  DrizzleUserStore,
} from '../src';
import { databaseUrl, DRIVERS } from './support/database';
import { accounts, users } from './support/schema';

describe.skipIf(!databaseUrl)('drizzle stores on postgres', () => {
  const api = { describe, it };

  for (const driver of DRIVERS) {
    describe(driver.name, () => {
      const main = driver.open();
      const second = driver.open();
      // A database whose default is SERIALIZABLE: the create transaction must still run at READ COMMITTED.
      const strict = driver.open({ settings: { default_transaction_isolation: 'serializable' } });

      afterAll(async () => {
        await Promise.all([main.close(), second.close(), strict.close()]);
      });

      runConformance(
        'user store',
        userStoreConformance(new DrizzleUserStore({ db: main.db, table: users }), {
          softDelete: async (id) => {
            await main.db
              .update(users)
              .set({ deletedAt: sql`now()` })
              .where(eq(users.id, id));
          },
        }),
        api,
      );

      runConformance(
        'user store through a column map',
        userStoreConformance(
          new DrizzleUserStore({
            db: main.db,
            table: accounts,
            columns: {
              id: accounts.accountId,
              email: accounts.mail,
              emailVerified: accounts.confirmed,
              passwordHash: accounts.digest,
              deletedAt: accounts.removedAt,
            },
            createData: () => ({ tenant: 'acme' }),
          }),
          {
            softDelete: async (id) => {
              await main.db
                .update(accounts)
                .set({ removedAt: sql`now()` })
                .where(eq(accounts.accountId, id));
            },
          },
        ),
        api,
      );

      runConformance(
        'token store',
        tokenStoreConformance(new DrizzleTokenStore({ db: main.db })),
        api,
      );

      runConformance(
        'session store',
        sessionStoreConformance(new DrizzleSessionStore({ db: main.db }), {
          secondary: new DrizzleSessionStore({ db: second.db }),
        }),
        api,
      );

      runConformance(
        'session store on a SERIALIZABLE default',
        sessionStoreConformance(new DrizzleSessionStore({ db: strict.db }), {
          secondary: new DrizzleSessionStore({ db: second.db }),
        }).filter((c) => /cap|revoke-all/u.test(c.name)),
        api,
      );

      runConformance(
        'counter store',
        counterStoreConformance(new DrizzleCounterStore({ db: main.db })),
        api,
      );
    });
  }
});
