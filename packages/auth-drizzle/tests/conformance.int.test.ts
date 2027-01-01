// The full store conformance suite against a real PostgreSQL, on both
// drivers: the user store on an authUserColumns() table and on a legacy table
// through a column map, the token store (and the device-code steps on it),
// the session and counter stores (with a second pool for the races, and on a
// SERIALIZABLE default), and the provider account store (on a SERIALIZABLE
// default too).
import { eq, sql } from 'drizzle-orm';
import { afterAll, describe, it } from 'vitest';
import {
  counterStoreConformance,
  deviceCodeStoreConformance,
  providerAccountStoreConformance,
  runConformance,
  sessionStoreConformance,
  tokenStoreConformance,
  userStoreConformance,
} from '@noctcore/auth/testing';
import {
  DrizzleCounterStore,
  DrizzleProviderAccountStore,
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
          tombstone: true,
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
        'user store with the disabled state',
        userStoreConformance(
          new DrizzleUserStore({
            db: main.db,
            table: users,
            columns: {
              disabledAt: users.disabledAt,
              disabledRef: users.disabledRef,
              pendingActions: users.pendingActions,
            },
          }),
          {
            tombstone: true,
            softDelete: async (id) => {
              await main.db
                .update(users)
                .set({ deletedAt: sql`now()` })
                .where(eq(users.id, id));
            },
            disableWithoutReason: async (id) => {
              await main.db
                .update(users)
                .set({ disabledAt: sql`now()`, disabledReason: null, disabledBy: null })
                .where(eq(users.id, id));
            },
          },
        ),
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
            tombstone: true,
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
        'device-code steps on the token store',
        deviceCodeStoreConformance(new DrizzleTokenStore({ db: main.db })),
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

      runConformance(
        'provider account store',
        providerAccountStoreConformance(new DrizzleProviderAccountStore({ db: main.db })),
        api,
      );

      runConformance(
        'provider account store on a SERIALIZABLE default',
        providerAccountStoreConformance(new DrizzleProviderAccountStore({ db: strict.db })),
        api,
      );
    });
  }
});
