// A242: registering one address twice at once on the Drizzle user store.
//
// The attacker signs up with the victim's address at the same moment as the
// victim (or fires a burst of sign-ups), over many connections. A store that
// checks for the address, then inserts, lets two sign-ups both see it free:
// two accounts share one address, and a reset link or a login can land on
// the attacker's. A store that answers a duplicate with a failed statement
// slows the pool's next query, which tells a taken address from a new one.
//
// Stopped by: auth-drizzle src/user-store.ts (sign-up is one INSERT ...
//   ON CONFLICT DO NOTHING RETURNING on the email's unique index: the
//   database decides, a duplicate returns no row and never fails the
//   statement); auth-drizzle src/tables.ts (`authUserColumns()` makes the
//   email unique).
// Learn: Enumeration (/auth/learn/enumeration/)
import { eq } from 'drizzle-orm';
import { afterAll, describe, expect, it } from 'vitest';
import type { NormalizedEmail } from '@noctcore/auth';
import { DrizzleUserStore } from '../../src';
import {
  databaseUrl,
  drizzleApp,
  meta,
  newEmail,
  nodePostgres,
  PASSWORD,
  postgresJs,
  users,
} from './support';

describe.skipIf(!databaseUrl)('A242 registering one address twice at once on drizzle', () => {
  const pg = nodePostgres();
  const pools = [pg, nodePostgres(), postgresJs(), postgresJs()];

  afterAll(async () => {
    await Promise.all(pools.map((p) => p.close()));
  });

  const stores = pools.map((p) => new DrizzleUserStore({ db: p.db, table: users }));

  it('creates exactly one account for 40 racing sign-ups on four pools, and fails no statement', async () => {
    for (let round = 0; round < 5; round++) {
      const email = newEmail() as NormalizedEmail;

      const results = await Promise.all(
        Array.from({ length: 40 }, (_, i) =>
          (stores[i % stores.length] as DrizzleUserStore).create({ email, passwordHash: `h${i}` }),
        ),
      );

      expect(
        results.filter((r) => r !== null),
        `round ${round}`,
      ).toHaveLength(1);

      const rows = await pg.db.select({ id: users.id }).from(users).where(eq(users.email, email));

      expect(rows, `round ${round}`).toHaveLength(1);
    }
  });

  it('lets one of two concurrent registrations through the flow own the address', async () => {
    const apps = pools.map((p) => drizzleApp(p.db));
    const email = newEmail();

    await Promise.all(
      apps.map((app, i) => app.auth.register({ email, password: `${PASSWORD} ${i}`, meta })),
    );

    const rows = await pg.db.select({ id: users.id }).from(users).where(eq(users.email, email));

    expect(rows).toHaveLength(1);
  });
});
