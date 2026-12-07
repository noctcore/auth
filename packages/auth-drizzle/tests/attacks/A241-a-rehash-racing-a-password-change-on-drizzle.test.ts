// A241: bringing an old password back through a login rehash that races a
// password change on the Drizzle user store.
//
// The attacker knows the old password and signs in at the moment the owner
// changes it (or resets it after noticing). The login verified the old hash
// and, because the hasher's parameters moved on, writes a fresh hash of the
// OLD password. If that write lands after the owner's change and is not a
// compare-and-set, the old password works again and the owner's change is
// silently undone.
//
// Stopped by: auth-drizzle src/user-store.ts (`setPasswordHash` with
//   `expected` puts the hash it read into the WHERE of the one UPDATE and
//   counts the rows it returned, so a rehash after the change matches
//   nothing); core flows/rehash.ts (a rehash always passes the hash it
//   verified).
// Learn: Passwords (/auth/learn/passwords/)
import { afterAll, describe, expect, it } from 'vitest';
import type { NormalizedEmail } from '@noctcore/auth';
import { DrizzleUserStore } from '../../src';
import {
  databaseUrl,
  drizzleApp,
  meta,
  NEW_PASSWORD,
  newEmail,
  nodePostgres,
  PASSWORD,
  postgresJs,
  users,
} from './support';

describe.skipIf(!databaseUrl)('A241 a rehash racing a password change on drizzle', () => {
  const pg = nodePostgres();
  const js = postgresJs();

  afterAll(async () => {
    await Promise.all([pg.close(), js.close()]);
  });

  const changes = new DrizzleUserStore({ db: pg.db, table: users });
  const rehashes = new DrizzleUserStore({ db: js.db, table: users });

  it('never lets the rehash of the old hash overwrite a change, in either order, across drivers', async () => {
    for (let round = 0; round < 40; round++) {
      const user = await changes.create({
        email: newEmail() as NormalizedEmail,
        passwordHash: 'old-v1',
      });

      const id = user?.id ?? '';
      const change = () => changes.setPasswordHash(id, 'new-v2');
      const rehash = () => rehashes.setPasswordHash(id, 'old-v2', { expected: 'old-v1' });

      const [first, second] = await Promise.all(
        round % 2 === 0 ? [change(), rehash()] : [rehash(), change()],
      );

      const stored = (await changes.findCredentialById(id))?.passwordHash;

      // The change always lands; the rehash lands only before it, never after.
      expect(stored, `round ${round}`).toBe('new-v2');
      expect([first, second].filter(Boolean).length, `round ${round}`).toBeGreaterThanOrEqual(1);
    }
  });

  it('keeps the new password and refuses the old one after a login rehash raced a reset', async () => {
    // The login's hasher is a version ahead, so a correct old password is rehashed.
    const app = drizzleApp(pg.db);
    const loginApp = drizzleApp(js.db, { hasherVersion: 2 });
    const email = newEmail();

    expect((await app.auth.register({ email, password: PASSWORD, meta })).ok).toBe(true);

    const link = await app.resetLink(email);

    await Promise.all([
      loginApp.auth.login({ email, password: PASSWORD, meta }),
      app.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta }),
    ]);

    expect((await loginApp.auth.login({ email, password: PASSWORD, meta })).ok).toBe(false);
    expect((await loginApp.auth.login({ email, password: NEW_PASSWORD, meta })).ok).toBe(true);
  });
});
