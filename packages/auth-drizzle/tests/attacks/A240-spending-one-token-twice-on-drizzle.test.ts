// A240: spending one one-time token twice on the Drizzle token store.
//
// The attacker holds a password reset link (or races the owner who clicked
// it) and fires it many times at once, over many connections. A store that
// reads the token, then deletes it, lets every request that read before the
// first delete believe it holds a live token: each sets a password, and the
// attacker's choice can land after the owner's.
//
// Stopped by: auth-drizzle src/token-store.ts (`consume` is one
//   DELETE ... RETURNING, so only the statement whose delete removed the row
//   gets it back; no read before the write); core tokens/one-time-tokens.ts
//   (a reset acts only on the token `consume` returned).
// Learn: Password reset (/auth/learn/password-reset/)
import { afterAll, describe, expect, it } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import { DrizzleTokenStore } from '../../src';
import {
  databaseUrl,
  drizzleApp,
  meta,
  NEW_PASSWORD,
  newEmail,
  nodePostgres,
  PASSWORD,
  postgresJs,
} from './support';

describe.skipIf(!databaseUrl)('A240 spending one token twice on drizzle', () => {
  const pg = nodePostgres();
  const js = postgresJs();
  const pools = [pg, nodePostgres(), js, postgresJs()];

  afterAll(async () => {
    await Promise.all(pools.map((p) => p.close()));
  });

  const stores = pools.map((p) => new DrizzleTokenStore({ db: p.db }));

  it('hands one token to exactly one of 60 consumers on four pools and both drivers', async () => {
    for (let round = 0; round < 5; round++) {
      const token = {
        purpose: 'password-reset',
        userId: uniqueId('user'),
        hash: uniqueId('hash'),
        expiresAt: Date.now() + 60_000,
        attempts: 0,
        data: {},
      };

      await stores[0]?.put(token);

      const results = await Promise.all(
        Array.from({ length: 60 }, (_, i) =>
          (stores[i % stores.length] as DrizzleTokenStore).consume(token.purpose, token.hash),
        ),
      );

      expect(
        results.filter((r) => r !== null),
        `round ${round}`,
      ).toEqual([token]);

      expect(await stores[1]?.find(token.purpose, token.hash)).toBeNull();
    }
  });

  it('lets exactly one of two resets from one link set the password', async () => {
    const owner = drizzleApp(pg.db);
    const attacker = drizzleApp(js.db);
    const email = newEmail();

    expect((await owner.auth.register({ email, password: PASSWORD, meta })).ok).toBe(true);

    const link = await owner.resetLink(email);

    expect(link).not.toBe('');

    const results = await Promise.all([
      owner.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta }),
      attacker.auth.resetPassword({ token: link, password: 'the attackers own passphrase', meta }),
    ]);

    expect(results.filter((r) => r.ok)).toHaveLength(1);

    const replay = await attacker.auth.resetPassword({
      token: link,
      password: 'the attackers own passphrase',
      meta,
    });

    expect(replay.ok).toBe(false);
  });
});
