// The provider account store beyond the conformance suite, on both drivers:
// the owner row's version, unlinks of one user racing on two pools (one
// waits for the other's lock and decides on what it left), the store inside
// the app's own transaction, and failures that carry no statement.
import { eq } from 'drizzle-orm';
import { afterAll, describe, expect, it } from 'vitest';
import type { StoredProviderAccount } from '@noctcore/auth';
import { uniqueId } from '@noctcore/auth/testing';
import {
  authProviderAccountOwners,
  authProviderAccounts,
  DrizzleProviderAccountStore,
} from '../src';
import { databaseUrl, DRIVERS } from './support/database';

function account(userId: string, overrides: Partial<StoredProviderAccount> = {}) {
  return {
    provider: uniqueId('p'),
    subject: uniqueId('s'),
    userId,
    issuer: 'https://issuer.example',
    createdAt: Math.floor(Date.now() / 1000) * 1000,
    accessToken: null,
    refreshToken: null,
    accessTokenExpiresAt: null,
    ...overrides,
  } satisfies StoredProviderAccount;
}

describe.skipIf(!databaseUrl)('drizzle provider account store', () => {
  for (const driver of DRIVERS) {
    describe(driver.name, () => {
      const main = driver.open();
      const second = driver.open();

      afterAll(async () => {
        await Promise.all([main.close(), second.close()]);
      });

      const store = new DrizzleProviderAccountStore({ db: main.db });
      const other = new DrizzleProviderAccountStore({ db: second.db });

      const versionOf = async (userId: string) =>
        (
          await main.db
            .select({ version: authProviderAccountOwners.version })
            .from(authProviderAccountOwners)
            .where(eq(authProviderAccountOwners.userId, userId))
        )[0]?.version;

      it('bumps the owner version with every unlink that removed an account, and only then', async () => {
        const userId = uniqueId('user');
        const a = account(userId);
        const b = account(userId);
        const c = account(userId);

        await Promise.all([store.link(a), store.link(b), store.link(c)]);

        expect(await store.unlink({ userId, provider: a.provider, requireAnother: true })).toBe(
          'unlinked',
        );

        expect(await versionOf(userId)).toBe(1);

        // Missing: nothing removed, the version stays.
        expect(
          await store.unlink({ userId, provider: b.provider, requireAnother: false, subject: 'x' }),
        ).toBe('missing');

        expect(await store.unlink({ userId, provider: a.provider, requireAnother: false })).toBe(
          'missing',
        );

        expect(await versionOf(userId)).toBe(1);
        expect((await store.unlinkAll(userId)).sort()).toEqual([b.provider, c.provider].sort());
        expect(await versionOf(userId)).toBe(2);
        expect(await store.unlinkAll(userId)).toEqual([]);
        expect(await versionOf(userId)).toBe(2);
      });

      it('writes no owner row for an unlink or unlinkAll that removes nothing', async () => {
        const userId = uniqueId('user');
        const only = account(userId);

        // A user without accounts, as on the user-deletion path.
        expect(await store.unlinkAll(userId)).toEqual([]);

        expect(await store.unlink({ userId, provider: only.provider, requireAnother: false })).toBe(
          'missing',
        );

        expect(await versionOf(userId)).toBeUndefined();

        // The last account, refused: still nothing written.
        await store.link(only);

        expect(await store.unlink({ userId, provider: only.provider, requireAnother: true })).toBe(
          'last',
        );

        expect(await versionOf(userId)).toBeUndefined();
        expect(await store.unlinkAll(userId)).toEqual([only.provider]);
        expect(await versionOf(userId)).toBe(1);
      });

      it('lets one of two unlinks of the last two accounts, on two pools, through', async () => {
        for (let round = 0; round < 10; round++) {
          const userId = uniqueId('user');
          const a = account(userId);
          const b = account(userId);

          await store.link(a);
          await store.link(b);

          const results = await Promise.all([
            store.unlink({ userId, provider: a.provider, requireAnother: true }),
            other.unlink({ userId, provider: b.provider, requireAnother: true }),
          ]);

          expect(results.sort()).toEqual(['last', 'unlinked']);
          expect(await store.listByUser(userId)).toHaveLength(1);
        }
      });

      it('takes every account an unlinkAll on another pool races with an unlink', async () => {
        const userId = uniqueId('user');
        const linked = [account(userId), account(userId), account(userId)];

        for (const one of linked) await store.link(one);

        const [single, all] = await Promise.all([
          store.unlink({ userId, provider: linked[0]?.provider ?? '', requireAnother: true }),
          other.unlinkAll(userId),
        ]);

        // Whichever ran first, no account is left and none is named twice.
        expect(await store.listByUser(userId)).toEqual([]);

        expect(single === 'unlinked' ? all.length : all.length - 1).toBe(2);
      });

      it("runs inside the app's own transaction, and rolls back with it", async () => {
        const userId = uniqueId('user');
        const a = account(userId);
        const b = account(userId);

        await store.link(a);
        await store.link(b);

        await expect(
          main.db.transaction(async (tx) => {
            const inner = new DrizzleProviderAccountStore({ db: tx });

            expect(await inner.unlink({ userId, provider: a.provider, requireAnother: true })).toBe(
              'unlinked',
            );

            throw new Error('the app gave up');
          }),
        ).rejects.toThrow('the app gave up');

        expect(await store.listByUser(userId)).toHaveLength(2);
      });

      it('stores the tokens and issuer as given, and replaces only the tokens', async () => {
        const userId = uniqueId('user');
        const expires = Math.floor(Date.now() / 1000) * 1000 + 60_000;

        const a = account(userId, {
          issuer: null,
          accessToken: 'enc:access',
          refreshToken: 'enc:refresh',
          accessTokenExpiresAt: expires,
        });

        expect(await store.link(a)).toBe(true);
        expect(await store.find(a.provider, a.subject)).toEqual(a);

        const tokens = { accessToken: null, refreshToken: 'enc:2', accessTokenExpiresAt: null };

        await store.setTokens(a.provider, a.subject, tokens);
        expect(await store.find(a.provider, a.subject)).toEqual({ ...a, ...tokens });

        // A gone account: nothing written, nothing thrown.
        await store.setTokens(a.provider, 'gone', tokens);

        const rows = await main.db
          .select()
          .from(authProviderAccounts)
          .where(eq(authProviderAccounts.userId, userId));

        expect(rows).toHaveLength(1);
      });

      it('fails without the statement or its parameters', async () => {
        // No tables on this search_path: every statement is refused.
        const elsewhere = driver.open({ settings: { search_path: 'auth_drizzle_no_tables' } });
        const broken = new DrizzleProviderAccountStore({ db: elsewhere.db });
        const a = account(uniqueId('user'), { accessToken: 'enc:secret' });

        const calls: [string, () => Promise<unknown>][] = [
          ['lookup', () => broken.find(a.provider, a.subject)],
          ['list', () => broken.listByUser(a.userId)],
          ['link', () => broken.link(a)],
          ['unlink', () => broken.unlink({ ...a, requireAnother: true })],
          ['unlink', () => broken.unlinkAll(a.userId)],
          ['token update', () => broken.setTokens(a.provider, a.subject, a)],
        ];

        for (const [write, call] of calls) {
          const error = await call().then(
            () => null,
            (thrown: unknown) => thrown as Error & { code?: string },
          );

          expect(error?.message).toBe(
            `Drizzle provider account store: the database refused the ${write} (SQLSTATE 42P01); check the tables and the column map against your schema`,
          );

          expect(error?.code).toBe('42P01');
          expect(error?.cause).toBeUndefined();
          expect(JSON.stringify(error)).not.toContain('enc:secret');
        }

        await elsewhere.close();
      });
    });
  }
});
