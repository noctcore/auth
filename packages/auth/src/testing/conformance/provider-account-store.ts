/**
 * ProviderAccountStore conformance: the properties the OAuth plugin relies
 * on. A provider subject belongs to one user and a user holds one account per
 * provider, also under concurrent links; an unlink that must leave the user
 * another account is decided atomically, so concurrent unlinks never strip
 * the last one; `unlinkAll` removes every account of one user and no other;
 * the issuer and the tokens are stored as given, tokens only for the named
 * account.
 *
 * Guide: Build, "Writing a store adapter".
 */
import assert from 'node:assert/strict';
import { systemClock } from '../../ports/clock';
import type { ProviderAccountStore, StoredProviderAccount } from '../../ports/provider-accounts';
import { times, uniqueId, type ConformanceCase } from '../harness';

function account(overrides: Partial<StoredProviderAccount> = {}): StoredProviderAccount {
  return {
    provider: uniqueId('provider'),
    subject: uniqueId('subject'),
    userId: uniqueId('user'),
    issuer: 'https://idp.example',
    // Whole seconds survive every store's date column.
    createdAt: Math.floor(systemClock.now() / 1000) * 1000,
    accessToken: null,
    refreshToken: null,
    accessTokenExpiresAt: null,
    ...overrides,
  };
}

const byProvider = (a: StoredProviderAccount, b: StoredProviderAccount) =>
  a.provider < b.provider ? -1 : 1;

export function providerAccountStoreConformance(store: ProviderAccountStore): ConformanceCase[] {
  return [
    {
      name: 'links an account and finds it by provider and subject, and lists it under its user',
      async run() {
        const stored = account();

        assert.equal(await store.find(stored.provider, stored.subject), null);
        assert.equal(await store.link(stored), true);
        assert.deepEqual(await store.find(stored.provider, stored.subject), stored);
        assert.equal(await store.find(stored.provider, uniqueId('subject')), null);
        assert.equal(await store.find(uniqueId('provider'), stored.subject), null);
        assert.deepEqual(await store.listByUser(stored.userId), [stored]);
        assert.deepEqual(await store.listByUser(uniqueId('user')), []);
      },
    },
    {
      name: 'refuses a subject linked to anyone, and a second account of one provider for one user',
      async run() {
        const first = account();
        const otherUser = account({ provider: first.provider, subject: first.subject });
        const secondOfProvider = account({ provider: first.provider, userId: first.userId });
        const otherProvider = account({ userId: first.userId, subject: first.subject });

        assert.equal(await store.link(first), true);
        assert.equal(await store.link(otherUser), false);
        assert.equal(await store.link(secondOfProvider), false);
        assert.equal(await store.find(secondOfProvider.provider, secondOfProvider.subject), null);
        assert.deepEqual(await store.find(first.provider, first.subject), first);
        // The same subject string at another provider is another person.
        assert.equal(await store.link(otherProvider), true);

        assert.deepEqual(
          (await store.listByUser(first.userId)).sort(byProvider),
          [first, otherProvider].sort(byProvider),
        );
      },
    },
    {
      name: 'links one of many concurrent links of one subject, and of one user and provider',
      async run() {
        const provider = uniqueId('provider');
        const subject = uniqueId('subject');

        const sameSubject = await times(10, () =>
          store.link(account({ provider, subject, userId: uniqueId('user') })),
        );

        assert.equal(sameSubject.filter(Boolean).length, 1);

        const userId = uniqueId('user');

        const sameUser = await times(10, () =>
          store.link(account({ provider, userId, subject: uniqueId('subject') })),
        );

        assert.equal(sameUser.filter(Boolean).length, 1);
        assert.equal((await store.listByUser(userId)).length, 1);
      },
    },
    {
      name: "unlinks the user's account of a provider, and answers missing for none",
      async run() {
        const stored = account();

        await store.link(stored);

        assert.equal(
          await store.unlink({
            userId: uniqueId('user'),
            provider: stored.provider,
            requireAnother: false,
          }),
          'missing',
        );

        // With a subject: only that subject's account goes.
        assert.equal(
          await store.unlink({
            userId: stored.userId,
            provider: stored.provider,
            requireAnother: false,
            subject: uniqueId('other-subject'),
          }),
          'missing',
        );

        assert.notEqual(await store.find(stored.provider, stored.subject), null);

        assert.equal(
          await store.unlink({
            userId: stored.userId,
            provider: stored.provider,
            requireAnother: false,
            subject: stored.subject,
          }),
          'unlinked',
        );

        assert.equal(await store.find(stored.provider, stored.subject), null);

        assert.equal(
          await store.unlink({
            userId: stored.userId,
            provider: stored.provider,
            requireAnother: false,
          }),
          'missing',
        );

        // The subject is free again.
        assert.equal(
          await store.link(account({ provider: stored.provider, subject: stored.subject })),
          true,
        );
      },
    },
    {
      name: 'with requireAnother, refuses to unlink the last account and unlinks one of two',
      async run() {
        const first = account();
        const second = account({ userId: first.userId });

        await store.link(first);

        assert.equal(
          await store.unlink({
            userId: first.userId,
            provider: first.provider,
            requireAnother: true,
          }),
          'last',
        );

        assert.deepEqual(await store.find(first.provider, first.subject), first);

        await store.link(second);

        assert.equal(
          await store.unlink({
            userId: first.userId,
            provider: first.provider,
            requireAnother: true,
          }),
          'unlinked',
        );

        assert.deepEqual(await store.listByUser(first.userId), [second]);
      },
    },
    {
      name: 'of concurrent unlinks with requireAnother, leaves the user at least one account',
      async run() {
        const userId = uniqueId('user');

        const accounts = await Promise.all(
          Array.from({ length: 4 }, async () => {
            const stored = account({ userId });

            await store.link(stored);

            return stored;
          }),
        );

        const results = await Promise.all(
          accounts.map((a) => store.unlink({ userId, provider: a.provider, requireAnother: true })),
        );

        assert.equal(results.filter((r) => r === 'unlinked').length, accounts.length - 1);
        assert.equal(results.filter((r) => r === 'last').length, 1);
        assert.equal((await store.listByUser(userId)).length, 1);
      },
    },
    {
      name: 'keeps a null issuer as null',
      async run() {
        const stored = account({ issuer: null });

        assert.equal(await store.link(stored), true);
        assert.deepEqual(await store.find(stored.provider, stored.subject), stored);
      },
    },
    {
      name: "unlinkAll removes every account of the user, names their providers, and leaves others'",
      async run() {
        const first = account();
        const second = account({ userId: first.userId });
        const neighbour = account({ provider: first.provider });

        for (const stored of [first, second, neighbour]) await store.link(stored);

        assert.deepEqual(
          (await store.unlinkAll(first.userId)).sort(),
          [first.provider, second.provider].sort(),
        );

        assert.deepEqual(await store.listByUser(first.userId), []);
        assert.equal(await store.find(first.provider, first.subject), null);
        assert.deepEqual(await store.find(neighbour.provider, neighbour.subject), neighbour);
        assert.deepEqual(await store.unlinkAll(first.userId), []);

        // The subject is free again.
        assert.equal(
          await store.link(account({ provider: first.provider, subject: first.subject })),
          true,
        );
      },
    },
    {
      name: 'stores tokens on the named account only, and ignores a missing one',
      async run() {
        const stored = account();
        const neighbour = account({ provider: stored.provider });

        await store.link(stored);
        await store.link(neighbour);

        const tokens = {
          accessToken: 'ciphertext-access',
          refreshToken: 'ciphertext-refresh',
          accessTokenExpiresAt: stored.createdAt + 3_600_000,
        };

        await store.setTokens(stored.provider, stored.subject, tokens);

        assert.deepEqual(await store.find(stored.provider, stored.subject), {
          ...stored,
          ...tokens,
        });

        assert.deepEqual(await store.find(neighbour.provider, neighbour.subject), neighbour);

        const cleared = { accessToken: null, refreshToken: null, accessTokenExpiresAt: null };

        await store.setTokens(stored.provider, stored.subject, cleared);
        assert.deepEqual(await store.find(stored.provider, stored.subject), stored);

        await store.setTokens(stored.provider, uniqueId('subject'), tokens);
        assert.equal(await store.find(stored.provider, uniqueId('subject')), null);
      },
    },
  ];
}
