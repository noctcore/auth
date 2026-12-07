/**
 * ApiKeyStore conformance: the properties the API keys plugin relies on. A
 * key id is taken once, a revoke is atomic and final (also against a
 * concurrent last-used write), revoking all of a user's keys touches nobody
 * else's, and the last-used write is a compare-and-set that writes at most
 * once per threshold, never backwards and never for a key that is gone.
 *
 * Guide: Build, "Writing a store adapter".
 */
import assert from 'node:assert/strict';
import type { ApiKeyStore, StoredApiKey } from '../../ports/api-keys';
import { systemClock } from '../../ports/clock';
import { times, uniqueId, type ConformanceCase } from '../harness';

/** 24 lowercase hex characters, like the ids the plugin mints. */
function keyId(): string {
  return uniqueId('k').slice(2, 18).padEnd(24, '0');
}

function apiKey(overrides: Partial<StoredApiKey> = {}): StoredApiKey {
  const now = systemClock.now();

  return {
    id: keyId(),
    userId: uniqueId('user'),
    name: 'CI deploy',
    hash: uniqueId('hash'),
    scopes: ['repo:read', 'repo:write'],
    createdAt: now,
    expiresAt: now + 60_000,
    lastUsedAt: null,
    ...overrides,
  };
}

export function apiKeyStoreConformance(store: ApiKeyStore): ConformanceCase[] {
  return [
    {
      name: 'creates a key, finds it by id and lists it under its owner only',
      async run() {
        const key = apiKey();

        assert.equal(await store.find(key.id), null);
        assert.equal(await store.create(key), true);
        assert.deepEqual(await store.find(key.id), key);
        assert.deepEqual(await store.listByUser(key.userId), [key]);
        assert.deepEqual(await store.listByUser(uniqueId('user')), []);
      },
    },
    {
      name: 'keeps the scopes in order, an empty scope list, and a key without an expiry',
      async run() {
        const ordered = apiKey({ scopes: ['b', 'a', 'c'] });
        const empty = apiKey({ scopes: [], expiresAt: null });

        await store.create(ordered);
        await store.create(empty);
        assert.deepEqual((await store.find(ordered.id))?.scopes, ['b', 'a', 'c']);
        assert.deepEqual(await store.find(empty.id), empty);
      },
    },
    {
      name: 'refuses a second key with a taken id, and keeps the first',
      async run() {
        const first = apiKey();
        const again = apiKey({ id: first.id, hash: uniqueId('hash') });

        assert.equal(await store.create(first), true);
        assert.equal(await store.create(again), false);
        assert.deepEqual(await store.find(first.id), first);
      },
    },
    {
      name: 'creates exactly one of many concurrent keys with one id',
      async run() {
        const id = keyId();
        const created = await times(10, () => store.create(apiKey({ id })));

        assert.equal(created.filter(Boolean).length, 1);
      },
    },
    {
      name: 'revokes a key only for its owner, once, and never finds it again',
      async run() {
        const key = apiKey();

        await store.create(key);
        assert.equal(await store.revoke(uniqueId('user'), key.id), false);
        assert.deepEqual(await store.find(key.id), key);
        assert.equal(await store.revoke(key.userId, key.id), true);
        assert.equal(await store.find(key.id), null);
        assert.equal(await store.revoke(key.userId, key.id), false);
        assert.deepEqual(await store.listByUser(key.userId), []);
      },
    },
    {
      name: 'reports a key revoked to exactly one of many concurrent revokes',
      async run() {
        const key = apiKey();

        await store.create(key);

        const results = await times(20, () => store.revoke(key.userId, key.id));

        assert.equal(results.filter(Boolean).length, 1);
        assert.equal(await store.find(key.id), null);
      },
    },
    {
      name: "revokes every key of one user and nobody else's, and reports their ids",
      async run() {
        const userId = uniqueId('user');
        const mine = [apiKey({ userId }), apiKey({ userId })];
        const theirs = apiKey();

        for (const key of [...mine, theirs]) await store.create(key);

        const removed = await store.revokeAll(userId);

        assert.deepEqual([...removed].sort(), mine.map((k) => k.id).sort());

        for (const key of mine) assert.equal(await store.find(key.id), null);

        assert.deepEqual(await store.find(theirs.id), theirs);
        assert.deepEqual(await store.revokeAll(userId), []);
      },
    },
    {
      name: 'writes the last use once per threshold, never backwards',
      async run() {
        const key = apiKey();
        const t = key.createdAt;

        await store.create(key);
        assert.equal(await store.touchLastUsed(key.id, t + 1000, t + 1000 - 300_000), true);
        assert.equal((await store.find(key.id))?.lastUsedAt, t + 1000);
        // Within the threshold: nothing written, also when asked again.
        assert.equal(await store.touchLastUsed(key.id, t + 2000, t + 2000 - 300_000), false);
        assert.equal(await store.touchLastUsed(key.id, t + 2000, t + 2000 - 300_000), false);
        assert.equal((await store.find(key.id))?.lastUsedAt, t + 1000);
        // An older moment never moves it back.
        assert.equal(await store.touchLastUsed(key.id, t + 500, t + 500 - 300_000), false);
        // Past the threshold: written.
        assert.equal(await store.touchLastUsed(key.id, t + 301_000, t + 1000), true);
        assert.equal((await store.find(key.id))?.lastUsedAt, t + 301_000);
        // The rest of the key is left as it was.
        assert.deepEqual(await store.find(key.id), { ...key, lastUsedAt: t + 301_000 });
      },
    },
    {
      name: 'writes the last use for at most one of many concurrent requests',
      async run() {
        const key = apiKey();
        const t = key.createdAt;

        await store.create(key);

        const results = await times(20, () => store.touchLastUsed(key.id, t + 1000, t));

        assert.equal(results.filter(Boolean).length, 1);
      },
    },
    {
      name: 'never recreates a revoked key through a last-use write, also when they race',
      async run() {
        const gone = apiKey();
        const t = gone.createdAt;

        await store.create(gone);
        await store.revoke(gone.userId, gone.id);
        assert.equal(await store.touchLastUsed(gone.id, t + 1000, t), false);
        assert.equal(await store.find(gone.id), null);
        assert.equal(await store.touchLastUsed(keyId(), t + 1000, t), false);

        const racing = apiKey();

        await store.create(racing);

        await Promise.all([
          store.touchLastUsed(racing.id, t + 1000, t),
          store.revoke(racing.userId, racing.id),
          store.touchLastUsed(racing.id, t + 1000, t),
        ]);

        assert.equal(await store.find(racing.id), null);
        assert.deepEqual(await store.listByUser(racing.userId), []);
      },
    },
  ];
}
