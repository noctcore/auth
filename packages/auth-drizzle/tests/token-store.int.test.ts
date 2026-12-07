// The token store beyond the conformance suite: what it reads back from a
// row another writer left odd, and an empty purpose list that deletes nothing.
import { eq } from 'drizzle-orm';
import { afterAll, describe, expect, it } from 'vitest';
import { uniqueId } from '@noctcore/auth/testing';
import { authTokens, DrizzleTokenStore } from '../src';
import { databaseUrl, nodePostgres } from './support/database';

describe.skipIf(!databaseUrl)('drizzle token store on postgres', () => {
  const open = nodePostgres();

  afterAll(async () => {
    await open.close();
  });

  const store = new DrizzleTokenStore({ db: open.db });

  function token(userId = uniqueId('user')) {
    return {
      purpose: 'conformance',
      userId,
      hash: uniqueId('hash'),
      expiresAt: Date.now() + 60_000,
      attempts: 0,
      data: { email: 'person@example.com' },
    };
  }

  it('reads data that is not an object as empty', async () => {
    const t = token();

    await store.put(t);

    for (const odd of [['a', 'b'], 'text', 7]) {
      await open.db
        .update(authTokens)
        .set({ data: odd as never })
        .where(eq(authTokens.hash, t.hash));

      expect((await store.find(t.purpose, t.hash))?.data).toEqual({});
    }
  });

  it('deletes nothing for an empty list of purposes', async () => {
    const t = token();

    await store.put(t);
    await store.deleteByUser(t.userId, []);
    expect(await store.findByUser(t.purpose, t.userId)).toEqual(t);
  });
});
