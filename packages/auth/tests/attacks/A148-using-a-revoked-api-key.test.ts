// A148: using an API key after it was revoked.
//
// The owner revokes a leaked key. If verification caches keys, or revocation
// only marks a row the check does not read, the attacker keeps working for
// minutes or hours after the owner thinks the door is shut.
//
// Stopped by: plugins/api-keys/manage.ts (revoke deletes the key; revoke-all
//   deletes every key of the owner), plugins/api-keys/verify.ts (every request
//   reads the key from the store, nothing is cached), ports/api-keys.ts (revoke is
//   atomic and a last-use write never recreates a key; conformance-tested),
//   plugins/api-keys/index.ts (the `revokeWithSessions` reasons revoke every key
//   with the sessions).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp, meta } from '../api-keys/setup';

const refused = { ok: false, code: 'invalid_token', reason: 'invalid_api_key' };

describe('A148: using an API key after it was revoked', () => {
  it('refuses a revoked key on the very next request', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token, key } = await t.key(owner);

    expect(await t.verify(token)).toMatchObject({ ok: true });
    await t.auth.apiKeys.revoke({ session: owner.session, id: key.id, meta: meta() });
    expect(await t.verify(token)).toEqual(refused);
  });

  it("refuses every key after revoke-all, and only that owner's keys", async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const other = await t.user();
    const mine = [await t.key(owner), await t.key(owner)];
    const theirs = await t.key(other);

    await t.auth.apiKeys.revokeAll({ session: owner.session, meta: meta() });

    for (const { token } of mine) expect(await t.verify(token)).toEqual(refused);

    expect(await t.verify(theirs.token)).toMatchObject({ ok: true });
  });

  it('refuses every key after sign out everywhere, when the app asks for it', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['revoke-all', 'password-reset'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);

    await t.auth.sessions.revokeAll({ session: owner.session, meta: meta() });
    expect(await t.verify(token)).toEqual(refused);
  });

  it('keeps a revoked key revoked when a last-use write races the revoke', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token, key } = await t.key(owner);

    await Promise.all([
      t.verify(token),
      t.auth.apiKeys.revoke({ session: owner.session, id: key.id, meta: meta() }),
      t.verify(token),
    ]);

    expect(await t.store.find(key.id)).toBeNull();
    expect(await t.verify(token)).toEqual(refused);
  });
});
