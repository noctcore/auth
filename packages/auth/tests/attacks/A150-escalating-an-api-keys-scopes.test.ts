// A150: escalating an API key's scopes, at creation or after it.
//
// A key is a bearer credential: whatever scopes it holds, anyone holding it
// can use. Ask for a scope the app never defined (a typo the app later gives a
// meaning, a wildcard), a scope the owner does not have themselves, or widen a
// key after it was made (edit the object `verify` returned, hand-build one,
// keep using a scope the app has since removed), and a script gets more than
// anyone meant it to have.
//
// Stopped by: plugins/api-keys/options.ts (`scopes` is an allowlist checked at
//   startup; no default scope), plugins/api-keys/create.ts (every requested scope
//   must be on the allowlist and allowed to the owner by `permits`; a key with no
//   scopes is made and can do nothing; there is no flow that changes a key's
//   scopes), plugins/api-keys/verify.ts (the verified key is frozen and branded,
//   `requireScope` refuses any other object, a scope off the allowlist, or one the
//   key does not hold), plugins/api-keys/runtime.ts (`liveScopes` drops a removed
//   scope from every key).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp, meta, SCOPES } from '../api-keys/setup';

describe("A150: escalating an API key's scopes, at creation or after it", () => {
  it('refuses a scope the app never defined, and writes nothing', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    for (const scopes of [['*'], ['repo:read', 'repo:delete'], ['REPO:READ']])
      expect(
        await t.auth.apiKeys.create({
          session: owner.session,
          name: 'CI',
          scopes,
          expiresIn: '1d',
          meta: meta(),
        }),
      ).toMatchObject({ ok: false, code: 'forbidden', reason: 'unknown_scope' });

    expect(await t.store.listByUser(owner.userId)).toEqual([]);
  });

  it('refuses a scope the owner does not hold', async () => {
    const t = apiKeyApp();
    const viewer = await t.user('viewer');

    expect(
      await t.auth.apiKeys.create({
        session: viewer.session,
        name: 'CI',
        scopes: ['repo:read', 'repo:write'],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'scope_not_permitted' });
  });

  it('makes a key with no scopes that can do nothing', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const { token } = await t.key(owner, { scopes: [] });
    const verified = await t.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    expect(verified.value.scopes).toEqual([]);

    for (const scope of SCOPES)
      expect(await t.auth.apiKeys.requireScope(verified.value, scope)).toMatchObject({
        ok: false,
        reason: 'scope_not_granted',
      });
  });

  it('never widens a key: the verified object is frozen, and a hand-built one is refused', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const { token } = await t.key(owner, { scopes: ['repo:read'] });
    const verified = await t.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    expect(() => (verified.value.scopes as string[]).push('admin')).toThrow(TypeError);

    expect(await t.auth.apiKeys.requireScope(verified.value, 'admin')).toMatchObject({
      reason: 'scope_not_granted',
    });

    const forged = { ...verified.value, scopes: ['admin'] };

    expect(await t.auth.apiKeys.requireScope(forged, 'admin')).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'api_key_not_verified',
    });

    expect(Object.keys(t.auth.apiKeys)).not.toContain('update');
  });

  it('stops honouring a scope the app removed from the allowlist', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const { token } = await t.key(owner, { scopes: ['repo:read', 'admin'] });

    // The same stores under an app whose allowlist no longer has `admin`.
    const later = apiKeyApp({ plugin: { store: t.store, scopes: ['repo:read', 'repo:write'] } });

    later.stores.users.findById = t.stores.users.findById.bind(t.stores.users);

    const verified = await later.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    expect(verified.value.scopes).toEqual(['repo:read']);

    expect(await later.auth.apiKeys.requireScope(verified.value, 'admin')).toMatchObject({
      reason: 'scope_not_granted',
    });
  });
});
