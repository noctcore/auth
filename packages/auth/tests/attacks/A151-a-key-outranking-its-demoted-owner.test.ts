// A151: a key outranking its owner, after the owner was demoted.
//
// An admin makes a deploy key, then loses the admin role (or leaves the team).
// If the key carries its scopes as a standing grant, the script keeps admin
// rights its owner no longer has, and a demotion does not take effect until
// someone remembers the key.
//
// Stopped by: plugins/api-keys/options.ts (`permits` is required: no plugin
//   without the app's permission check), plugins/api-keys/verify.ts (the owner is
//   read from the user store on every verification, and `requireScope` asks
//   `permits` with that owner, as they stand now, for the scope the route needs),
//   plugins/api-keys/create.ts (`permits` for every scope at creation).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeys } from '../../src/plugins/api-keys';
import { MemoryApiKeyStore } from '../../src/testing';
import { apiKeyApp, PREFIX, SCOPES } from '../api-keys/setup';

describe('A151: a key outranking its owner, after the owner was demoted', () => {
  it('refuses to start without a permission check', () => {
    expect(() =>
      apiKeys({
        store: new MemoryApiKeyStore(),
        prefix: PREFIX,
        scopes: SCOPES,
        permits: undefined as never,
        isActive: 'no-disabled-accounts',
      }),
    ).toThrow('apiKeys: permits is required, so a key never outranks its owner');
  });

  it("caps the key at the owner's role on the request, not at creation", async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const { token } = await t.key(owner, { scopes: ['repo:write', 'admin'] });
    const before = await t.verify(token);

    if (!before.ok) throw new Error('verify failed');

    expect(await t.auth.apiKeys.requireScope(before.value, 'admin')).toMatchObject({ ok: true });

    t.roles.set(owner.userId, 'viewer');

    const after = await t.verify(token);

    if (!after.ok) throw new Error('verify failed');

    for (const scope of ['admin', 'repo:write'])
      expect(await t.auth.apiKeys.requireScope(after.value, scope)).toMatchObject({
        ok: false,
        code: 'forbidden',
        reason: 'scope_not_permitted',
      });

    const [lastCall] = t.permits.mock.calls.at(-1) ?? [];

    expect(lastCall?.user.id).toBe(owner.userId);
    expect(lastCall?.scope).toBe('repo:write');
  });

  it('refuses when the permission check throws', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const { token } = await t.key(owner, { scopes: ['admin'] });
    const verified = await t.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    t.permits.mockImplementation(() => {
      throw new Error('directory down');
    });

    expect(await t.auth.apiKeys.requireScope(verified.value, 'admin')).toMatchObject({
      ok: false,
      reason: 'scope_not_permitted',
    });
  });
});
