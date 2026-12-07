// A149: replaying an API key after its owner was disabled or deleted.
//
// The account is closed (a leaver, a banned user, a GDPR deletion) but the
// key row is not touched: if verification only checks the key, the script
// keeps acting for an account that no longer exists, or that the app turned
// off on purpose.
//
// Stopped by: plugins/api-keys/verify.ts (after the secret matched, the owner is
//   read from the user store, which finds no deleted or soft-deleted user, and
//   `isActive` runs; either refusal answers like any dead key),
//   plugins/api-keys/options.ts (`isActive` is required, a check or the spelled
//   out 'no-disabled-accounts', so an app that disables users in its own hooks
//   cannot leave it out by accident; a throw refuses),
//   plugins/api-keys/create.ts (the same owner checks at creation and when a grant
//   is redeemed).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeys } from '../../src/plugins/api-keys';
import { MemoryApiKeyStore } from '../../src/testing';
import { apiKeyApp, PREFIX, SCOPES } from '../api-keys/setup';

describe('A149: replaying an API key after its owner was disabled or deleted', () => {
  it('refuses to start without an answer on disabled accounts', () => {
    const options = {
      store: new MemoryApiKeyStore(),
      prefix: PREFIX,
      scopes: SCOPES,
      permits: () => true,
    };

    expect(() => apiKeys(options as never)).toThrow('apiKeys: isActive is required');

    expect(() => apiKeys({ ...options, isActive: 'all' as never })).toThrow(
      'apiKeys: isActive is required',
    );

    expect(() => apiKeys({ ...options, isActive: 'no-disabled-accounts' })).not.toThrow();
  });

  it('refuses the key of a deleted (soft-deleted) owner', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);

    await t.stores.users.softDelete(owner.userId);

    expect(await t.verify(token)).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'owner_missing',
    });
  });

  it('refuses the key of an owner the app disabled, at once', async () => {
    const disabled = new Set<string>();
    const t = apiKeyApp({ plugin: { isActive: (user) => !disabled.has(user.id) } });
    const owner = await t.user();
    const { token } = await t.key(owner);

    expect(await t.verify(token)).toMatchObject({ ok: true });
    disabled.add(owner.userId);

    expect(await t.verify(token)).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'owner_inactive',
    });
  });

  it('refuses when the activity check throws', async () => {
    let broken = false;

    const t = apiKeyApp({
      plugin: {
        isActive: () => {
          if (broken) throw new Error('directory down');

          return true;
        },
      },
    });

    const { token } = await t.key(await t.user());

    broken = true;
    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'owner_inactive' });
  });
});
