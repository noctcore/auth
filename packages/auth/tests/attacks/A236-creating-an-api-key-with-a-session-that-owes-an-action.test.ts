// A236: creating an API key with a session whose account owes an action.
//
// An account that must change its password (the breach check found it on a
// list, an admin forced it) or accept new terms is confined until it does. A
// key outlives every session and every later password, so minting one is how
// a thief who holds the breached password turns the confined session into a
// standing credential the forced change never ends: by `create` straight
// away, by `authorizeCreation` for a CLI, or by a grant approved before the
// action was set and redeemed after it.
//
// Stopped by: core/auth-core.ts (`requireActingSession` reads the account's
//   pending actions from the store on every call, after the live session
//   and the disabled state, and refuses with `action_required` before the
//   flow writes anything), plugins/api-keys/create.ts (`create` and
//   `authorizeCreation` go through it; `createFromGrant` reads the actions
//   again for the owner when the grant is redeemed, so a grant from before
//   the action mints nothing), flows/session-validation.ts (the session's
//   `pendingActions`, read live, which the adapters refuse on).
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp, meta } from '../api-keys/setup';

const request = { name: 'CI', scopes: ['repo:read'], expiresIn: '1d' as const };
const REFUSED = { ok: false, code: 'action_required', reason: 'actions_pending' };

describe('A236: creating an API key with a session that owes an action', () => {
  it('refuses create and authorizeCreation for a session whose account owes any action', async () => {
    for (const action of ['change-password', 'verify-email', 'accept-terms']) {
      const t = apiKeyApp();
      const owner = await t.user('admin');

      await t.auth.accounts.requireAction({ userId: owner.userId, action });

      // The session object handed in is the one from before the action: the
      // flow reads the store, not the object.
      expect(
        await t.auth.apiKeys.create({ session: owner.session, ...request, meta: meta() }),
      ).toEqual(REFUSED);

      expect(
        await t.auth.apiKeys.authorizeCreation({
          session: owner.session,
          ...request,
          meta: meta(),
        }),
      ).toEqual(REFUSED);

      // So does the session as validation hands it over, with its actions listed.
      const valid = await t.auth.validateRequest({ token: owner.token, meta: meta() });

      if (!valid.ok) throw new Error('validation failed');

      expect(valid.value.pendingActions).toEqual([action]);

      expect(
        await t.auth.apiKeys.create({ session: valid.value, ...request, meta: meta() }),
      ).toEqual(REFUSED);

      expect(await t.store.listByUser(owner.userId)).toEqual([]);
    }
  });

  it('refuses even an action the key would serve: a key is never part of finishing one', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    await t.auth.accounts.requireAction({ userId: owner.userId, action: 'change-password' });

    const valid = await t.auth.validateRequest({ token: owner.token, meta: meta() });

    if (!valid.ok) throw new Error('validation failed');

    // A route marked for the action passes the fresh-auth check for it ...
    expect(t.auth.requireFreshAuth(valid.value, { action: 'change-password' }).ok).toBe(true);

    // ... and the key is still refused.
    expect(await t.auth.apiKeys.create({ session: valid.value, ...request, meta: meta() })).toEqual(
      REFUSED,
    );
  });

  it('mints nothing from a grant approved before the action was set', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    const grant = await t.auth.apiKeys.authorizeCreation({
      session: owner.session,
      ...request,
      meta: meta(),
    });

    if (!grant.ok) throw new Error(`authorize failed: ${grant.reason}`);

    await t.auth.accounts.requireAction({ userId: owner.userId, action: 'change-password' });

    expect(
      await t.auth.apiKeys.createFromGrant({ grant: grant.value.grant, meta: meta() }),
    ).toEqual(REFUSED);

    expect(await t.store.listByUser(owner.userId)).toEqual([]);

    expect(t.audit.events.find((e) => e.type === 'api_key.refused')).toMatchObject({
      userId: owner.userId,
      reason: 'actions_pending',
    });
  });

  it('creates keys again once the action is done', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    await t.auth.accounts.requireAction({ userId: owner.userId, action: 'accept-terms' });
    await t.auth.accounts.clearAction({ userId: owner.userId, action: 'accept-terms' });

    expect(
      await t.auth.apiKeys.create({ session: owner.session, ...request, meta: meta() }),
    ).toMatchObject({ ok: true });
  });
});
