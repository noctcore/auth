// A155: a way in that outlives a retried email revert.
//
// An intruder holding the owner's session makes an API key (or links their
// provider account), then moves the account to their address. The owner
// clicks the revert link mailed to the old address while the key store (or
// the provider store) is down: the revert moves the address back and ends
// the sessions, then fails in the step that removes the other ways in. The
// link is still unspent, so the owner clicks it again once the store is
// back. If the retry were refused because the account already sits at the
// restored address, the intruder's key (or link) would stay alive after a
// recovery the owner was told to repeat.
//
// Stopped by: flows/email-change.ts (`restoreAddress` lets the unspent link
//   run again on an account an earlier run moved back; the link is spent only
//   once every step passes), core/auth-core.ts (`revokeAllSessions` runs the
//   `secureAccount` hooks before and after, and throws when one fails),
//   plugins/api-keys/index.ts and plugins/oauth/index.ts (their
//   `secureAccount` hooks).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it, vi } from 'vitest';

import { apiKeyApp, meta } from '../api-keys/setup';
import { changed } from '../flows/email-change-support';
import { oauthApp } from '../oauth/setup';

const quiet = { warn: () => undefined, error: () => undefined };

describe('A155: a way in that outlives a retried email revert', () => {
  it("removes the intruder's key when the owner retries a revert that failed on the key store", async () => {
    const t = apiKeyApp({ overrides: { logger: quiet } });
    const owner = await t.user('member', 'ada@example.com');
    const { token } = await t.key(owner);
    const moved = await changed(t, owner.session, 'mallory@evil.example');

    const revokeAll = vi.spyOn(t.store, 'revokeAll').mockRejectedValue(new Error('store down'));

    await expect(t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
      'apiKeys: keys not revoked while securing the account',
    );

    expect(await t.verify(token)).toMatchObject({ ok: true });

    revokeAll.mockRestore();

    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
    expect((await t.stores.users.findById(owner.userId))?.email).toBe('ada@example.com');
  });

  it("removes the intruder's provider link when the owner retries a revert that failed on the provider store", async () => {
    const app = await oauthApp({ config: { logger: quiet } });
    const owner = await app.passwordUser('ada@example.com');

    app.idp.user('mallory', { email: 'mallory@evil.example', emailVerified: true });
    expect(await app.link(owner.session, 'mallory')).toMatchObject({ ok: true });

    const moved = await changed(app, owner.session, 'mallory@evil.example');

    const unlinkAll = vi
      .spyOn(app.store, 'unlinkAll')
      .mockRejectedValue(new Error('database down'));

    await expect(app.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
      'database down',
    );

    expect(await app.store.listByUser(owner.session.userId)).toHaveLength(1);

    unlinkAll.mockRestore();

    expect(await app.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(await app.store.listByUser(owner.session.userId)).toEqual([]);
  });
});
