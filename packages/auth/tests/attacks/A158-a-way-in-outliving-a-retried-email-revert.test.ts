// A158: a way in that outlives a retried email revert.
//
// An intruder holding the owner's session makes an API key (or links their
// provider account), then moves the account to their address. The owner
// clicks the revert link mailed to the old address while the key store (or
// the provider store) is down: the revert moves the address back and ends
// the sessions, then fails in the step that removes the other ways in. The
// link is still unspent, so the owner clicks it again once the store is
// back. If the retry were refused because the account already sits at the
// restored address, the intruder's key (or link) would stay alive after a
// recovery the owner was told to repeat. And if the failed run's token sweep
// failed too, a reset link the intruder asked for at their address survives:
// a retry that kept a password set in between would keep the intruder's (and
// that link must not set one at all: it names an address the account left).
//
// Stopped by: flows/email-change.ts (`restoreAddress` lets the unspent link
//   run again on an account an earlier run moved back, removing any password
//   set since; the link is spent only once every step passes), core/auth-core.ts (`revokeAllSessions` runs the
//   `secureAccount` hooks before and after, and throws when one fails),
//   plugins/api-keys/index.ts and plugins/oauth/index.ts (their
//   `secureAccount` hooks), flows/password-reset.ts (a reset link names the
//   address it was mailed to and is refused once the account has left it).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it, vi } from 'vitest';

import { apiKeyApp, meta } from '../api-keys/setup';
import { changed } from '../flows/email-change-support';
import { NEW_PASSWORD, setup } from '../flows/setup';
import { oauthApp } from '../oauth/setup';

const quiet = { warn: () => undefined, error: () => undefined };

type App = ReturnType<typeof apiKeyApp>;

/** The intruder makes a key and moves the account; the owner's revert fails on the key store. */
async function failedRevert(t: App) {
  const owner = await t.user('member', 'ada@example.com');
  const { token } = await t.key(owner);
  const moved = await changed(t, owner.session, 'mallory@evil.example');
  const revokeAll = vi.spyOn(t.store, 'revokeAll').mockRejectedValue(new Error('store down'));

  await expect(t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
    'apiKeys: keys not revoked while securing the account',
  );

  return { owner, token, revert: moved.revert, revokeAll };
}

/** A real password reset through the link mailed to `email`; resolves to the reset's answer or error. */
async function resetPassword(t: App, email: string) {
  await t.auth.requestPasswordReset({ email, meta: meta() });
  await new Promise((resolve) => setTimeout(resolve, 0));

  const token = (t.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';

  return t.auth
    .resetPassword({ token, password: NEW_PASSWORD, meta: meta() })
    .catch((error: unknown) => error);
}

describe('A158: a way in that outlives a retried email revert', () => {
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

  it('still removes the key on a retry after a reset that keeps keys', async () => {
    const t = apiKeyApp({
      plugin: { revokeWithSessions: ['email-reverted'] },
      overrides: { logger: quiet },
    });

    const { owner, token, revert, revokeAll } = await failedRevert(t);

    revokeAll.mockRestore();

    // The owner resets the password; this app keeps keys through a reset.
    expect(await resetPassword(t, 'ada@example.com')).toMatchObject({ ok: true });
    expect(await t.verify(token)).toMatchObject({ ok: true });

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
    // The retry removes the password set since, the owner's too: they reset it again.
    expect((await t.stores.users.findCredentialById(owner.userId))?.passwordHash).toBeNull();
  });

  it('still removes the key on a retry after a reset that failed in the same outage', async () => {
    const t = apiKeyApp({ overrides: { logger: quiet } });
    const { owner, token, revert, revokeAll } = await failedRevert(t);

    // The reset writes the hash, then its own securing step fails on the key store.
    expect(await resetPassword(t, 'ada@example.com')).toBeInstanceOf(Error);
    expect((await t.stores.users.findCredentialById(owner.userId))?.passwordHash).not.toBeNull();
    expect(await t.verify(token)).toMatchObject({ ok: true });

    revokeAll.mockRestore();

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
    expect((await t.stores.users.findCredentialById(owner.userId))?.passwordHash).toBeNull();
  });

  it("refuses the intruder's reset link that outlived a failed sweep, and the retry still finishes", async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');

    const users = t.stores.users;
    const write = users.changeEmail.bind(users);
    let reset = '';

    // The intruder asks for a reset at their address just before the revert
    // moves it back (after the sweep that runs before the write), and the
    // sweep after the revocation fails: the reset link survives the run.
    vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
      await t.auth.requestPasswordReset({ email: 'mallory@evil.example', meta: meta() });
      await new Promise((resolve) => setTimeout(resolve, 0));
      reset = (t.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';
      vi.spyOn(t.auth.context.tokens, 'revokeAll').mockRejectedValueOnce(new Error('store down'));

      return write(...args);
    });

    await expect(t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(reset).not.toBe('');

    // The link was mailed to the intruder's address, which the account has left.
    expect(
      await t.auth.resetPassword({ token: reset, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'reset_address_changed' });

    const login = () =>
      t.auth.login({ email: 'ada@example.com', password: NEW_PASSWORD, meta: meta() });

    expect(await login()).toMatchObject({ ok: false });

    // The owner retries: every securing step runs again and the link is spent.
    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login()).toMatchObject({ ok: false });
    expect(await t.stores.sessions.listByUser(session.userId)).toEqual([]);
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
