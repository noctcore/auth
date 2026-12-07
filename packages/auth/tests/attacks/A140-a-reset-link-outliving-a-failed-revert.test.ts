// A140: a reset link outliving a failed email revert.
//
// An intruder holding the owner's session moves the account to their address
// and asks for a password reset there. The owner reverts the change with the
// link mailed to the old address. The revert voids every reset link of the
// account before its address write and again after the revocation, and the
// revocation throws when a `secureAccount` hook fails (a provider store that
// loses a race). A link minted while the write runs (a reset job that looked
// the account up just before it) is seen only by the sweep after the
// revocation: if a failed hook skipped that sweep, the link would stay live.
// (It names the intruder's address, so the reset itself refuses it too; the
// sweep is the first fence.)
//
// Stopped by: flows/email-change.ts (`revertEmailChange` voids the tokens in
//   a `finally` around the revocation), core/auth-core.ts
//   (`revokeAllSessions` throws only after the sessions are revoked).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it, vi } from 'vitest';

import { changed } from '../flows/email-change-support';
import { NEW_PASSWORD } from '../flows/setup';
import { meta, oauthApp } from '../oauth/setup';

describe('A140: a reset link outliving a failed email revert', () => {
  it('voids a reset link minted during the write even when the revert fails on the provider store', async () => {
    const app = await oauthApp({
      config: { logger: { warn: () => undefined, error: () => undefined } },
    });

    const owner = await app.passwordUser('ada@example.com');
    const moved = await changed(app, owner.session, 'mallory@evil.example');
    const users = app.stores.users;
    const write = users.changeEmail.bind(users);
    let reset = '';

    // The intruder's reset link is minted after the sweep that runs before the
    // write, at the address the account still names.
    vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
      await app.auth.requestPasswordReset({ email: 'mallory@evil.example', meta: meta() });
      await new Promise((resolve) => setTimeout(resolve, 0));
      reset = (app.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';

      return write(...args);
    });

    // Only the run before the revocation fails; the one after succeeds.
    vi.spyOn(app.store, 'unlinkAll').mockRejectedValueOnce(new Error('database down'));

    await expect(app.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
      'database down',
    );

    expect(reset).not.toBe('');

    expect(
      await app.auth.context.tokens.findLive('password-reset', owner.session.userId),
    ).toBeNull();

    expect(
      await app.auth.resetPassword({ token: reset, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false });
  });
});
