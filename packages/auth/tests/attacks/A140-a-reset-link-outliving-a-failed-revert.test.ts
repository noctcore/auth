// A140: a reset link outliving a failed email revert.
//
// An intruder holding the owner's session moves the account to their address
// and asks for a password reset there. The owner reverts the change with the
// link mailed to the old address. The revert voids every reset link of the
// account, but only after the revocation, and the revocation now throws when
// a `secureAccount` hook fails (a provider store that loses a race). If the
// voiding were skipped, the intruder's reset link would still set a password
// and sign them back in after the revert.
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
  it("voids the intruder's reset link even when the revert fails on the provider store", async () => {
    const app = await oauthApp({
      config: { logger: { warn: () => undefined, error: () => undefined } },
    });

    const owner = await app.passwordUser('ada@example.com');
    const moved = await changed(app, owner.session, 'mallory@evil.example');

    // The intruder asks for a reset at the address they moved the account to.
    await app.auth.requestPasswordReset({ email: 'mallory@evil.example', meta: meta() });
    await new Promise((resolve) => setTimeout(resolve, 0));

    const reset = (app.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';

    expect(reset).not.toBe('');

    // Only the run before the revocation fails; the one after succeeds.
    vi.spyOn(app.store, 'unlinkAll').mockRejectedValueOnce(new Error('database down'));

    await expect(app.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
      'database down',
    );

    expect(
      await app.auth.resetPassword({ token: reset, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false });
  });
});
