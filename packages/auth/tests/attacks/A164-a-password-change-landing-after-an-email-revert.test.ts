// A164: a password change landing after an email revert.
//
// An intruder holds a session and the current password, and has moved the
// account to their address. They start a password change; the change proves
// the current password and hashes the new one (slow by design), and in that
// time the owner's revert moves the address back and removes the password.
// If the change then wrote its hash unconditionally, the intruder's new
// password would sit on the restored account, and the change would even
// re-issue the intruder's session after the revert ended it. Looping changes
// makes the timing easy to hit.
//
// Stopped by: flows/password-change.ts (`changePassword` writes the hash as
//   a compare-and-set on the hash it verified and on the address the account
//   had, so the revert's write in between makes it refuse), flows/
//   password-write.ts (`writePasswordHash` with `expected` and `email`),
//   ports/stores.ts (`setPasswordHash` with `email`, in the same statement).
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it, vi } from 'vitest';

import { changed } from '../flows/email-change-support';
import { meta, NEW_PASSWORD, PASSWORD, setup } from '../flows/setup';

const quiet = { warn: () => undefined, error: () => undefined };

describe('A164: a password change landing after an email revert', () => {
  it("refuses the intruder's password change when the revert lands while it hashes", async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    const core = t.auth.context;
    const hash = core.hashNewPassword.bind(core);
    let reverted: unknown;

    // The owner's revert runs between the change's proof and its write.
    vi.spyOn(core, 'hashNewPassword').mockImplementationOnce(async (...args) => {
      const hashed = await hash(...args);

      reverted = await t.auth.revertEmailChange({ token: moved.revert, meta: meta() });

      return hashed;
    });

    const change = await t.auth.changePassword({
      session: moved.session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    expect(reverted).toMatchObject({ ok: true });
    expect(change).toMatchObject({ ok: false, code: 'session_expired' });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'password.change_failed',
      reason: 'write_refused',
    });

    expect(await t.stores.users.findCredentialById(session.userId)).toMatchObject({
      email: 'ada@example.com',
      passwordHash: null,
    });

    expect(
      await t.auth.login({ email: 'ada@example.com', password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false });

    expect(await t.stores.sessions.listByUser(session.userId)).toEqual([]);
  });
});
