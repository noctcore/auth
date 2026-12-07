// A500: a reset link redeemed inside an email revert.
//
// An intruder holding the owner's session moves the account to their address
// and asks for a password reset there. The owner clicks the revert link. The
// revert removes the password in its address write, then ends the sessions,
// runs `secureAccount` and only then voids the reset links. A reset link
// redeemed in that window would set the intruder's password on an account the
// revert has just cleared, and the revert would still answer ok. On a retry
// of a run whose token sweep failed (A158), the intruder holds such a link
// already and only needs to time it.
//
// Stopped by: flows/email-change.ts (`restoreAddress` voids the reset,
//   verification and change tokens before every address write, not only
//   after the revocation, so no reset link outlives the write that removes
//   the password).
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it, vi } from 'vitest';

import { changed, tokenOf } from '../flows/email-change-support';
import { meta, NEW_PASSWORD, setup, settled } from '../flows/setup';

const quiet = { warn: () => undefined, error: () => undefined };

type App = ReturnType<typeof setup>;

/** The intruder asks for a reset at the address the account names now; resolves to the link. */
async function requestReset(t: App, email: string): Promise<string> {
  await t.auth.requestPasswordReset({ email, meta: meta() });
  await settled();

  return tokenOf(t.mailer.last('password-reset')?.url);
}

/** Runs `during` right after the next address write commits, before the revert goes on. */
function afterNextWrite(t: App, during: () => Promise<void>) {
  const users = t.stores.users;
  const write = users.changeEmail.bind(users);

  vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
    const written = await write(...args);

    await during();

    return written;
  });
}

/** Runs `before` right before the next address write reaches the store. */
function beforeNextWrite(t: App, before: () => Promise<void>) {
  const users = t.stores.users;
  const write = users.changeEmail.bind(users);

  vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
    await before();

    return write(...args);
  });
}

/** Redeems the reset link with the intruder's password; resolves to the reset's answer. */
const redeem = (t: App, token: string) =>
  t.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

const login = (t: App) =>
  t.auth.login({ email: 'ada@example.com', password: NEW_PASSWORD, meta: meta() });

describe('A500: a reset link redeemed inside an email revert', () => {
  it("refuses the intruder's reset link between the revert's address write and its token sweep", async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    const reset = await requestReset(t, 'mallory@evil.example');
    let redeemed: unknown;

    expect(reset).not.toBe('');

    afterNextWrite(t, async () => {
      redeemed = await redeem(t, reset);
    });

    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(redeemed).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
  });

  it('refuses a reset link that outlived a failed run, redeemed inside the retry', async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    let reset = '';

    // The first run: the intruder asks for a reset just before the address
    // goes back, then the run's token sweep fails, so the link survives it.
    beforeNextWrite(t, async () => {
      reset = await requestReset(t, 'mallory@evil.example');
      vi.spyOn(t.auth.context.tokens, 'revokeAll').mockRejectedValueOnce(new Error('store down'));
    });

    await expect(t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(reset).not.toBe('');

    expect(
      await t.auth.context.tokens.findKeyed('email-revert-retry', moved.revert),
    ).not.toBeNull();

    // The retry: the intruder redeems that link once the address write is in.
    let redeemed: unknown;

    afterNextWrite(t, async () => {
      redeemed = await redeem(t, reset);
    });

    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(redeemed).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
    expect(await t.stores.sessions.listByUser(session.userId)).toEqual([]);
  });
});
