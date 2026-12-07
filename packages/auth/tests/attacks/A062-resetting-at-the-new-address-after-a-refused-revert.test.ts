// A062: resetting the password at the intruder's address after a refused revert.
//
// The old address got an account anyway (a path of the app that creates users
// without asking for the hold, or a race with sign-up), so the owner's revert
// cannot restore it. The account still names the intruder's address B. The
// revert removed the password and every session, but a reset mailed to B, a
// reset link issued earlier, or a session minted by the app's own SSO would
// hand the account straight back.
//
// Stopped by: flows/email-lockout.ts (a refused revert locks the account out:
//   no session is issued for it, a reset request for it sends nothing and a
//   reset link for it is refused (a reset page's link check included), each
//   with the ordinary answer and before any password is hashed; the lockout never lapses, and the owner's revert
//   link lives as long), flows/email-change.ts (the
//   revert sets the lockout before the write that removes the password,
//   and a finished revert ends it; a link refuses once the account no longer
//   names the address it moved to), create-auth.ts (`clearEmailRevertLockout`
//   for support, which also voids the revert link and the hold, and
//   `isAddressHeld` for the app's own user-creating paths).
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it, vi } from 'vitest';

import { meta, PASSWORD, queued, requestAndDrain, tokenOf } from './support';
import { changed } from '../flows/email-change-support';

const OWNER = 'ada@example.com';
const INTRUDER = 'mallory@example.com';

/** An account moved from OWNER to INTRUDER, OWNER taken past the hold, and the owner's revert refused. */
async function refusedRevert() {
  const t = queued();
  const { session } = await t.signedInUser(OWNER);
  const taken = await changed(t, session, INTRUDER);

  // An app path that created a user without asking `auth.isAddressHeld`.
  const squatter = await t.stores.users.create({ email: OWNER as never, passwordHash: 'x' });

  expect(await t.auth.revertEmailChange({ token: taken.revert, meta: meta() })).toMatchObject({
    ok: false,
    reason: 'email_revert_address_taken',
  });

  return { t, userId: session.userId, revert: taken.revert, squatterId: squatter?.id ?? '' };
}

describe('A062: resetting the password at the intruder address after a refused revert', () => {
  it('a reset request for the intruder address sends nothing and answers as usual', async () => {
    const { t, userId } = await refusedRevert();
    const before = t.mailer.sent.length;

    expect(await t.auth.requestPasswordReset({ email: INTRUDER, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    await t.drain();

    expect(t.mailer.sent.slice(before)).toEqual([]);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'password.reset_request_ignored',
      userId,
      reason: 'email_revert_lockout',
    });
  });

  it('a reset link issued before the lockout is refused like a dead one, without hashing the password', async () => {
    const { t, userId } = await refusedRevert();

    // Suppose a reset link survived (it is voided by the revert; this one is minted after).
    const link = await t.auth.context.tokens.issueLink('password-reset', userId, 60_000, {
      email: INTRUDER,
    });

    const hash = vi.spyOn(t.auth.context.hasher, 'hash');

    expect(
      await t.auth.resetPassword({
        token: link.token,
        password: 'a brand new passphrase',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(hash).not.toHaveBeenCalled();
    expect((await t.stores.users.findCredentialById(userId))?.passwordHash).toBeNull();
  });

  it('a reset page checking that link on load sees a dead link', async () => {
    const { t, userId } = await refusedRevert();

    const link = await t.auth.context.tokens.issueLink('password-reset', userId, 60_000, {
      email: INTRUDER,
    });

    expect(await t.auth.inspectPasswordReset({ token: link.token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'password.reset_inspect_failed',
      reason: 'email_revert_lockout',
    });
  });

  it('no session is issued for the account, even with a password set behind the library', async () => {
    const { t, userId } = await refusedRevert();

    await t.stores.users.setPasswordHash(userId, await t.auth.context.hasher.hash(PASSWORD));

    expect(await t.auth.login({ email: INTRUDER, password: PASSWORD, meta: meta() })).toMatchObject(
      {
        ok: false,
        code: 'invalid_credentials',
      },
    );

    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
  });

  it('the owner finishes with the same link once the old address is free, after the usual 7 days, and the lockout ends', async () => {
    const { t, userId, revert, squatterId } = await refusedRevert();

    t.clock.advance(30 * 24 * 60 * 60_000);
    await t.stores.users.setEmail(squatterId, 'elsewhere@example.com' as never);

    expect((await t.auth.revertEmailChange({ token: revert, meta: meta() })).ok).toBe(true);
    expect((await t.stores.users.findById(userId))?.email).toBe(OWNER);

    await requestAndDrain(t, OWNER);

    const reset = tokenOf(t.mailer.last('password-reset')?.url);

    expect(
      (await t.auth.resetPassword({ token: reset, password: 'the owner again!', meta: meta() })).ok,
    ).toBe(true);
  });

  it('support ends the lockout with clearEmailRevertLockout, audited for review', async () => {
    const { t, userId } = await refusedRevert();

    await t.auth.clearEmailRevertLockout({ userId, meta: meta() });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.revert_lockout_cleared',
      userId,
      data: { review: true },
    });

    await requestAndDrain(t, INTRUDER);

    expect(t.mailer.last('password-reset')).toMatchObject({ to: INTRUDER });
  });

  it('the lockout never lapses while the account names the intruder address, and the owner link keeps working', async () => {
    const { t, userId, revert, squatterId } = await refusedRevert();

    t.clock.advance(10 * 365 * 24 * 60 * 60_000);

    const before = t.mailer.sent.length;

    await requestAndDrain(t, INTRUDER);

    expect(t.mailer.sent.slice(before)).toEqual([]);

    expect(await t.auth.context.tokens.findLive('email-revert-lockout', userId)).toMatchObject({
      expiresAt: Date.UTC(9999, 11, 31),
    });

    await t.stores.users.setEmail(squatterId, 'elsewhere@example.com' as never);

    expect((await t.auth.revertEmailChange({ token: revert, meta: meta() })).ok).toBe(true);
    expect(await t.auth.context.tokens.findLive('email-revert-lockout', userId)).toBeNull();
  });

  it('support settling the account kills the owner link, even once the old address comes free years later', async () => {
    const { t, userId, revert, squatterId } = await refusedRevert();
    const SAFE = 'ada.safe@example.com';

    // Support moves the account to an address the owner proved to them, sets
    // a password with the owner, and clears the lockout.
    await t.stores.users.setEmail(userId, SAFE as never);
    await t.stores.users.setPasswordHash(userId, await t.auth.context.hasher.hash(PASSWORD));
    await t.auth.clearEmailRevertLockout({ userId, meta: meta() });

    expect(await t.auth.context.tokens.findLive('email-revert', userId)).toBeNull();
    expect(await t.auth.isAddressHeld(OWNER)).toBe(false);

    t.clock.advance(3 * 365 * 24 * 60 * 60_000);
    await t.stores.users.setEmail(squatterId, 'elsewhere@example.com' as never);

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(await t.stores.users.findCredentialById(userId)).toMatchObject({
      email: SAFE,
      passwordHash: expect.stringMatching(/./u) as unknown,
    });

    expect(await t.auth.context.tokens.findLive('email-revert-lockout', userId)).toBeNull();
  });

  it('a link clicked after support moved the account, before any clear, changes nothing and locks nothing', async () => {
    const { t, userId, revert } = await refusedRevert();
    const SAFE = 'ada.safe@example.com';

    await t.stores.users.setEmail(userId, SAFE as never);
    await t.stores.users.setPasswordHash(userId, await t.auth.context.hasher.hash(PASSWORD));
    await t.auth.clearEmailRevertLockout({ userId, meta: meta() });

    // Even a link that somehow survived the clear refuses once the account left the intruder address.
    const stray = await t.auth.context.tokens.issueLink('email-revert', userId, 60_000, {
      email: OWNER,
      to: INTRUDER,
    });

    for (const token of [revert, stray.token]) {
      expect(await t.auth.revertEmailChange({ token, meta: meta() })).toMatchObject({
        ok: false,
        code: 'invalid_token',
      });
    }

    expect(t.audit.events.at(-1)).toMatchObject({ reason: 'email_revert_address_moved' });
    expect((await t.stores.users.findCredentialById(userId))?.passwordHash).not.toBeNull();
    expect(await t.auth.context.tokens.findLive('email-revert-lockout', userId)).toBeNull();
  });

  it('isAddressHeld names a held address, so an app path can refuse it', async () => {
    const t = queued();
    const { session } = await t.signedInUser(OWNER);

    expect(await t.auth.isAddressHeld(OWNER)).toBe(false);

    await changed(t, session, INTRUDER);

    expect(await t.auth.isAddressHeld(' Ada@Example.com ')).toBe(true);
    expect(await t.auth.isAddressHeld(INTRUDER)).toBe(false);
    expect(await t.auth.isAddressHeld('not an address')).toBe(false);
  });

  it('refuses a reset link minted for the intruder address in the moment the revert removes the password', async () => {
    const t = queued();
    const { session } = await t.signedInUser(OWNER);
    const taken = await changed(t, session, INTRUDER);

    await t.stores.users.create({ email: OWNER as never, passwordHash: 'x' });

    const users = t.stores.users;
    const write = users.changeEmail.bind(users);
    let redeemed: unknown;

    // The first write finds the old address taken; the second removes the
    // password and keeps the intruder's address. Right after it, a reset job
    // that looked the account up earlier mints its link, and it is redeemed.
    vi.spyOn(users, 'changeEmail')
      .mockImplementationOnce(write)
      .mockImplementationOnce(async (...args) => {
        const written = await write(...args);

        const link = await t.auth.context.tokens.issueLink(
          'password-reset',
          session.userId,
          60_000,
          {
            email: INTRUDER,
          },
        );

        redeemed = await t.auth.resetPassword({
          token: link.token,
          password: 'a brand new passphrase',
          meta: meta(),
        });

        return written;
      });

    expect(await t.auth.revertEmailChange({ token: taken.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_address_taken',
    });

    expect(redeemed).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
  });
});
