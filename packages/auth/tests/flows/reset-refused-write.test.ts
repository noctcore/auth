// A reset whose password write the store refuses (an app's write guard, an
// account closed after the hooks ran) must leave no other reset link, code,
// ticket or pending email change of the account alive to try again.
import { describe, expect, it, vi } from 'vitest';
import { PASSWORD_PURPOSES } from '../../src/flows/settings';
import { codeFor, EMAIL, linkFor, meta, NEW_PASSWORD, queued } from '../attacks/support';

/** The account's live password tokens, by purpose. */
async function liveTokens(t: ReturnType<typeof queued>, userId: string) {
  const found = await Promise.all(
    PASSWORD_PURPOSES.map(async (purpose) => [
      purpose,
      await t.stores.tokens.findByUser(purpose, userId),
    ]),
  );

  return found.filter(([, token]) => token !== null).map(([purpose]) => purpose);
}

describe('a reset whose write the store refuses', () => {
  it('voids the pending code when a code ticket is refused', async () => {
    const t = queued({ passwordReset: { kind: 'code' } });
    const { session } = await t.signedInUser(EMAIL);

    const verified = await t.auth.verifyPasswordResetCode({
      email: EMAIL,
      code: await codeFor(t),
      meta: meta(),
    });

    if (!verified.ok) throw new Error('code refused');

    // A second reset asked for meanwhile: its code is waiting in the mailbox.
    const pending = await codeFor(t);

    vi.spyOn(t.stores.users, 'setPasswordHash').mockResolvedValueOnce(false);

    const refused = await t.auth.resetPassword({
      token: verified.value.ticket,
      password: NEW_PASSWORD,
      meta: meta(),
    });

    expect(refused).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'reset_write_refused',
    });

    expect(await liveTokens(t, session.userId)).toEqual([]);

    const later = await t.auth.verifyPasswordResetCode({
      email: EMAIL,
      code: pending,
      meta: meta(),
    });

    expect(!later.ok && later.code).toBe('invalid_token');
  });

  it('voids a pending email change when a link is refused', async () => {
    const t = queued();
    const { session } = await t.signedInUser(EMAIL);

    await t.auth.requestEmailChange({ session, newEmail: 'new@example.com', meta: meta() });

    const link = await linkFor(t);

    expect(await liveTokens(t, session.userId)).toHaveLength(2);

    vi.spyOn(t.stores.users, 'setPasswordHash').mockResolvedValueOnce(false);

    const refused = await t.auth.resetPassword({
      token: link,
      password: NEW_PASSWORD,
      meta: meta(),
    });

    expect(refused).toMatchObject({ ok: false, reason: 'reset_write_refused' });
    expect(await liveTokens(t, session.userId)).toEqual([]);
  });

  it('refuses a reset whose password was removed between its read and its write', async () => {
    const t = queued();
    const { session } = await t.signedInUser(EMAIL);
    const link = await linkFor(t);
    const tokens = t.auth.context.tokens;
    const redeem = tokens.redeemLink.bind(tokens);

    // An email revert's write (the address kept, the password removed) lands
    // after the reset read the account and redeemed its link.
    vi.spyOn(tokens, 'redeemLink').mockImplementationOnce(async (...args) => {
      const redeemed = await redeem(...args);

      await t.stores.users.changeEmail(session.userId, {
        from: EMAIL as never,
        to: EMAIL as never,
        clearPassword: true,
      });

      return redeemed;
    });

    expect(
      await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
    ).toEqual({ ok: false, code: 'invalid_token', reason: 'reset_write_refused' });

    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    // The link is spent and every other password token voided, as on any refused write.
    expect(await liveTokens(t, session.userId)).toEqual([]);

    expect(
      await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });
  });

  it('applies a reset over a hash a sign-in rehashed between its read and its write', async () => {
    const t = queued();
    const { session } = await t.signedInUser(EMAIL);
    const link = await linkFor(t);
    const tokens = t.auth.context.tokens;
    const redeem = tokens.redeemLink.bind(tokens);
    const before = (await t.stores.users.findCredentialById(session.userId))?.passwordHash ?? '';

    // A sign-in rehashes the same password (same address, a new hash) after
    // the reset read the account.
    vi.spyOn(tokens, 'redeemLink').mockImplementationOnce(async (...args) => {
      const redeemed = await redeem(...args);

      await t.stores.users.setPasswordHash(session.userId, `${before}-rehashed`, {
        expected: before,
      });

      return redeemed;
    });

    expect(
      await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
    ).toEqual({ ok: true, value: undefined });

    expect(
      await t.auth.login({ email: EMAIL, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it("refuses the retry when the address moves between the retry's read and its write", async () => {
    const t = queued();
    const { session } = await t.signedInUser(EMAIL);
    const link = await linkFor(t);
    const tokens = t.auth.context.tokens;
    const users = t.stores.users;
    const redeem = tokens.redeemLink.bind(tokens);
    const find = users.findCredentialById.bind(users);
    const before = (await users.findCredentialById(session.userId))?.passwordHash ?? '';

    // A sign-in rehash makes the first write refuse, so the reset reads the
    // account again to retry...
    vi.spyOn(tokens, 'redeemLink').mockImplementationOnce(async (...args) => {
      const redeemed = await redeem(...args);

      await users.setPasswordHash(session.userId, `${before}-rehashed`, { expected: before });

      return redeemed;
    });

    // ...and the account moves to another address right after that read (the
    // hash stays, so only the store's address check can refuse the retry).
    vi.spyOn(users, 'findCredentialById')
      .mockImplementationOnce(find)
      .mockImplementationOnce(async (id) => {
        const read = await find(id);

        await users.changeEmail(session.userId, {
          from: EMAIL as never,
          to: 'moved@example.com' as never,
        });

        return read;
      });

    expect(
      await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
    ).toEqual({ ok: false, code: 'invalid_token', reason: 'reset_write_refused' });

    expect(await find(session.userId)).toMatchObject({
      email: 'moved@example.com',
      passwordHash: `${before}-rehashed`,
    });
  });
});
