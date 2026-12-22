// A220: an email change trusting an old address nobody verified.
//
// The revert link of an email change goes to the old address. An address the
// account never verified says nothing about who reads its mailbox, so it gets
// no link, no notice and no hold.
//
// Stopped by: flows/email-change.ts (a confirm issues the revert link, mails
//   the old address and holds it only when the account's `emailVerified` flag
//   is set, read again just before). The flag is all it checks: with
//   `emailVerification.linkWithoutSession` whoever opens the mailed link sets
//   it, and a test below pins that such an address still gets the link.
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it } from 'vitest';

import { meta, PASSWORD, settled, setup, tokenOf } from './support';
import { TOKEN_PURPOSE } from '../../src/crypto/purposes';
import { changed } from '../flows/email-change-support';

const OLD = 'ada@example.com';
const NEW = 'ada@example.org';
const UNVERIFIED = { verified: false };

/** A signed-in account on `OLD`, which nobody verified. */
async function account() {
  const t = setup();
  const { session } = await t.signedInUser(OLD);

  t.mailer.sent.length = 0;

  return { ...t, session };
}

type App = Awaited<ReturnType<typeof account>>;

const liveRevert = (t: App) =>
  t.stores.tokens.findByUser(TOKEN_PURPOSE.emailRevert, t.session.userId);

describe('A220: an email change trusting an old address nobody verified', () => {
  it('mails an unverified old address nothing and stores no revert link', async () => {
    const t = await account();

    await changed(t, t.session, NEW, UNVERIFIED);
    await settled();

    expect(t.mailer.sent.map((mail) => mail.to)).toEqual([NEW]);
    expect(await liveRevert(t)).toBeNull();

    expect(await t.stores.users.findById(t.session.userId)).toMatchObject({
      email: NEW,
      emailVerified: true,
    });
  });

  it('does not hold an unverified old address: its real owner can sign up on it', async () => {
    const t = await account();

    await changed(t, t.session, NEW, UNVERIFIED);

    expect(await t.auth.isAddressHeld(OLD)).toBe(false);

    await t.auth.register({ email: OLD, password: PASSWORD, meta: meta() });

    const other = await t.stores.users.findCredentialByEmail(OLD as never);

    expect(other).toMatchObject({ emailVerified: false });
    expect(other?.id).not.toBe(t.session.userId);
  });

  it('says so in the audit row, and lets the owner change the address again', async () => {
    const t = await account();
    const { session } = await changed(t, t.session, NEW, UNVERIFIED);

    expect(t.audit.events.find((event) => event.type === 'email.changed')).toMatchObject({
      data: { revertible: false },
    });

    // The address the first change left is verified, so this one can be undone.
    const { revert } = await changed(t, session, 'ada@example.net', UNVERIFIED);

    expect(t.mailer.last('email-changed')?.to).toBe(NEW);
    expect(await t.auth.isAddressHeld(NEW)).toBe(true);
    expect((await t.auth.revertEmailChange({ token: revert, meta: meta() })).ok).toBe(true);

    expect(await t.stores.users.findById(t.session.userId)).toMatchObject({
      email: NEW,
      emailVerified: true,
    });
  });

  it('drops a link and a hold an earlier confirm left when its move failed', async () => {
    const t = await account();
    const { tokens } = t.auth.context;

    // What a confirm of an earlier version wrote before its address write threw.
    const { token } = await tokens.issueLink(
      TOKEN_PURPOSE.emailRevert,
      t.session.userId,
      7 * 24 * 60 * 60_000,
      { email: OLD, to: NEW },
    );

    await tokens.putKeyed(
      TOKEN_PURPOSE.emailReserved,
      t.session.userId,
      `email-reserved:${OLD}`,
      7 * 24 * 60 * 60_000,
    );

    await changed(t, t.session, NEW, UNVERIFIED);

    expect(await t.auth.isAddressHeld(OLD)).toBe(false);

    expect(await t.auth.revertEmailChange({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });
  });

  it('marks a new revert link as issued to a verified address', async () => {
    const t = await account();

    await changed(t, t.session, NEW);

    expect((await liveRevert(t))?.data).toEqual({ email: OLD, to: NEW, verified: 'true' });
  });

  it('decides on the address as it stands after the pending tokens are voided', async () => {
    const t = await account();
    const sweep = t.stores.tokens.deleteByUser.bind(t.stores.tokens);

    // A verification that was under way finishes while the confirm voids the tokens.
    t.stores.tokens.deleteByUser = async (userId, purposes) => {
      await sweep(userId, purposes);

      if (purposes?.includes(TOKEN_PURPOSE.emailVerification))
        await t.stores.users.markEmailVerified(userId, OLD as never);
    };

    await changed(t, t.session, NEW, UNVERIFIED);

    expect(await liveRevert(t)).not.toBeNull();
    expect(t.mailer.last('email-changed')?.to).toBe(OLD);
  });

  it('issues nothing when the account left the old address while the tokens were voided', async () => {
    const t = await account();
    const sweep = t.stores.tokens.deleteByUser.bind(t.stores.tokens);

    t.stores.tokens.deleteByUser = async (userId, purposes) => {
      await sweep(userId, purposes);

      if (purposes?.includes(TOKEN_PURPOSE.emailVerification))
        await t.stores.users.changeEmail(userId, {
          from: OLD as never,
          to: 'moved@example.net' as never,
        });
    };

    await expect(changed(t, t.session, NEW)).rejects.toThrow('email_change_address_changed');
    expect(await liveRevert(t)).toBeNull();
    expect(await t.auth.isAddressHeld(OLD)).toBe(false);
  });

  it('counts an address verified by a link opened with no session as verified', async () => {
    const t = setup({ emailVerification: { kind: 'link', linkWithoutSession: true } });
    const { session } = await t.signedInUser(OLD);

    // Nothing in the flow shows who opened the link.
    const opened = await t.auth.verifyEmailLink({
      token: tokenOf(t.mailer.last('verify-email')?.url),
      session: null,
      meta: meta(),
    });

    expect(opened).toEqual({ ok: true, value: { session: null } });

    const login = await t.auth.login({ email: OLD, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    expect(login.value.session.session.userId).toBe(session.userId);
    await changed(t, login.value.session.session as typeof session, NEW, UNVERIFIED);

    expect(t.mailer.last('email-changed')?.to).toBe(OLD);
  });

  it('still gives a verified old address its link and its hold', async () => {
    const t = await account();
    const { revert } = await changed(t, t.session, NEW);

    expect(t.mailer.last('email-changed')?.to).toBe(OLD);
    expect(await t.auth.isAddressHeld(OLD)).toBe(true);

    expect(t.audit.events.find((event) => event.type === 'email.changed')).not.toHaveProperty(
      'data',
    );

    expect((await t.auth.revertEmailChange({ token: revert, meta: meta() })).ok).toBe(true);

    expect(await t.stores.users.findById(t.session.userId)).toMatchObject({
      email: OLD,
      emailVerified: true,
    });
  });
});
