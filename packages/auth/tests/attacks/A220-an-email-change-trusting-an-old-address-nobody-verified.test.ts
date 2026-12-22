// A220: an email change trusting an old address nobody verified.
//
// An account can sign up with an address its owner does not control (a typo)
// and never verify it. When the owner then moves the account to their own
// address, the old one proves nothing about them, so its mailbox must get no
// say over the account.
//
// Stopped by: flows/email-change.ts (a confirm issues the revert link, mails
//   the old address and holds it only when the account had verified it; a
//   revert therefore only ever restores a verified address).
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it } from 'vitest';

import { meta, PASSWORD, settled, setup } from './support';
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
