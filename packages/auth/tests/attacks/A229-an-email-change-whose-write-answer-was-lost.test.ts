// A229: an email change whose address write committed but whose answer was lost.
//
// The store moves the address, then the connection drops and `changeEmail`
// throws. A confirm that stops at the throw leaves the address moved with the
// owner's sessions live, no mail with the revert link to the old address, no
// `email.changed` row, and a stored link nobody received that blocks the next
// change. Someone who confirms a change from a stolen session must not get
// that outcome from a dropped connection.
//
// Stopped by: flows/email-change.ts (`moveAddress`: a write that throws is
//   read back; when the account has the new address the confirm goes on with
//   the mail to the old address, the event, the revocation and the new
//   session; when it does not, the old address is mailed its revert link
//   and every session is ended before the write's error is thrown, as a
//   write still running may commit later; when the read fails too, the
//   unconfirmed audit row is started before the sessions end and awaited
//   after).
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it, vi } from 'vitest';

import { meta, PASSWORD, settled, setup, tokenOf } from './support';
import { requestCode } from '../flows/email-change-support';

const OLD = 'ada@example.com';
const NEW = 'mallory@example.com';

/** The owner signed in on a laptop; the intruder holds a stolen, fresh session and a code for its own address. */
async function stolenSession() {
  const t = setup();
  const intruder = await t.signedInUser(OLD);
  const laptop = await t.auth.login({ email: OLD, password: PASSWORD, meta: meta('198.51.100.4') });

  if (!laptop.ok || laptop.value.kind !== 'session') throw new Error('login failed');

  const code = await requestCode(t, intruder.session, NEW);

  return { t, intruder, laptop: laptop.value.session.token, code };
}

/** The next address write commits, then the connection drops. */
function dropAfterCommit(t: ReturnType<typeof setup>, after?: () => void) {
  const write = t.stores.users.changeEmail.bind(t.stores.users);

  vi.spyOn(t.stores.users, 'changeEmail').mockImplementationOnce(async (...args) => {
    await write(...args);
    after?.();

    throw new Error('connection lost after commit');
  });
}

describe('A229: an email change whose write answer was lost', () => {
  it('still ends the owner session, mails the old address its way back and audits the change', async () => {
    const { t, intruder, laptop, code } = await stolenSession();

    dropAfterCommit(t);

    await t.auth.confirmEmailChangeCode({ session: intruder.session, code, meta: meta() });
    await settled();

    expect(await t.sessionOf(laptop)).toBeNull();
    expect(t.audit.types()).toContain('email.changed');

    const notice = t.mailer.last('email-changed');

    expect(notice).toMatchObject({ to: OLD, newEmail: NEW });

    // The owner takes the account back with the mailed link.
    expect(
      await t.auth.revertEmailChange({ token: tokenOf(notice?.revertUrl), meta: meta() }),
    ).toEqual({ ok: true, value: undefined });

    expect((await t.stores.users.findById(intruder.session.userId))?.email).toBe(OLD);
  });

  it('ends every session and mails the old address when the account cannot be read back', async () => {
    const { t, intruder, laptop, code } = await stolenSession();
    const read = vi.spyOn(t.stores.users, 'findById');

    dropAfterCommit(t, () => read.mockRejectedValueOnce(new Error('read failed')));

    await expect(
      t.auth.confirmEmailChangeCode({ session: intruder.session, code, meta: meta() }),
    ).rejects.toThrow('connection lost after commit');

    read.mockRestore();
    await settled();

    expect(await t.sessionOf(laptop)).toBeNull();
    expect(await t.sessionOf(intruder.token)).toBeNull();
    expect(t.mailer.last('email-changed')).toMatchObject({ to: OLD, newEmail: NEW });
  });

  it('ends the owner session when the write commits only after the read back', async () => {
    const { t, intruder, laptop, code } = await stolenSession();
    const write = t.stores.users.changeEmail.bind(t.stores.users);
    let late: (() => Promise<unknown>) | undefined;

    vi.spyOn(t.stores.users, 'changeEmail').mockImplementationOnce((...args) => {
      late = () => write(...args);

      return Promise.reject(new Error('timed out'));
    });

    await expect(
      t.auth.confirmEmailChangeCode({ session: intruder.session, code, meta: meta() }),
    ).rejects.toThrow('timed out');

    await late?.();

    expect(await t.sessionOf(laptop)).toBeNull();
  });

  it('ends the sessions while the unconfirmed audit row hangs, when the account cannot be read back', async () => {
    const { t, intruder, laptop, code } = await stolenSession();
    const read = vi.spyOn(t.stores.users, 'findById');
    const emit = t.audit.emit.bind(t.audit);

    t.audit.emit = (event, about) =>
      event.type === 'email.change_failed'
        ? new Promise<never>(() => undefined)
        : emit(event, about);

    dropAfterCommit(t, () => read.mockRejectedValueOnce(new Error('read failed')));

    void t.auth.confirmEmailChangeCode({ session: intruder.session, code, meta: meta() });
    await settled();

    expect(t.mailer.last('email-changed')).toMatchObject({ to: OLD, uncertain: true });
    expect(await t.stores.sessions.listByUser(intruder.session.userId)).toEqual([]);
    expect(await t.sessionOf(laptop)).toBeNull();
  });

  it('mails the old address its way back when the write commits only after the read back', async () => {
    const { t, intruder, code } = await stolenSession();
    const write = t.stores.users.changeEmail.bind(t.stores.users);
    let late: (() => Promise<unknown>) | undefined;

    vi.spyOn(t.stores.users, 'changeEmail').mockImplementationOnce((...args) => {
      late = () => write(...args);

      return Promise.reject(new Error('timed out'));
    });

    await expect(
      t.auth.confirmEmailChangeCode({ session: intruder.session, code, meta: meta() }),
    ).rejects.toThrow('timed out');

    await late?.();
    await settled();

    const notice = t.mailer.last('email-changed');

    expect(
      await t.auth.revertEmailChange({ token: tokenOf(notice?.revertUrl), meta: meta() }),
    ).toEqual({ ok: true, value: undefined });

    expect((await t.stores.users.findById(intruder.session.userId))?.email).toBe(OLD);
  });
});
