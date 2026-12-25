// A confirm whose address write throws: the answer may be lost after the
// write committed (a dropped connection), so the flow reads the account again
// and finishes the change when the address moved.
import { describe, expect, it, vi } from 'vitest';

import { requestCode, tokenOf } from './email-change-support';
import { meta, PASSWORD, settled, setup } from './setup';
import type { Logger } from '../../src';

const OLD = 'ada@example.com';
const NEW = 'grace@example.com';

function recordingLogger() {
  const lines: { level: 'warn' | 'error'; message: string; context?: unknown }[] = [];

  const logger: Logger = {
    warn: (message, context) => void lines.push({ level: 'warn', message, context }),
    error: (message, context) => void lines.push({ level: 'error', message, context }),
  };

  return { logger, lines };
}

/** A signed-in user with a second session, and the code for a change to `NEW`. */
async function pendingChange(t: ReturnType<typeof setup>) {
  const { session, token } = await t.signedInUser();
  const other = await t.auth.login({ email: OLD, password: PASSWORD, meta: meta('198.51.100.9') });

  if (!other.ok || other.value.kind !== 'session') throw new Error('login failed');

  const code = await requestCode(t, session, NEW);

  return { session, token, other: other.value.session.token, code };
}

/** Makes the next address write commit and then throw, as a dropped connection would. */
function commitThenThrow(t: ReturnType<typeof setup>, after?: () => void) {
  const users = t.stores.users;
  const write = users.changeEmail.bind(users);

  return vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
    await write(...args);
    after?.();

    throw new Error('connection lost after commit');
  });
}

describe('an email change whose address write throws', () => {
  it('finishes the change when the write committed: the event, the mail to the old address, no other live session', async () => {
    const t = setup();
    const { session, token, other, code } = await pendingChange(t);

    commitThenThrow(t);

    const confirmed = await t.auth.confirmEmailChangeCode({ session, code, meta: meta() });

    if (!confirmed.ok || !confirmed.value.session) throw new Error('confirm failed');

    await settled();

    expect((await t.stores.users.findById(session.userId))?.email).toBe(NEW);
    expect(t.audit.types()).toContain('email.changed');
    expect(t.audit.types()).not.toContain('email.change_failed');

    const notice = t.mailer.last('email-changed');

    expect(notice).toMatchObject({ to: OLD, newEmail: NEW, userId: session.userId });
    expect(notice).not.toHaveProperty('uncertain');

    // Every session from before the move is gone; only the re-issued one lives.
    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.sessionOf(confirmed.value.session.token)).not.toBeNull();

    // The mailed link takes the account back.
    expect(
      await t.auth.revertEmailChange({ token: tokenOf(notice?.revertUrl), meta: meta() }),
    ).toEqual({ ok: true, value: undefined });

    expect((await t.stores.users.findById(session.userId))?.email).toBe(OLD);
  });

  it('throws the original error, ends every session and mails a refused link when the write did not commit', async () => {
    const t = setup();
    const { session, token, other, code } = await pendingChange(t);

    vi.spyOn(t.stores.users, 'changeEmail').mockRejectedValueOnce(new Error('store down'));

    await expect(t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).rejects.toThrow(
      'store down',
    );

    await settled();

    expect((await t.stores.users.findById(session.userId))?.email).toBe(OLD);
    expect(t.audit.types()).not.toContain('email.changed');
    expect(t.audit.types()).not.toContain('email.change_failed');
    // The write may still land after the read: no session from before it stays.
    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();

    // The old address gets its way back, flagged uncertain; for a move that
    // never happened the link is refused.
    const notice = t.mailer.last('email-changed');

    expect(notice).toMatchObject({ to: OLD, newEmail: NEW, uncertain: true });

    expect(
      await t.auth.revertEmailChange({ token: tokenOf(notice?.revertUrl), meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'email_revert_address_moved' });
  });

  it('leaves no session live when the write commits only after the read back', async () => {
    const t = setup();
    const { session, token, other, code } = await pendingChange(t);
    const users = t.stores.users;
    const write = users.changeEmail.bind(users);
    let late: (() => Promise<unknown>) | undefined;

    // The statement is still running when the call times out; it commits later.
    vi.spyOn(users, 'changeEmail').mockImplementationOnce((...args) => {
      late = () => write(...args);

      return Promise.reject(new Error('timed out'));
    });

    await expect(t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).rejects.toThrow(
      'timed out',
    );

    await late?.();
    await settled();

    expect((await users.findById(session.userId))?.email).toBe(NEW);
    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();

    // The owner got the way back before the late move landed, and it works.
    const notice = t.mailer.last('email-changed');

    expect(notice).toMatchObject({ to: OLD, newEmail: NEW, uncertain: true });

    expect(
      await t.auth.revertEmailChange({ token: tokenOf(notice?.revertUrl), meta: meta() }),
    ).toEqual({ ok: true, value: undefined });

    expect((await users.findById(session.userId))?.email).toBe(OLD);
  });

  it('writes the unconfirmed row with revertible: false and mails nothing for an unverified old address', async () => {
    const t = setup();
    const { session, token } = await t.signedInUser();
    const code = await requestCode(t, session, NEW, { verified: false });
    const read = vi.spyOn(t.stores.users, 'findById');

    commitThenThrow(t, () => read.mockRejectedValueOnce(new Error('read failed')));

    await expect(t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).rejects.toThrow(
      'connection lost after commit',
    );

    read.mockRestore();
    await settled();

    expect(t.mailer.last('email-changed')).toBeUndefined();
    expect(await t.sessionOf(token)).toBeNull();

    expect(
      t.audit.events.filter((e) => e.type === 'email.change_failed').map((e) => [e.reason, e.data]),
    ).toEqual([['email_change_unconfirmed', { review: true, revertible: false }]]);
  });

  it('ends every session, mails the old address and throws when the read after the throw fails', async () => {
    const t = setup();
    const { session, token, other, code } = await pendingChange(t);
    const read = vi.spyOn(t.stores.users, 'findById');

    commitThenThrow(t, () => read.mockRejectedValueOnce(new Error('read failed')));

    await expect(t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).rejects.toThrow(
      'connection lost after commit',
    );

    read.mockRestore();
    await settled();

    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();
    expect(t.audit.types()).not.toContain('email.changed');

    // The address may have moved: the old one gets its way back, flagged
    // uncertain, and the confirm is audited as unconfirmed.
    const notice = t.mailer.last('email-changed');

    expect(notice).toMatchObject({
      to: OLD,
      newEmail: NEW,
      userId: session.userId,
      uncertain: true,
    });

    expect(
      t.audit.events.filter((e) => e.type === 'email.change_failed').map((e) => [e.reason, e.data]),
    ).toEqual([['email_change_unconfirmed', { review: true }]]);

    expect(
      await t.auth.revertEmailChange({ token: tokenOf(notice?.revertUrl), meta: meta() }),
    ).toEqual({ ok: true, value: undefined });

    expect((await t.stores.users.findById(session.userId))?.email).toBe(OLD);
  });

  it('a mailed link for a move that did not happen is refused, when the read after the throw fails', async () => {
    const t = setup();
    const { session, code } = await pendingChange(t);
    const read = vi.spyOn(t.stores.users, 'findById');

    vi.spyOn(t.stores.users, 'changeEmail').mockImplementationOnce(() => {
      read.mockRejectedValueOnce(new Error('read failed'));

      return Promise.reject(new Error('store down'));
    });

    await expect(t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).rejects.toThrow(
      'store down',
    );

    read.mockRestore();
    await settled();

    const notice = t.mailer.last('email-changed');

    expect(
      await t.auth.revertEmailChange({ token: tokenOf(notice?.revertUrl), meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'email_revert_address_moved' });

    expect((await t.stores.users.findById(session.userId))?.email).toBe(OLD);
  });

  it('logs a revocation that fails after a failed read, and still throws the write error', async () => {
    const { logger, lines } = recordingLogger();
    const t = setup({ logger });
    const { session, code } = await pendingChange(t);
    const read = vi.spyOn(t.stores.users, 'findById');

    commitThenThrow(t, () => {
      read.mockRejectedValueOnce(new Error('read failed'));
      vi.spyOn(t.stores.sessions, 'bumpEpoch').mockRejectedValueOnce(new Error('sessions down'));
    });

    await expect(t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).rejects.toThrow(
      'connection lost after commit',
    );

    expect(lines).toContainEqual({
      level: 'error',
      message: 'Ending the sessions after a write that threw failed',
      context: { userId: session.userId, error: 'sessions down' },
    });
  });

  it('hands the revert mail over before the sessions end, while the revocation hangs', async () => {
    const t = setup();
    const { session, code } = await pendingChange(t);

    vi.spyOn(t.stores.users, 'changeEmail').mockRejectedValueOnce(new Error('store down'));
    t.stores.sessions.bumpEpoch = () => new Promise<never>(() => undefined);

    void t.auth.confirmEmailChangeCode({ session, code, meta: meta() });
    await settled();

    expect(t.mailer.last('email-changed')).toMatchObject({ to: OLD, uncertain: true });
  });

  it('does not settle the confirm before the unconfirmed audit row is written', async () => {
    const t = setup();
    const { session, code } = await pendingChange(t);
    const read = vi.spyOn(t.stores.users, 'findById');
    const emit = t.audit.emit.bind(t.audit);
    let release = (): void => undefined;

    t.audit.emit = (event, about) =>
      event.type === 'email.change_failed'
        ? new Promise<void>((resolve) => {
            release = () => resolve(emit(event, about));
          })
        : emit(event, about);

    commitThenThrow(t, () => read.mockRejectedValueOnce(new Error('read failed')));

    let settledConfirm = false;

    const confirm = t.auth
      .confirmEmailChangeCode({ session, code, meta: meta() })
      .finally(() => (settledConfirm = true));

    await settled();

    // The sessions are gone while the row is still being written, and the confirm waits for it.
    expect(await t.stores.sessions.listByUser(session.userId)).toEqual([]);
    expect(settledConfirm).toBe(false);

    release();

    await expect(confirm).rejects.toThrow('connection lost after commit');
    expect(t.audit.types()).toContain('email.change_failed');
  });
});
