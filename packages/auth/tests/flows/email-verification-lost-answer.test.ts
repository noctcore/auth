// A verification whose verified mark throws: the answer may be lost after the
// mark committed (a dropped connection), so the flow reads the account again
// and finishes the verification when the mark landed.
import { describe, expect, it, vi } from 'vitest';

import { meta, PASSWORD, setup } from './setup';

/** A signed-in user with a second session and the code mailed at sign-up. */
async function unverified() {
  const t = setup();
  const { session, token } = await t.signedInUser();

  const other = await t.auth.login({
    email: 'ada@example.com',
    password: PASSWORD,
    meta: meta('198.51.100.9'),
  });

  if (!other.ok || other.value.kind !== 'session') throw new Error('login failed');

  const code = t.mailer.last('verify-email')?.code ?? '';

  return { t, session, token, other: other.value.session.token, code };
}

/** Makes the next verified mark commit and then throw. */
function commitThenThrow(t: ReturnType<typeof setup>, after?: () => void) {
  const users = t.stores.users;
  const mark = users.markEmailVerified.bind(users);

  vi.spyOn(users, 'markEmailVerified').mockImplementationOnce(async (...args) => {
    await mark(...args);
    after?.();

    throw new Error('connection lost after commit');
  });
}

describe('an email verification whose mark throws', () => {
  it('finishes when the mark committed: every other session ends and the event is written', async () => {
    const { t, session, token, other, code } = await unverified();

    commitThenThrow(t);

    const verified = await t.auth.verifyEmailCode({ session, code, meta: meta() });

    if (!verified.ok || !verified.value.session) throw new Error('verify failed');

    expect((await t.stores.users.findById(session.userId))?.emailVerified).toBe(true);
    expect(t.audit.types()).toContain('email.verified');
    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.sessionOf(verified.value.session.token)).not.toBeNull();
  });

  it('throws the original error and ends every session when the mark did not commit', async () => {
    const { t, session, token, other, code } = await unverified();

    vi.spyOn(t.stores.users, 'markEmailVerified').mockRejectedValueOnce(new Error('store down'));

    await expect(t.auth.verifyEmailCode({ session, code, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect((await t.stores.users.findById(session.userId))?.emailVerified).toBe(false);
    expect(t.audit.types()).not.toContain('email.verified');
    // The mark may still land after the read: no session from before it stays.
    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();
  });

  it('leaves no session live when the mark commits only after the read back', async () => {
    const { t, session, token, other, code } = await unverified();
    const users = t.stores.users;
    const mark = users.markEmailVerified.bind(users);
    let late: (() => Promise<unknown>) | undefined;

    vi.spyOn(users, 'markEmailVerified').mockImplementationOnce((...args) => {
      late = () => mark(...args);

      return Promise.reject(new Error('timed out'));
    });

    await expect(t.auth.verifyEmailCode({ session, code, meta: meta() })).rejects.toThrow(
      'timed out',
    );

    await late?.();

    expect((await users.findById(session.userId))?.emailVerified).toBe(true);
    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();
  });

  it('ends every session and throws when the read after the throw fails', async () => {
    const { t, session, token, other, code } = await unverified();
    const read = vi.spyOn(t.stores.users, 'findById');

    commitThenThrow(t, () => read.mockRejectedValueOnce(new Error('read failed')));

    await expect(t.auth.verifyEmailCode({ session, code, meta: meta() })).rejects.toThrow(
      'connection lost after commit',
    );

    read.mockRestore();

    expect(await t.sessionOf(other)).toBeNull();
    expect(await t.sessionOf(token)).toBeNull();
    expect(t.audit.types()).not.toContain('email.verified');
  });
});
