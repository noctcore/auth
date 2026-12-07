// A password change whose guarded write is refused because the hash changed
// while it hashed. A login rehash (same password, new hash) is written over;
// a newer password the owner set meanwhile is not: an old proof must not
// overwrite it, end the owner's sessions and re-issue the stale session.
import { describe, expect, it, vi } from 'vitest';

import { plainHasher } from '../../src/testing';
import { meta, NEW_PASSWORD, PASSWORD, setup } from './setup';

const EMAIL = 'ada@example.com';
const OWNER_PASSWORD = 'the owner picked this one';

describe('a password change racing another write', () => {
  it('refuses a change proved with the old password when the owner changed it meanwhile', async () => {
    const t = setup();
    const owner = await t.signedInUser(EMAIL);
    const intruder = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!intruder.ok || intruder.value.kind !== 'session') throw new Error('login failed');

    const core = t.auth.context;
    const hash = core.hashNewPassword.bind(core);
    let ownerChange: unknown;

    // The owner changes the password while the intruder's change hashes.
    vi.spyOn(core, 'hashNewPassword').mockImplementationOnce(async (...args) => {
      const hashed = await hash(...args);

      ownerChange = await t.auth.changePassword({
        session: owner.session,
        currentPassword: PASSWORD,
        newPassword: OWNER_PASSWORD,
        meta: meta(),
      });

      return hashed;
    });

    const change = await t.auth.changePassword({
      session: intruder.value.session.session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    expect(ownerChange).toMatchObject({ ok: true });
    expect(change).toMatchObject({ ok: false, code: 'session_expired', reason: 'write_refused' });

    const login = (password: string) => t.auth.login({ email: EMAIL, password, meta: meta() });

    expect(await login(OWNER_PASSWORD)).toMatchObject({ ok: true });
    expect(await login(NEW_PASSWORD)).toMatchObject({ ok: false });
  });

  it('writes a change over a hash a sign-in rehashed meanwhile', async () => {
    const t = setup();
    const { session } = await t.signedInUser(EMAIL);
    const core = t.auth.context;
    const users = t.stores.users;
    const hash = core.hashNewPassword.bind(core);
    const before = (await users.findCredentialById(session.userId))?.passwordHash ?? '';

    // A login rehashes the same password with newer parameters.
    vi.spyOn(core, 'hashNewPassword').mockImplementationOnce(async (...args) => {
      const hashed = await hash(...args);
      const rehashed = await plainHasher(2).hash(PASSWORD);

      expect(rehashed).not.toBe(before);

      await users.setPasswordHash(session.userId, rehashed, { expected: before });

      return hashed;
    });

    expect(
      await t.auth.changePassword({
        session,
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });

    expect(
      await t.auth.login({ email: EMAIL, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: true });
  });
});
