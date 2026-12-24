// An invitation sign-up whose account create throws: the answer may be lost
// after the create committed, with the invitation already spent, so the
// address is read again and the sign-up finishes with the account it wrote.
import { describe, expect, it, vi } from 'vitest';

import { invitationApp, meta, PASSWORD } from './setup';

const NEW = 'new@example.com';

async function invited() {
  const afterRegister = vi.fn();
  const t = invitationApp({}, { hooks: { afterRegister } });
  const inviter = await t.user({ canInvite: true });
  const { token } = await t.invite(inviter, NEW);

  // The inviter's own sign-up ran the hook.
  afterRegister.mockClear();

  return { t, token, afterRegister };
}

/** Makes the next create commit and then throw. */
function commitThenThrow(t: Awaited<ReturnType<typeof invited>>['t'], after?: () => void) {
  const users = t.stores.users;
  const create = users.create.bind(users);

  vi.spyOn(users, 'create').mockImplementationOnce(async (...args) => {
    const user = await create(...args);

    after?.();

    if (user) throw new Error('connection lost after commit');

    return user;
  });
}

describe('an invitation sign-up whose create throws', () => {
  it('finishes with the account the create wrote: verified, hooks, membership, events and a session', async () => {
    const { t, token, afterRegister } = await invited();

    commitThenThrow(t);

    const result = await t.auth.invitations.register({ token, password: PASSWORD, meta: meta() });

    if (!result.ok) throw new Error(`register failed: ${result.reason}`);

    const user = await t.stores.users.findCredentialByEmail(NEW as never);

    expect(user).toMatchObject({ emailVerified: true });
    expect(afterRegister).toHaveBeenCalledOnce();
    expect(t.onAccept.mock.lastCall?.[0]).toMatchObject({ created: true, user: { id: user?.id } });
    expect(t.onAccept.mock.lastCall?.[0].user).not.toHaveProperty('passwordHash');
    expect(t.audit.types().filter((type) => type === 'register.created')).toHaveLength(2);
    expect(t.audit.types()).toContain('invitation.accepted');
    expect(await t.sessionOf(result.value.session.token)).not.toBeNull();
  });

  it('throws the original error when the create did not commit', async () => {
    const { t, token, afterRegister } = await invited();

    vi.spyOn(t.stores.users, 'create').mockRejectedValueOnce(new Error('store down'));

    await expect(
      t.auth.invitations.register({ token, password: PASSWORD, meta: meta() }),
    ).rejects.toThrow('store down');

    expect(await t.stores.users.findCredentialByEmail(NEW as never)).toBeNull();
    expect(afterRegister).not.toHaveBeenCalled();
    expect(t.onAccept).not.toHaveBeenCalled();
    // Only the inviter's own sign-up.
    expect(t.audit.types().filter((type) => type === 'register.created')).toHaveLength(1);
  });

  it('throws the original error when an account another sign-up wrote holds the address', async () => {
    const { t, token, afterRegister } = await invited();
    const users = t.stores.users;
    const create = users.create.bind(users);

    // The store throws, and the account at the address is someone else's.
    vi.spyOn(users, 'create').mockImplementationOnce(async (input) => {
      await create({ ...input, passwordHash: 'plain:another sign-up' });

      throw new Error('connection lost');
    });

    await expect(
      t.auth.invitations.register({ token, password: PASSWORD, meta: meta() }),
    ).rejects.toThrow('connection lost');

    expect(afterRegister).not.toHaveBeenCalled();
    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('throws the original error when the read after the throw fails', async () => {
    const { t, token } = await invited();

    commitThenThrow(t, () =>
      vi
        .spyOn(t.stores.users, 'findCredentialByEmail')
        .mockRejectedValueOnce(new Error('read failed')),
    );

    await expect(
      t.auth.invitations.register({ token, password: PASSWORD, meta: meta() }),
    ).rejects.toThrow('connection lost after commit');

    expect(t.onAccept).not.toHaveBeenCalled();
  });
});
