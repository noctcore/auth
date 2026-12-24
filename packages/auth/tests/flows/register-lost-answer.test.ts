// A sign-up whose insert throws: the answer may be lost after the insert
// committed, so the address is read again and the sign-up goes on with the
// account it wrote.
import { describe, expect, it, vi } from 'vitest';

import { meta, PASSWORD, settled, setup } from './setup';

const EMAIL = 'ada@example.com';

function app() {
  const afterRegister = vi.fn((_context: { user: object; meta: unknown }) => undefined);
  const t = setup({ hooks: { afterRegister } });

  return { t, afterRegister };
}

/** Makes the next insert commit and then throw; `after` runs between the two. */
function commitThenThrow(t: ReturnType<typeof setup>, after?: () => void) {
  const users = t.stores.users;
  const create = users.create.bind(users);

  vi.spyOn(users, 'create').mockImplementationOnce(async (...args) => {
    await create(...args);
    after?.();

    throw new Error('connection lost after commit');
  });
}

const register = (t: ReturnType<typeof setup>) =>
  t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

describe('a sign-up whose insert throws', () => {
  it('goes on as a new address when the insert committed: hooks, event and verification mail', async () => {
    const { t, afterRegister } = app();

    commitThenThrow(t);

    expect(await register(t)).toEqual({ ok: true, value: { session: null } });
    await settled();

    const user = await t.stores.users.findCredentialByEmail(EMAIL as never);

    expect(afterRegister).toHaveBeenCalledOnce();
    expect(afterRegister.mock.lastCall?.[0].user).toMatchObject({ id: user?.id });
    expect(afterRegister.mock.lastCall?.[0].user).not.toHaveProperty('passwordHash');
    expect(t.audit.types()).toContain('register.created');
    expect(t.mailer.last('verify-email')).toMatchObject({ to: EMAIL, userId: user?.id });
  });

  it('throws the original error when the insert did not commit', async () => {
    const { t, afterRegister } = app();

    vi.spyOn(t.stores.users, 'create').mockRejectedValueOnce(new Error('store down'));

    await expect(register(t)).rejects.toThrow('store down');
    await settled();

    expect(await t.stores.users.findCredentialByEmail(EMAIL as never)).toBeNull();
    expect(afterRegister).not.toHaveBeenCalled();
    expect(t.audit.types()).not.toContain('register.created');
  });

  it('throws the original error when the account at the address is another sign-up', async () => {
    const { t, afterRegister } = app();
    const users = t.stores.users;
    const create = users.create.bind(users);

    vi.spyOn(users, 'create').mockImplementationOnce(async (input) => {
      await create({ ...input, passwordHash: 'plain:another sign-up' });

      throw new Error('connection lost');
    });

    await expect(register(t)).rejects.toThrow('connection lost');
    expect(afterRegister).not.toHaveBeenCalled();
  });

  it('throws the original error when the read after the throw fails', async () => {
    const { t, afterRegister } = app();

    commitThenThrow(t, () =>
      vi
        .spyOn(t.stores.users, 'findCredentialByEmail')
        .mockRejectedValueOnce(new Error('read failed')),
    );

    await expect(register(t)).rejects.toThrow('connection lost after commit');
    expect(afterRegister).not.toHaveBeenCalled();
  });
});
