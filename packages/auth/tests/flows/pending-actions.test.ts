// auth.accounts.requireAction and clearAction: the pending actions an account
// must finish, the standing validation attaches, the built-in actions that
// clear themselves, and the breach check at login that can set one.
import { describe, expect, it, vi } from 'vitest';

import { AuthConfigError, BUILT_IN_ACTIONS, createAuth, isActionName } from '../../src';
import type { StoredSession, UserStore } from '../../src/ports/stores';
import { memoryStores, plainHasher, recordingMailer } from '../../src/testing';
import { meta, NEW_PASSWORD, PASSWORD, SECRET, settled, setup } from './setup';

const EMAIL = 'ada@example.com';
const OTHER_PASSWORD = 'a third long passphrase';

async function signedIn(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides);
  const { token, session } = await t.signedInUser(EMAIL);

  return { ...t, token, session, userId: session.userId };
}

const actionEvents = (t: Awaited<ReturnType<typeof signedIn>>) =>
  t.audit.events.filter((e) => e.type.startsWith('account.action_'));

describe('accounts.requireAction and clearAction', () => {
  it('requires an action, lists it at validation and login, and clears it, each audited with its actor', async () => {
    const t = await signedIn();

    expect(
      await t.auth.accounts.requireAction({
        userId: t.userId,
        action: 'accept-terms',
        actor: 'admin_7',
        meta: meta(),
      }),
    ).toEqual({ result: 'required' });

    expect((await t.sessionOf(t.token))?.pendingActions).toEqual(['accept-terms']);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['accept-terms']);

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(
      login.ok && login.value.kind === 'session' && login.value.session.pendingActions,
    ).toEqual(['accept-terms']);

    expect(
      await t.auth.accounts.clearAction({
        userId: t.userId,
        action: 'accept-terms',
        actor: t.userId,
      }),
    ).toEqual({ result: 'cleared' });

    const after = await t.sessionOf(t.token);

    expect(after).not.toBeNull();
    expect(after).not.toHaveProperty('pendingActions');

    expect(actionEvents(t)).toEqual([
      expect.objectContaining({
        type: 'account.action_required',
        userId: t.userId,
        data: { action: 'accept-terms', actor: 'admin_7' },
      }),
      expect.objectContaining({
        type: 'account.action_cleared',
        userId: t.userId,
        data: { action: 'accept-terms', actor: t.userId },
      }),
    ]);
  });

  it('answers already on a repeat and writes no second audit row', async () => {
    const t = await signedIn();
    const input = { userId: t.userId, action: 'accept-terms' };

    await t.auth.accounts.requireAction(input);

    expect(await t.auth.accounts.requireAction(input)).toEqual({ result: 'already' });

    await t.auth.accounts.clearAction(input);

    expect(await t.auth.accounts.clearAction(input)).toEqual({ result: 'already' });

    expect(actionEvents(t).map((e) => e.type)).toEqual([
      'account.action_required',
      'account.action_cleared',
    ]);
  });

  it('keeps several actions, sorted, and lists only those left', async () => {
    const t = await signedIn();

    for (const action of ['verify-email', 'accept-terms', 'change-password'])
      await t.auth.accounts.requireAction({ userId: t.userId, action });

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([
      'accept-terms',
      'change-password',
      'verify-email',
    ]);

    await t.auth.accounts.clearAction({ userId: t.userId, action: 'change-password' });

    expect((await t.sessionOf(t.token))?.pendingActions).toEqual(['accept-terms', 'verify-email']);
  });

  it('answers missing for no live user, and writes nothing that no flow could clear', async () => {
    const t = await signedIn();

    expect(
      await t.auth.accounts.requireAction({ userId: 'nobody', action: 'accept-terms' }),
    ).toEqual({ result: 'missing' });

    expect(await t.auth.accounts.clearAction({ userId: 'nobody', action: 'accept-terms' })).toEqual(
      {
        result: 'missing',
      },
    );

    await t.stores.users.markEmailVerified(t.userId, EMAIL as never);

    expect(
      await t.auth.accounts.requireAction({ userId: t.userId, action: 'verify-email' }),
    ).toEqual({ result: 'already_verified' });

    // An account that signs in through a provider only has no password to change.
    const passwordless = await t.stores.users.create({
      email: 'grace@example.com' as never,
      passwordHash: null,
    });

    expect(
      await t.auth.accounts.requireAction({
        userId: passwordless?.id ?? '',
        action: 'change-password',
      }),
    ).toEqual({ result: 'no_password' });

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
    expect(actionEvents(t)).toEqual([]);
  });

  it('takes a verify-email off again when the address was verified during the write', async () => {
    const t = await signedIn();
    const users = t.stores.users;
    const add = users.addPendingAction.bind(users);

    vi.spyOn(users, 'addPendingAction').mockImplementation(async (id, action) => {
      const added = await add(id, action);

      await users.markEmailVerified(id, EMAIL as never);

      return added;
    });

    expect(
      await t.auth.accounts.requireAction({ userId: t.userId, action: 'verify-email' }),
    ).toEqual({ result: 'already_verified' });

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
    expect(actionEvents(t)).toEqual([]);
  });

  it('refuses an action name, id or actor the store and the audit trail must not take', async () => {
    const t = await signedIn();

    for (const action of [
      '',
      'Accept',
      'accept_terms',
      'accept--terms',
      '-terms',
      '1terms',
      'a b',
      'x'.repeat(65),
    ]) {
      expect(isActionName(action)).toBe(false);

      await expect(t.auth.accounts.requireAction({ userId: t.userId, action })).rejects.toThrow(
        AuthConfigError,
      );

      await expect(t.auth.accounts.clearAction({ userId: t.userId, action })).rejects.toThrow(
        AuthConfigError,
      );
    }

    expect(isActionName('x'.repeat(64))).toBe(true);
    expect(isActionName('accept-terms-v2')).toBe(true);

    await expect(
      t.auth.accounts.requireAction({ userId: '', action: 'accept-terms' }),
    ).rejects.toThrow(AuthConfigError);

    // The library's own actors cannot be claimed by an app's call, in any spelling.
    for (const actor of [
      'self',
      'breach-check',
      'Self',
      'SELF',
      ' self ',
      '\u00a0self',
      'Breach-Check',
      '\uff53\uff45\uff4c\uff46',
    ]) {
      await expect(
        t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms', actor }),
      ).rejects.toThrow(/written only by the library/u);

      await expect(
        t.auth.accounts.clearAction({ userId: t.userId, action: 'accept-terms', actor }),
      ).rejects.toThrow(/written only by the library/u);
    }

    // Format characters hide in an audit viewer: refused in any actor.
    for (const actor of ['self\u200b', '\u200dself', 'admin\u200e', '\ufeffadmin-7', 'ad\u2060min'])
      await expect(
        t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms', actor }),
      ).rejects.toThrow(/format characters/u);

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);

    // An actor is written as given; a call without one writes a row without one.
    await t.auth.accounts.requireAction({
      userId: t.userId,
      action: 'accept-terms',
      actor: 'Admin-7',
    });

    await t.auth.accounts.clearAction({ userId: t.userId, action: 'accept-terms' });

    expect(
      t.audit.events
        .filter((e) => e.type.startsWith('account.action_'))
        .map((e) => (e as { data?: unknown }).data),
    ).toEqual([{ action: 'accept-terms', actor: 'Admin-7' }, { action: 'accept-terms' }]);
  });

  it('names the two built-in actions', () => {
    expect(BUILT_IN_ACTIONS).toEqual({
      changePassword: 'change-password',
      verifyEmail: 'verify-email',
    });
  });
});

describe('a store without the pending actions', () => {
  /** The memory store with the three methods taken off, or only `drop` of them. */
  function storesWithout(drop: readonly (keyof UserStore)[]) {
    const stores = memoryStores();
    const users = stores.users as unknown as Record<string, unknown>;

    for (const name of drop) users[name] = undefined;

    return stores;
  }

  const config = (stores: ReturnType<typeof memoryStores>, password = {}) => ({
    allowTestHelpers: true,
    stores,
    secret: SECRET,
    password: { hasher: plainHasher(), breachCheck: false as const, ...password },
    mailer: recordingMailer(),
    urls: { resetPassword: (token: string) => `https://app.example/reset#${token}` },
  });

  const ALL = ['findPendingActions', 'addPendingAction', 'removePendingAction'] as const;

  it('validates without a standing, and the admin calls throw AuthConfigError', async () => {
    const auth = createAuth(config(storesWithout(ALL)));
    const registered = await auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!registered.ok) throw new Error(registered.reason);

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    expect(login.value.session.pendingActions).toEqual([]);

    const valid = await auth.validateRequest({ token: login.value.session.token, meta: meta() });

    expect(valid.ok && valid.value).not.toHaveProperty('pendingActions');

    const userId = login.value.session.session.userId;

    await expect(auth.accounts.requireAction({ userId, action: 'accept-terms' })).rejects.toThrow(
      /needs a user store with the pending actions/u,
    );

    await expect(auth.accounts.clearAction({ userId, action: 'accept-terms' })).rejects.toThrow(
      AuthConfigError,
    );

    await expect(auth.accounts.pendingActions(userId)).rejects.toThrow(AuthConfigError);
  });

  it('refuses at startup a store with only some of the three methods', () => {
    expect(() => createAuth(config(memoryStores()))).not.toThrow();

    for (const drop of ALL)
      expect(() => createAuth(config(storesWithout([drop])))).toThrow(
        /must have all of findPendingActions, addPendingAction and removePendingAction, or none/u,
      );
  });

  it('refuses requireChangeOnBreach without the breach check at login or without the store methods', () => {
    expect(() => createAuth(config(memoryStores(), { requireChangeOnBreach: true }))).toThrow(
      /requireChangeOnBreach needs .*breachCheckAtLogin/u,
    );

    expect(() =>
      createAuth(
        config(storesWithout(ALL), {
          breachCheck: async () => 'clean' as const,
          breachCheckAtLogin: true,
          requireChangeOnBreach: true,
        }),
      ),
    ).toThrow(/requireChangeOnBreach needs a user store with the pending actions/u);

    expect(() =>
      createAuth(config(memoryStores(), { requireChangeOnBreach: 'yes' as never })),
    ).toThrow(/requireChangeOnBreach/u);
  });
});

describe('the standing is read live', () => {
  it('confines a live session from its next validation and frees it as soon as the action clears', async () => {
    const t = await signedIn();

    expect(await t.sessionOf(t.token)).not.toHaveProperty('pendingActions');

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms' });

    // No new login: the same token, validated again.
    const confined = await t.sessionOf(t.token);

    expect(confined?.pendingActions).toEqual(['accept-terms']);
    // Nothing is stored in the session: the stored row is as it was.
    expect(await t.stores.sessions.get(t.session.id)).not.toHaveProperty('pendingActions');

    await t.auth.accounts.clearAction({ userId: t.userId, action: 'accept-terms' });

    expect(await t.sessionOf(t.token)).not.toHaveProperty('pendingActions');
  });

  it('ends no session: a restricted user is not signed out', async () => {
    const t = await signedIn();

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'change-password' });

    expect(await t.auth.sessions.list(t.session)).toHaveLength(1);
    expect(t.audit.events.filter((e) => e.type === 'sessions.revoked')).toEqual([]);
  });
});

describe('requireFreshAuth with pending actions', () => {
  it('answers action_required unless the check serves one of the actions', async () => {
    const t = await signedIn();

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'change-password' });

    const session = await t.sessionOf(t.token);

    if (!session) throw new Error('no session');

    expect(t.auth.requireFreshAuth(session)).toEqual({
      ok: false,
      code: 'action_required',
      reason: 'actions_pending',
    });

    expect(t.auth.requireFreshAuth(session, { action: 'accept-terms' })).toMatchObject({
      code: 'action_required',
    });

    expect(t.auth.requireFreshAuth(session, { action: 'change-password' })).toEqual({
      ok: true,
      value: undefined,
    });

    // A stale proof is still stale for the action it serves.
    // Past the ten-minute fresh-auth window, inside the idle timeout.
    t.clock.advance(11 * 60_000);

    const stale = await t.sessionOf(t.token);

    if (!stale) throw new Error('no session');

    expect(t.auth.requireFreshAuth(stale, { action: 'change-password' })).toMatchObject({
      code: 'fresh_auth_required',
    });
  });
});

describe('change-password', () => {
  async function forced() {
    const t = await signedIn();

    const other = await t.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: meta('198.51.100.9'),
    });

    if (!other.ok || other.value.kind !== 'session') throw new Error('login failed');

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'change-password' });

    return { ...t, otherToken: other.value.session.token };
  }

  it('refuses the current password as the new one, and keeps the action', async () => {
    const t = await forced();

    const same = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: PASSWORD,
      meta: meta(),
    });

    expect(same).toEqual({
      ok: false,
      code: 'password_unchanged',
      reason: 'password_same_as_current',
    });

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
    expect(await t.sessionOf(t.otherToken)).not.toBeNull();

    expect(t.audit.events.find((e) => e.type === 'password.change_failed')?.reason).toBe(
      'password_same_as_current',
    );
  });

  it('asks for the current password: a wrong one is refused and the action stays', async () => {
    const t = await forced();

    const wrong = await t.auth.changePassword({
      session: t.session,
      currentPassword: 'not the password at all',
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    expect(wrong.ok).toBe(false);
    expect(!wrong.ok && wrong.code).toBe('invalid_credentials');
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
  });

  it('clears the action with a new password, ends the other sessions and re-issues this one free', async () => {
    const t = await forced();

    const changed = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    if (!changed.ok) throw new Error(changed.reason);

    expect(changed.value.pendingActions).toEqual([]);
    expect(await t.sessionOf(changed.value.token)).not.toHaveProperty('pendingActions');
    expect(await t.sessionOf(t.otherToken)).toBeNull();
    expect(await t.sessionOf(t.token)).toBeNull();
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);

    expect(actionEvents(t).at(-1)).toMatchObject({
      type: 'account.action_cleared',
      userId: t.userId,
      data: { action: 'change-password', actor: 'self' },
    });
  });

  it('allows the same password when no change is owed, as before', async () => {
    const t = await signedIn();

    const same = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: PASSWORD,
      meta: meta(),
    });

    expect(same.ok).toBe(true);
  });

  it('is refused with action_required when another action is owed and change-password is not', async () => {
    const t = await signedIn();

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms' });

    const changed = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    expect(changed).toEqual({ ok: false, code: 'action_required', reason: 'actions_pending' });
    // Refused before the password was checked: the old one still signs in.
    expect((await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).ok).toBe(true);
  });

  it('keeps the other actions when change-password clears', async () => {
    const t = await forced();

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms' });

    const changed = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    if (!changed.ok) throw new Error(changed.reason);

    expect(changed.value.pendingActions).toEqual(['accept-terms']);
  });

  it('clears after a password write whose answer was lost but that landed (read back)', async () => {
    const t = await forced();
    const users = t.stores.users;
    const write = users.setPasswordHash.bind(users);

    vi.spyOn(users, 'setPasswordHash').mockImplementationOnce(async (...args) => {
      await write(...args);

      throw new Error('connection reset after the commit');
    });

    const changed = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    if (!changed.ok) throw new Error(changed.reason);

    expect(changed.value.pendingActions).toEqual([]);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
  });

  it('keeps the action, logged, when the store cannot take it off, and the password still changes', async () => {
    const logger = { warn: vi.fn(), error: vi.fn() };
    const t = await signedIn({ logger });

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'change-password' });
    vi.spyOn(t.stores.users, 'removePendingAction').mockRejectedValue(new Error('store down'));

    const changed = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    if (!changed.ok) throw new Error(changed.reason);

    expect(changed.value.pendingActions).toEqual(['change-password']);

    expect(logger.error).toHaveBeenCalledWith(
      'A finished action could not be taken off; it stays pending',
      expect.objectContaining({ userId: t.userId, action: 'change-password' }),
    );

    expect(actionEvents(t).map((e) => e.type)).toEqual(['account.action_required']);

    // The user is asked again, for a password other than the new one.
    const again = await t.auth.changePassword({
      session: changed.value.session,
      currentPassword: NEW_PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    expect(!again.ok && again.code).toBe('password_unchanged');
  });

  it('audits a removal whose answer was lost but that landed', async () => {
    const t = await forced();
    const users = t.stores.users;
    const remove = users.removePendingAction.bind(users);

    vi.spyOn(users, 'removePendingAction').mockImplementationOnce(async (id, action) => {
      await remove(id, action);

      throw new Error('connection reset after the commit');
    });

    const changed = await t.auth.changePassword({
      session: t.session,
      currentPassword: PASSWORD,
      newPassword: OTHER_PASSWORD,
      meta: meta(),
    });

    if (!changed.ok) throw new Error(changed.reason);

    expect(changed.value.pendingActions).toEqual([]);

    expect(actionEvents(t).at(-1)).toMatchObject({
      type: 'account.action_cleared',
      data: { action: 'change-password', actor: 'self' },
    });
  });
});

describe('lost answers of the admin calls', () => {
  it('goes on with the audit row when a write that threw had landed, and throws when it had not', async () => {
    const t = await signedIn();
    const users = t.stores.users;
    const add = users.addPendingAction.bind(users);
    const spy = vi.spyOn(users, 'addPendingAction');

    spy.mockImplementationOnce(async (id, action) => {
      await add(id, action);

      throw new Error('connection reset after the commit');
    });

    expect(
      await t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms' }),
    ).toEqual({ result: 'required' });

    expect(actionEvents(t)).toHaveLength(1);

    spy.mockRejectedValueOnce(new Error('store down'));

    await expect(
      t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-new-terms' }),
    ).rejects.toThrow('store down');

    expect(actionEvents(t)).toHaveLength(1);

    const remove = users.removePendingAction.bind(users);

    vi.spyOn(users, 'removePendingAction').mockImplementationOnce(async (id, action) => {
      await remove(id, action);

      throw new Error('connection reset after the commit');
    });

    expect(await t.auth.accounts.clearAction({ userId: t.userId, action: 'accept-terms' })).toEqual(
      { result: 'cleared' },
    );

    expect(actionEvents(t).map((e) => e.type)).toEqual([
      'account.action_required',
      'account.action_cleared',
    ]);
  });

  it('throws the write error when the read back fails too', async () => {
    const t = await signedIn();

    vi.spyOn(t.stores.users, 'addPendingAction').mockRejectedValue(new Error('write failed'));
    vi.spyOn(t.stores.users, 'findPendingActions').mockRejectedValue(new Error('read failed'));

    await expect(
      t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms' }),
    ).rejects.toThrow('write failed');

    expect(actionEvents(t)).toEqual([]);
  });
});

describe('verify-email', () => {
  it('lets the session verify, clears the action, and re-issues a free session', async () => {
    const t = await signedIn();

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'verify-email' });

    const session = (await t.sessionOf(t.token)) as StoredSession<Record<string, never>>;
    const requested = await t.auth.requestEmailVerification({ session, meta: meta() });

    expect(requested).toEqual({ ok: true, value: { sent: true } });

    await settled();

    const code = t.mailer.last('verify-email')?.code ?? '';
    const verified = await t.auth.verifyEmailCode({ session, code, meta: meta() });

    if (!verified.ok || !verified.value.session) throw new Error('verify failed');

    expect(verified.value.session.pendingActions).toEqual([]);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);

    expect(actionEvents(t).at(-1)).toMatchObject({
      type: 'account.action_cleared',
      data: { action: 'verify-email', actor: 'self' },
    });
  });

  it('clears it through a verification link with no session too', async () => {
    const t = await signedIn({ emailVerification: { kind: 'link', linkWithoutSession: true } });

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'verify-email' });

    const session = (await t.sessionOf(t.token)) as StoredSession<Record<string, never>>;

    await t.auth.requestEmailVerification({ session, meta: meta() });
    await settled();

    const token = (t.mailer.last('verify-email')?.url ?? '').split('#')[1] ?? '';
    const verified = await t.auth.verifyEmailLink({ token, session: null, meta: meta() });

    expect(verified.ok).toBe(true);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
  });

  it('refuses a session that owes another action, and leaves its code unspent', async () => {
    const t = await signedIn();
    const code = t.mailer.last('verify-email')?.code ?? '';

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'accept-terms' });

    const refused = await t.auth.verifyEmailCode({ session: t.session, code, meta: meta() });

    expect(refused).toEqual({ ok: false, code: 'action_required', reason: 'actions_pending' });

    expect(
      await t.auth.requestEmailVerification({ session: t.session, meta: meta() }),
    ).toMatchObject({ code: 'action_required' });

    await t.auth.accounts.clearAction({ userId: t.userId, action: 'accept-terms' });

    const verified = await t.auth.verifyEmailCode({ session: t.session, code, meta: meta() });

    expect(verified.ok).toBe(true);
  });

  it('takes off a verify-email left on an address that is verified, when the user asks for a mail', async () => {
    const t = await signedIn();

    await t.auth.accounts.requireAction({ userId: t.userId, action: 'verify-email' });
    // Verified behind the flow's back (an email revert that restored a verified address).
    await t.stores.users.markEmailVerified(t.userId, EMAIL as never);

    expect(await t.auth.requestEmailVerification({ session: t.session, meta: meta() })).toEqual({
      ok: true,
      value: { sent: false },
    });

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
  });
});

describe('the breach check at login', () => {
  async function app(
    requireChangeOnBreach: boolean,
    overrides: Parameters<typeof setup>[0] = {},
    duringLookup?: () => Promise<void>,
  ) {
    let verdict: 'clean' | 'breached' = 'clean';

    const t = setup({
      ...overrides,
      password: {
        hasher: plainHasher(),
        breachCheck: async () => {
          if (verdict === 'breached') await duringLookup?.();

          return verdict;
        },
        breachCheckAtLogin: true,
        ...(requireChangeOnBreach ? { requireChangeOnBreach: true } : {}),
      },
    });

    const registered = await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!registered.ok) throw new Error(registered.reason);

    await t.auth.flush();
    verdict = 'breached';

    const userId = (await t.stores.users.findCredentialByEmail(EMAIL as never))?.id ?? '';

    return { ...t, userId };
  }

  it('requires change-password on a breached login with requireChangeOnBreach, actor breach-check', async () => {
    const t = await app(true);
    const first = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await t.auth.flush();

    if (!first.ok || first.value.kind !== 'session') throw new Error('login failed');

    // The check runs off the response path: this session is confined from its next request.
    expect(await t.sessionOf(first.value.session.token)).toMatchObject({
      pendingActions: ['change-password'],
    });

    expect(t.audit.events.find((e) => e.type === 'account.action_required')).toMatchObject({
      userId: t.userId,
      data: { action: 'change-password', actor: 'breach-check' },
    });

    const second = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(
      second.ok && second.value.kind === 'session' && second.value.session.pendingActions,
    ).toEqual(['change-password']);

    await t.auth.flush();
    // Still pending: a repeat writes no second row.
    expect(t.audit.events.filter((e) => e.type === 'account.action_required')).toHaveLength(1);
  });

  it('writes no action when the password changed while the lookup ran', async () => {
    let changeNow = async (): Promise<void> => undefined;
    const t = await app(true, {}, () => changeNow());

    // A change that lands while the range API answers: the checked hash is gone.
    changeNow = async () => {
      await t.stores.users.setPasswordHash(t.userId, await plainHasher().hash('a new password'));
    };

    await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    await t.auth.flush();

    expect(t.audit.events.some((e) => e.type === 'password.breached_at_login')).toBe(true);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
    expect(t.audit.events.filter((e) => e.type === 'account.action_required')).toEqual([]);
  });

  it('still writes it when another login rehashed the same password while the lookup ran', async () => {
    let rehashNow = async (): Promise<void> => undefined;
    const t = await app(true, {}, () => rehashNow());

    // Another sign-in upgrades the stored hash: a new hash of the same password.
    rehashNow = async () => {
      await t.stores.users.setPasswordHash(t.userId, await plainHasher(2).hash(PASSWORD));
    };

    await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    await t.auth.flush();

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
  });

  it('requires nothing without requireChangeOnBreach', async () => {
    const t = await app(false);

    await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    await t.auth.flush();

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
  });

  it('logs and goes on when the store cannot write the action', async () => {
    const logger = { warn: vi.fn(), error: vi.fn() };
    const t = await app(true, { logger });

    vi.spyOn(t.stores.users, 'addPendingAction').mockRejectedValue(new Error('store down'));

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await t.auth.flush();

    expect(login.ok).toBe(true);

    expect(logger.error).toHaveBeenCalledWith(
      'The breach check could not require a password change',
      expect.objectContaining({ userId: t.userId }),
    );
  });
});
