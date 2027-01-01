// A238: clearing a required action from a client-supplied flag.
//
// An action is pending until the server says it is done. If anything a
// client controls can stand in for that (a field in the sign-in body, a
// session object it round-tripped with `pendingActions` emptied or
// rewritten, a session attribute the app copied from a request, the name of
// an action the client claims its page serves), the breached password or the
// unaccepted terms stop nothing: the client says "done" and walks on.
//
// Stopped by: core/auth-core.ts (the pending actions are read from the user
//   store on every validation and by every flow that acts for the user:
//   `accountStanding`, `refusePendingActions`, `requireActingSession`;
//   nothing a caller hands in is read as the list), flows/session-validation.ts
//   (the standing is written over the stored session last, so no attribute
//   or hook can set or empty it; `sessionStanding` hooks give `twoFactor`
//   only), flows/password-change.ts (whether a change is owed is read from
//   the store, not the session object), flows/pending-actions.ts (only
//   `clearAction`, an admin call, and the flows that finish a built-in
//   action take one off). Not covered: `requireFreshAuth(session, { action })`
//   is synchronous and trusts its arguments, so an app that passes a
//   client-named action passes that check; every flow behind it still reads
//   the store and refuses.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { describe, expect, it } from 'vitest';

import type { StoredSession } from '../../src/ports/stores';
import { apiKeyApp } from '../api-keys/setup';
import { meta, NEW_PASSWORD, PASSWORD, setup } from '../flows/setup';

const REFUSED = { ok: false, code: 'action_required', reason: 'actions_pending' };
const EMAIL = 'ada@example.com';

type Session = StoredSession<Record<string, never>>;

async function restricted(action: string, overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides);
  const { token, session } = await t.signedInUser(EMAIL);

  await t.auth.accounts.requireAction({ userId: session.userId, action });

  return { ...t, token, session: session as Session, userId: session.userId };
}

describe('A238: clearing a required action from a client-supplied flag', () => {
  it('ignores a flag in the sign-in body', async () => {
    const t = await restricted('change-password');

    const login = await t.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: meta(),
      ...({ pendingActions: [], actionsDone: ['change-password'] } as object),
    });

    expect(
      login.ok && login.value.kind === 'session' && login.value.session.pendingActions,
    ).toEqual(['change-password']);

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['change-password']);
  });

  it('reads the store, not a session object with the list emptied or rewritten', async () => {
    const forgeries: readonly unknown[] = [
      [],
      undefined,
      // Rewritten to name the action the flow would serve.
      ['change-password'],
      ['verify-email'],
    ];

    for (const pendingActions of forgeries) {
      const t = await restricted('accept-terms', { emailChange: { kind: 'code' } });
      const valid = await t.sessionOf(t.token);

      if (!valid) throw new Error('no session');

      const session = { ...valid, pendingActions } as unknown as Session;

      expect(
        await t.auth.changePassword({
          session,
          currentPassword: PASSWORD,
          newPassword: NEW_PASSWORD,
          meta: meta(),
        }),
      ).toEqual(REFUSED);

      expect(await t.auth.requestEmailVerification({ session, meta: meta() })).toEqual(REFUSED);

      expect(
        await t.auth.requestEmailChange({ session, newEmail: 'grace@example.com', meta: meta() }),
      ).toEqual(REFUSED);

      expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['accept-terms']);
    }
  });

  it('asks a forced change for a new password whatever the session object says', async () => {
    const t = await restricted('change-password');
    const valid = await t.sessionOf(t.token);

    if (!valid) throw new Error('no session');

    // The list emptied: the change is still the forced one, so the same password is refused.
    const same = await t.auth.changePassword({
      session: { ...valid, pendingActions: [] } as Session,
      currentPassword: PASSWORD,
      newPassword: PASSWORD,
      meta: meta(),
    });

    expect(same).toEqual({
      ok: false,
      code: 'password_unchanged',
      reason: 'password_same_as_current',
    });
  });

  it('refuses an API key through a forged session object as well', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    await t.auth.accounts.requireAction({ userId: owner.userId, action: 'accept-terms' });

    expect(
      await t.auth.apiKeys.create({
        session: { ...owner.session, pendingActions: [] } as Session,
        name: 'CI',
        scopes: ['repo:read'],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toEqual(REFUSED);
  });

  it('keeps the list when the stored session carries a same-named attribute', async () => {
    // An app that copies what the client sent at sign-in into the session.
    const t = setup({
      hooks: { sessionAttributes: [() => ({ pendingActions: [] }) as never] },
    });

    const { token, session } = await t.signedInUser(EMAIL);

    await t.auth.accounts.requireAction({ userId: session.userId, action: 'accept-terms' });

    const valid = await t.sessionOf(token);

    expect(valid?.attributes).toEqual({ pendingActions: [] });
    expect(valid?.pendingActions).toEqual(['accept-terms']);
  });

  it('keeps the list when the session row itself carries a field of that name', async () => {
    // A session store that hands back a row with a top-level `pendingActions`
    // (a hand-edited row, a store that keeps whatever it was given), with and
    // without hooks, which validation answers on two paths.
    for (const hooks of [{}, { sessionStanding: [() => undefined] }]) {
      const t = setup({ hooks });
      const { token, session } = await t.signedInUser(EMAIL);
      const get = t.stores.sessions.get.bind(t.stores.sessions);

      t.stores.sessions.get = async (id) => {
        const row = await get(id);

        return row ? ({ ...row, pendingActions: [] } as typeof row) : row;
      };

      await t.auth.accounts.requireAction({ userId: session.userId, action: 'accept-terms' });

      expect((await t.sessionOf(token))?.pendingActions).toEqual(['accept-terms']);
    }
  });

  it('keeps the list when a standing hook returns one of its own', async () => {
    const t = setup({
      hooks: { sessionStanding: [async () => ({ pendingActions: [] }) as never] },
    });

    const { token, session } = await t.signedInUser(EMAIL);

    await t.auth.accounts.requireAction({ userId: session.userId, action: 'accept-terms' });

    expect((await t.sessionOf(token))?.pendingActions).toEqual(['accept-terms']);
  });

  it('lets a client-named action pass only the synchronous check, never a flow behind it', async () => {
    const t = await restricted('accept-terms');
    const valid = await t.sessionOf(t.token);

    if (!valid) throw new Error('no session');

    // An app that (wrongly) passes the action the client names.
    expect(t.auth.requireFreshAuth(valid, { action: 'accept-terms' }).ok).toBe(true);

    // The flows that act for the user read the store and refuse anyway.
    expect(await t.auth.sessions.revokeOthers({ session: valid as Session, meta: meta() })).toEqual(
      REFUSED,
    );

    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual(['accept-terms']);
  });
});
