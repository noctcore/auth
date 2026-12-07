// What the flows do with a user or a session they cannot hand to their hooks
// as a frozen view: plain data nested deeper than the view copies. Each flow
// refuses with a result, before any hook runs and before anything is written.
import { describe, expect, it } from 'vitest';

import type { AuthUser, StoredSession } from '../../src/ports/stores';
import { MAX_VIEW_DEPTH } from '../../src/shared/frozen';
import { invitationApp } from '../invitations/setup';
import { meta, NEW_PASSWORD, PASSWORD, settled, setup } from './setup';

const EMAIL = 'ada@example.com';

/** Plain data nested one level deeper than a view copies. */
function tooDeep(): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  let level = root;

  for (let depth = 0; depth <= MAX_VIEW_DEPTH; depth++) {
    const next: Record<string, unknown> = {};

    level['next'] = next;
    level = next;
  }

  return root;
}

const deepUser = <T extends AuthUser | null>(user: T): T =>
  user && ({ ...user, profile: tooDeep() } as T);

const deepSession = <T extends StoredSession | null>(session: T): T =>
  session && ({ ...session, extra: tooDeep() } as T);

/** An app whose user store hands back users nested too deep, once `on` is set. */
function deepUsers() {
  const env = setup();
  const state = { on: false };
  const users = env.stores.users;
  const findById = users.findById.bind(users);
  const findCredentialById = users.findCredentialById.bind(users);
  const findCredentialByEmail = users.findCredentialByEmail.bind(users);

  users.findById = async (id) => (state.on ? deepUser(await findById(id)) : findById(id));

  users.findCredentialById = async (id) =>
    state.on ? deepUser(await findCredentialById(id)) : findCredentialById(id);

  users.findCredentialByEmail = async (email) =>
    state.on ? deepUser(await findCredentialByEmail(email)) : findCredentialByEmail(email);

  return { ...env, state };
}

/** An app whose session store hands back sessions nested too deep, once `on` is set. */
function deepSessions() {
  const env = setup();
  const state = { on: false };
  const sessions = env.stores.sessions;
  const get = sessions.get.bind(sessions);

  sessions.get = async (id) => (state.on ? deepSession(await get(id)) : get(id));

  return { ...env, state };
}

async function resetToken(env: ReturnType<typeof setup>): Promise<string> {
  await env.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
  await env.auth.flush();

  return (env.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';
}

describe('a user too deep to hand to the hooks', () => {
  it('refuses a password reset and its inspection', async () => {
    const env = deepUsers();

    await env.signedInUser();

    const token = await resetToken(env);

    env.state.on = true;

    expect(await env.auth.inspectPasswordReset({ token, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'reset_user_too_deep',
    });

    expect(
      await env.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'reset_user_too_deep' });
  });

  it('sends no reset mail and audits why', async () => {
    const env = deepUsers();

    await env.signedInUser();
    env.state.on = true;

    const sent = env.mailer.sent.length;

    await env.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
    await env.auth.flush();

    expect(env.mailer.sent.length).toBe(sent);

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'password.reset_request_ignored', reason: 'user_too_deep' }),
    );
  });

  it('refuses a password change and an email change', async () => {
    const env = deepUsers();
    const { session } = await env.signedInUser();

    env.state.on = true;

    expect(
      await env.auth.changePassword({
        session,
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'user_too_deep' });

    expect(
      await env.auth.requestEmailChange({ session, newEmail: 'new@example.com', meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'user_too_deep' });
  });

  it('refuses a sign-up whose created user is too deep', async () => {
    const env = setup();
    const create = env.stores.users.create.bind(env.stores.users);

    env.stores.users.create = async (input) => deepUser(await create(input));

    expect(
      await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'user_too_deep' });

    await settled();
  });

  it('refuses an invitation sign-up whose created user is too deep', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'new@example.com');
    const create = t.stores.users.create.bind(t.stores.users);

    t.stores.users.create = async (input) => deepUser(await create(input));

    expect(
      await t.auth.invitations.register({ token, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'user_too_deep' });
  });
});

describe('a session too deep to hand to the hooks', () => {
  it('refuses a validation, a password change and an email change', async () => {
    const env = deepSessions();
    const { token, session } = await env.signedInUser();

    env.state.on = true;

    expect(await env.auth.validateRequest({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'session_too_deep',
    });

    expect(
      await env.auth.changePassword({
        session,
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'session_too_deep' });

    expect(
      await env.auth.requestEmailChange({ session, newEmail: 'new@example.com', meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'session_too_deep' });
  });
});
