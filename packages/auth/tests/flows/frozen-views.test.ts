// What the flows do with a user or a session they cannot hand to their hooks
// as a frozen view: plain data nested deeper than the view copies, or a field
// whose getter throws. Each flow refuses with a result, logged and audited,
// before any hook runs.
import { describe, expect, it } from 'vitest';

import type { Logger } from '../../src';
import { resolveSettings } from '../../src/plugins/two-factor/options';
import type { AuthUser, StoredSession } from '../../src/ports/stores';
import { MAX_VIEW_DEPTH } from '../../src/shared/frozen';
import { MemoryTwoFactorStore } from '../../src/testing';
import { invitationApp } from '../invitations/setup';
import { testCipher, twoFactorApp } from '../two-factor/setup';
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

/** A copy of `value` with an own field whose getter throws. */
function unreadable<T extends object>(value: T, key = 'profile'): T {
  return Object.defineProperty({ ...value }, key, {
    enumerable: true,
    get() {
      throw new Error('not readable');
    },
  });
}

function recordingLogger() {
  const lines: { message: string; context?: Record<string, unknown> | undefined }[] = [];

  const record = (message: string, context?: Record<string, unknown>) =>
    void lines.push({ message, context });

  const logger: Logger = { warn: record, error: record };

  return { logger, lines };
}

/** A hook that does nothing, so validation hands the session over. */
const watching = { hooks: { onSessionValidate: () => undefined } };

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

/** An app whose session store hands back sessions nested too deep (or `as`), once `on` is set. */
function deepSessions(
  overrides: Parameters<typeof setup>[0] = watching,
  as: <T extends StoredSession | null>(session: T) => T = deepSession,
) {
  const env = setup(overrides);
  const state = { on: false };
  const sessions = env.stores.sessions;
  const get = sessions.get.bind(sessions);

  sessions.get = async (id) => (state.on ? as(await get(id)) : get(id));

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

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'password.change_failed', reason: 'user_too_deep' }),
    );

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

  it('refuses an invitation accepted by a signed-in user too deep, and audits it', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const bob = await t.user({ email: 'bob@example.com' });
    const { token } = await t.invite(inviter, 'bob@example.com');
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => deepUser(await findById(id));

    expect(
      await t.auth.invitations.accept({ session: bob.session, token, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'user_too_deep' });

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'invitation.refused',
        userId: bob.userId,
        reason: 'user_too_deep',
      }),
    );

    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('refuses an invitation accepted without a session for a holder too deep', async () => {
    const t = invitationApp({ acceptWithoutSession: true });
    const inviter = await t.user({ canInvite: true });

    await t.user({ email: 'bob@example.com' });

    const { token } = await t.invite(inviter, 'bob@example.com');
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => deepUser(await findById(id));

    expect(await t.auth.invitations.accept({ session: null, token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'user_too_deep',
    });

    expect(t.onAccept).not.toHaveBeenCalled();
  });
});

describe('onAccept', () => {
  it('gets a frozen view of an existing account, as on the sign-up path', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const bob = await t.user({ email: 'bob@example.com' });
    const { token } = await t.invite(inviter, 'bob@example.com');

    expect(
      await t.auth.invitations.accept({ session: bob.session, token, meta: meta() }),
    ).toMatchObject({ ok: true });

    const user = t.onAccept.mock.calls[0]?.[0].user;

    expect(user).toMatchObject({ id: bob.userId });
    expect(Object.isFrozen(user)).toBe(true);
  });
});

describe('a user that cannot be read', () => {
  it('refuses a sign-up whose created user has a getter that throws, logs and audits it', async () => {
    const { logger, lines } = recordingLogger();
    const env = setup({ logger });
    const create = env.stores.users.create.bind(env.stores.users);

    env.stores.users.create = async (input) => {
      const created = await create(input);

      return created && unreadable(created);
    };

    expect(
      await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'user_not_readable' });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'register.refused', reason: 'user_not_readable' }),
    );

    expect(lines.map((line) => line.context?.['reason'])).toContain('user_not_readable');

    expect(env.mailer.sent).toEqual([]);

    await settled();
  });

  it('refuses a login whose user has a getter that throws, and audits it', async () => {
    const env = setup();

    await env.signedInUser();

    const findCredentialById = env.stores.users.findCredentialById.bind(env.stores.users);

    env.stores.users.findCredentialById = async (id) => {
      const found = await findCredentialById(id);

      return found && unreadable(found);
    };

    expect(await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'user_not_readable',
    });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'login.failure', reason: 'user_not_readable' }),
    );
  });
});

describe('a session too deep to hand to the hooks', () => {
  it('refuses a password change, an email change and a validation', async () => {
    const env = deepSessions();
    const { token, session } = await env.signedInUser();

    env.state.on = true;

    expect(
      await env.auth.changePassword({
        session,
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'session_too_deep' });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'password.change_failed', reason: 'session_too_deep' }),
    );

    expect(
      await env.auth.requestEmailChange({ session, newEmail: 'new@example.com', meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'session_too_deep' });

    expect(await env.auth.validateRequest({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'session_too_deep',
    });
  });

  it('revokes the session on validation and audits it', async () => {
    const env = deepSessions();
    const { token, session } = await env.signedInUser();

    env.state.on = true;

    expect(await env.auth.validateRequest({ token, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'session_too_deep',
    });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'session.revoked',
        userId: session.userId,
        reason: 'session_too_deep',
      }),
    );

    env.state.on = false;

    expect(await env.stores.sessions.get(session.id)).toBeNull();
  });

  it('revokes a session with a getter that throws on validation', async () => {
    const env = deepSessions(watching, (session) => session && unreadable(session));
    const { token } = await env.signedInUser();

    env.state.on = true;

    expect(await env.auth.validateRequest({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'session_not_readable',
    });
  });

  it('copies nothing on validation when no hook reads the session', async () => {
    const env = deepSessions({});
    const { token, session } = await env.signedInUser();

    env.state.on = true;

    expect(await env.auth.validateRequest({ token, meta: meta() })).toMatchObject({
      ok: true,
      value: { id: session.id },
    });

    expect(
      await env.auth.validateRequest({ token: `${token.slice(0, -1)}x`, meta: meta() }),
    ).toMatchObject({ ok: false });
  });

  it('hands the session to the hooks on validation when it can', async () => {
    const seen: boolean[] = [];

    const env = setup({
      hooks: { onSessionValidate: ({ session }) => void seen.push(Object.isFrozen(session)) },
    });

    const { token, session } = await env.signedInUser();

    expect(await env.auth.validateRequest({ token, meta: meta() })).toMatchObject({
      ok: true,
      value: { id: session.id },
    });

    expect(seen).toEqual([true]);
  });
});

describe('session attributes too deep to hand to the hooks', () => {
  const deepAttributes = { hooks: { sessionAttributes: () => ({ nested: tooDeep() }) as never } };

  it('refuses the login and mints no session', async () => {
    const env = setup(deepAttributes);
    const registered = await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!registered.ok) throw new Error('register failed');

    await settled();

    expect(await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'session_too_deep',
    });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'login.failure', reason: 'session_too_deep' }),
    );

    const user = await env.stores.users.findCredentialByEmail(EMAIL as never);

    expect(await env.stores.sessions.listByUser(user?.id ?? '')).toEqual([]);
  });

  it('refuses a session issued after a sign-up, and audits it', async () => {
    const env = setup({
      ...deepAttributes,
      registration: { revealExisting: true, autoLogin: true },
    });

    expect(
      await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'session_too_deep' });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'login.failure', reason: 'session_too_deep' }),
    );

    await settled();
  });
});

describe('the two-factor policies', () => {
  it('get a frozen view of the user in the live checks as well as at issue', async () => {
    const seen: boolean[] = [];

    const t = twoFactorApp({
      enforcement: ({ user }) => {
        seen.push(Object.isFrozen(user));

        return { required: false };
      },
    });

    const { token } = await t.signedIn();

    seen.length = 0;

    expect(await t.auth.validateRequest({ token, meta: meta() })).toMatchObject({ ok: true });
    expect(seen).toEqual([true]);
  });

  it('answer required, without calling the app, for a user no view can be made of', async () => {
    const calls: unknown[] = [];
    const base = { store: new MemoryTwoFactorStore(), cipher: testCipher().cipher, issuer: 'Acme' };

    const required = resolveSettings({
      ...base,
      required: (context) => {
        calls.push(context);

        return false;
      },
    });

    const enforced = resolveSettings({
      ...base,
      enforcement: (context) => {
        calls.push(context);

        return { required: false };
      },
    });

    const user = unreadable({ id: 'user-1', email: EMAIL, emailVerified: true }, 'id');

    expect(await required.required({ user })).toBe(true);
    expect(await enforced.enforcement?.({ user })).toEqual({ required: true });
    expect(calls).toEqual([]);
  });
});

describe('store objects read before the view', () => {
  it('pins what a credential getter answers, so a getter reading a hidden field still works', async () => {
    const roles: unknown[] = [];

    const env = setup({
      hooks: {
        sessionAttributes: ({ user }) => {
          roles.push(Reflect.get(user, 'role'));

          return {};
        },
      },
    });

    await env.signedInUser();

    const findCredentialById = env.stores.users.findCredentialById.bind(env.stores.users);

    env.stores.users.findCredentialById = async (id) => {
      const found = await findCredentialById(id);

      if (!found) return found;

      Object.defineProperty(found, '_doc', { value: { role: 'admin' }, enumerable: false });

      return Object.defineProperty(found, 'role', {
        enumerable: true,
        get(this: { _doc: { role: string } }) {
          return this._doc.role;
        },
      });
    };

    roles.length = 0;

    expect(await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(roles).toEqual(['admin']);
  });

  it('refuses an invitation sign-up whose created user has a getter that throws', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'new@example.com');
    const create = t.stores.users.create.bind(t.stores.users);

    t.stores.users.create = async (input) => {
      const created = await create(input);

      return created && unreadable(created);
    };

    expect(
      await t.auth.invitations.register({ token, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'user_not_readable' });

    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('refuses an email verification for a user with a getter that throws, before the write', async () => {
    const env = setup();
    const { session } = await env.signedInUser();
    const code = env.mailer.last('verify-email')?.code ?? '';
    const findById = env.stores.users.findById.bind(env.stores.users);

    env.stores.users.findById = async (id) => {
      const found = await findById(id);

      return found && unreadable(found);
    };

    expect(await env.auth.verifyEmailCode({ session, code, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'verification_user_not_readable',
    });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'email.verification_failed',
        userId: session.userId,
        reason: 'user_not_readable',
      }),
    );

    env.stores.users.findById = findById;

    expect((await findById(session.userId))?.emailVerified).toBe(false);
    expect(await env.stores.sessions.get(session.id)).not.toBeNull();
  });

  it('names the account a refused sign-up left behind in the log and the audit row', async () => {
    const { logger, lines } = recordingLogger();
    const env = setup({ logger });
    const create = env.stores.users.create.bind(env.stores.users);
    let createdId = '';

    env.stores.users.create = async (input) => {
      const created = await create(input);

      createdId = created?.id ?? '';

      return created && unreadable(created);
    };

    await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(createdId).not.toBe('');

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'register.refused', userId: createdId }),
    );

    expect(lines.map((line) => line.context?.['userId'])).toContain(createdId);

    await settled();
  });
});

describe('plain data shared between a shallow and a deep path', () => {
  /** `levels` nested plain objects. */
  function chain(levels: number): Record<string, unknown> {
    const root: Record<string, unknown> = {};
    let level = root;

    for (let depth = 1; depth < levels; depth++) {
      const next: Record<string, unknown> = {};

      level['next'] = next;
      level = next;
    }

    return root;
  }

  it('refuses at issue a session whose shared object reaches too deep on its deep path', async () => {
    const shared = chain(MAX_VIEW_DEPTH - 10);
    const wrapped = chain(20);
    let tail = wrapped;

    while (tail['next']) tail = tail['next'] as Record<string, unknown>;

    tail['shared'] = shared;

    const env = setup({
      hooks: { sessionAttributes: () => ({ a: shared, b: wrapped }) as never },
    });

    const registered = await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!registered.ok) throw new Error('register failed');

    await settled();

    expect(await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'session_too_deep',
    });
  });

  it('accepts a shared object whose every path stays within the limit', async () => {
    const shared = chain(10);

    const env = setup({
      hooks: { sessionAttributes: () => ({ a: shared, b: { c: shared } }) as never },
    });

    const { token } = await env.signedInUser();

    expect(await env.auth.validateRequest({ token, meta: meta() })).toMatchObject({ ok: true });
  });
});

describe('the invitation sign-up after the view', () => {
  it('names the created account when it refuses it', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'new@example.com');
    const create = t.stores.users.create.bind(t.stores.users);
    let createdId = '';

    t.stores.users.create = async (input) => {
      const created = await create(input);

      createdId = created?.id ?? '';

      return created && unreadable(created);
    };

    await t.auth.invitations.register({ token, password: PASSWORD, meta: meta() });

    expect(createdId).not.toBe('');

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'invitation.refused',
        userId: createdId,
        reason: 'user_not_readable',
      }),
    );
  });

  it('names no account when the created id cannot be read', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'new@example.com');
    const create = t.stores.users.create.bind(t.stores.users);

    t.stores.users.create = async (input) => {
      const created = await create(input);

      return created && unreadable(created, 'id');
    };

    expect(
      await t.auth.invitations.register({ token, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'user_not_readable' });

    const row = t.audit.events.find(
      (event) => event.type === 'invitation.refused' && event.reason === 'user_not_readable',
    );

    expect(row).toBeDefined();
    expect(row?.userId).toBeUndefined();
  });

  it('issues the session from the view the hooks got, without a second view', async () => {
    const seen: AuthUser[] = [];

    const t = invitationApp(
      {},
      {
        hooks: {
          afterRegister: ({ user }) => void seen.push(user),
          sessionAttributes: ({ user }) => {
            seen.push(user);

            return {};
          },
        },
      },
    );

    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'new@example.com');

    seen.length = 0;

    expect(
      await t.auth.invitations.register({ token, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: true });

    expect(seen).toHaveLength(2);
    expect(seen[1]).toBe(seen[0]);
    expect(seen[0]).toMatchObject({ email: 'new@example.com', emailVerified: true });
    expect(Object.isFrozen(seen[0])).toBe(true);
  });
});
