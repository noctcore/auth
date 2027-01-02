// auth.accounts: closing an account, opening it again, and every flow
// refusing it while it is closed.
import { describe, expect, it } from 'vitest';

import { AccountStepError, AuthConfigError, createAuth } from '../../src';
import type { AuthUser, StoredSession } from '../../src/ports/stores';
import { memoryStores, plainHasher, recordingMailer } from '../../src/testing';
import { meta, NEW_PASSWORD, PASSWORD, SECRET, settled, setup } from './setup';

const EMAIL = 'ada@example.com';
const tokenOf = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

async function signedIn(overrides: Parameters<typeof setup>[0] = {}) {
  const t = setup(overrides);
  const { token, session } = await t.signedInUser(EMAIL);

  return { ...t, token, session, userId: session.userId };
}

/** Writes the disabled state alone, as when every step after it failed. */
async function stateOnly(t: Awaited<ReturnType<typeof signedIn>>) {
  await t.stores.users.disableAccount(t.userId, {
    disabledAt: t.clock.now(),
    reason: 'banned',
    actor: null,
  });
}

describe('accounts.disable', () => {
  it('closes the account, ends its sessions and writes the reason only to the audit row', async () => {
    const t = await signedIn();

    const result = await t.auth.accounts.disable({
      userId: t.userId,
      reason: 'fraud_hold',
      actor: 'admin_7',
      meta: meta(),
    });

    expect(result).toEqual({ result: 'disabled' });
    expect(await t.sessionOf(t.token)).toBeNull();

    expect(t.audit.events.find((e) => e.type === 'account.disabled')).toMatchObject({
      userId: t.userId,
      data: { reason: 'fraud_hold', actor: 'admin_7' },
    });

    expect(t.audit.events.find((e) => e.type === 'sessions.revoked')).toMatchObject({
      userId: t.userId,
      reason: 'account-disabled',
    });

    expect(await t.auth.accounts.status(t.userId)).toEqual({
      disabled: true,
      disabledAt: t.clock.now(),
      reason: 'fraud_hold',
      actor: 'admin_7',
    });
  });

  it('is idempotent: a repeat keeps the first reason, writes a row marked repeat and ends what came since', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    // A session written behind the core's back, as a crashed first run left.
    const late = await t.stores.sessions.listByUser(t.userId);

    expect(late).toHaveLength(0);

    const again = await t.auth.accounts.disable({
      userId: t.userId,
      reason: 'dormant',
      actor: 'admin_9',
    });

    expect(again).toEqual({ result: 'already' });

    // The repeat's row records the state that holds, and who ran the repeat
    // and why apart from it.
    expect(t.audit.events.filter((e) => e.type === 'account.disabled')).toEqual([
      expect.objectContaining({ data: { reason: 'banned' } }),
      expect.objectContaining({
        data: { reason: 'banned', repeat: true, repeatReason: 'dormant', repeatBy: 'admin_9' },
      }),
    ]);

    expect(await t.auth.accounts.status(t.userId)).toMatchObject({ reason: 'banned' });
    expect(t.audit.types().filter((type) => type === 'sessions.revoked')).toHaveLength(2);
  });

  it('a state write that committed but threw still leaves an account.disabled row after the repeat', async () => {
    const t = await signedIn();
    const disable = t.stores.users.disableAccount.bind(t.stores.users);
    let lost = true;

    // The write lands, then the answer is lost (a dropped connection).
    t.stores.users.disableAccount = async (...args) => {
      const result = await disable(...args);

      if (lost) {
        lost = false;
        throw new Error('connection reset');
      }

      return result;
    };

    await expect(
      t.auth.accounts.disable({ userId: t.userId, reason: 'banned', actor: 'admin_7' }),
    ).rejects.toMatchObject({ failedSteps: ['state'] });

    expect(t.audit.types()).not.toContain('account.disabled');

    expect(await t.auth.accounts.disable({ userId: t.userId, reason: 'dormant' })).toEqual({
      result: 'already',
    });

    expect(t.audit.events.filter((e) => e.type === 'account.disabled')).toEqual([
      expect.objectContaining({
        userId: t.userId,
        data: { reason: 'banned', actor: 'admin_7', repeat: true, repeatReason: 'dormant' },
      }),
    ]);
  });

  it('a repeat whose read of the kept state fails says so and claims no kept reason', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned', actor: 'admin_7' });

    const find = t.stores.users.findDisabled.bind(t.stores.users);

    t.stores.users.findDisabled = async () => {
      throw new Error('connection reset');
    };

    expect(
      await t.auth.accounts.disable({ userId: t.userId, reason: 'dormant', actor: 'admin_9' }),
    ).toEqual({ result: 'already' });

    t.stores.users.findDisabled = find;

    expect(t.audit.events.filter((e) => e.type === 'account.disabled')[1]).toMatchObject({
      data: { repeat: true, keptUnread: true, repeatReason: 'dormant', repeatBy: 'admin_9' },
    });

    expect(t.audit.events.filter((e) => e.type === 'account.disabled')[1]?.data).not.toHaveProperty(
      'reason',
    );
  });

  it('refuses the reasons the deletion flows own, before anything is written', async () => {
    const t = await signedIn();

    for (const reason of ['deletion', 'deletion_requested'])
      expect(await t.auth.accounts.disable({ userId: t.userId, reason })).toEqual({
        result: 'reason_reserved',
      });

    expect(t.audit.types()).not.toContain('account.disabled');

    expect(await t.auth.accounts.status(t.userId)).toEqual({ disabled: false });
    expect(await t.sessionOf(t.token)).not.toBeNull();
  });

  it('answers missing for no such user and runs nothing', async () => {
    const t = setup();

    expect(await t.auth.accounts.disable({ userId: 'user_404', reason: 'banned' })).toEqual({
      result: 'missing',
    });

    expect(t.audit.events).toHaveLength(0);
  });

  it('voids reset, verification and email change links', async () => {
    const t = await signedIn();

    await t.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
    await settled();

    const reset = tokenOf(t.mailer.last('password-reset')?.url);

    expect(await t.stores.tokens.findByUser('password-reset', t.userId)).not.toBeNull();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    for (const purpose of ['password-reset', 'email-verification', 'email-change'])
      expect(await t.stores.tokens.findByUser(purpose, t.userId)).toBeNull();

    // Opened again, the old link is still dead: enable restores nothing.
    await t.auth.accounts.enable({ userId: t.userId });

    const applied = await t.auth.resetPassword({
      token: reset,
      password: NEW_PASSWORD,
      meta: meta(),
    });

    expect(!applied.ok && applied.code).toBe('invalid_token');
  });

  it('reports a failed step, runs the others, and finishes when called again', async () => {
    const t = await signedIn();
    const deleteByUser = t.stores.tokens.deleteByUser.bind(t.stores.tokens);
    let failTokens = true;
    const heard: string[] = [];

    t.stores.tokens.deleteByUser = async (userId, purposes) => {
      if (failTokens) throw new Error('token store down');

      return deleteByUser(userId, purposes);
    };

    const auth = createAuth({
      allowTestHelpers: true,
      stores: t.stores,
      password: { hasher: plainHasher(), breachCheck: false },
      secret: SECRET,
      mailer: recordingMailer(),
      urls: { verifyEmail: () => '', resetPassword: () => '', confirmEmailChange: () => '' },
      hooks: {
        onAccountDisabled: [
          () => {
            throw new Error('first hook down');
          },
          ({ userId }) => void heard.push(userId),
        ],
      },
    });

    const first = auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    await expect(first).rejects.toBeInstanceOf(AccountStepError);

    await expect(first).rejects.toMatchObject({
      step: 'tokens',
      failedSteps: ['tokens', 'hooks'],
      userId: t.userId,
    });

    // The state and the sessions went anyway, and the second hook ran.
    expect(await auth.accounts.status(t.userId)).toMatchObject({ disabled: true });
    expect(await auth.validateRequest({ token: t.token })).toMatchObject({ ok: false });
    expect(heard).toEqual([t.userId]);

    failTokens = false;

    const second = auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    await expect(second).rejects.toMatchObject({ failedSteps: ['hooks'] });
    expect(heard).toEqual([t.userId, t.userId]);
  });

  it('reports a store that cannot write the state as the state step', async () => {
    const t = await signedIn();

    t.stores.users.disableAccount = async () => {
      throw new Error('user store down');
    };

    await expect(
      t.auth.accounts.disable({ userId: t.userId, reason: 'banned' }),
    ).rejects.toMatchObject({ name: 'AccountStepError', step: 'state' });

    // Nothing ran after the state: the session still validates.
    expect(await t.sessionOf(t.token)).not.toBeNull();
  });

  it.each([
    ['an empty reason', { reason: '' }],
    ['a reason over 100 characters', { reason: 'x'.repeat(101) }],
    ['a reason with a control character', { reason: 'banned\n' }],
    ['a reason that is not text', { reason: 7 }],
    ['an empty actor', { reason: 'banned', actor: '' }],
    ['a user id with a NUL', { reason: 'banned', userId: 'user_1\u0000' }],
  ])('refuses %s as a programming error', async (_, input) => {
    const t = setup();

    await expect(
      t.auth.accounts.disable({ userId: 'user_1', ...input } as never),
    ).rejects.toBeInstanceOf(AuthConfigError);
  });
});

describe('accounts.enable', () => {
  it('opens the account again and restores nothing', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    expect(await t.auth.accounts.enable({ userId: t.userId, actor: 'admin_7' })).toEqual({
      result: 'enabled',
    });

    expect(t.audit.events.find((e) => e.type === 'account.enabled')).toMatchObject({
      userId: t.userId,
      data: { actor: 'admin_7' },
    });

    expect(await t.auth.accounts.status(t.userId)).toEqual({ disabled: false });
    expect(await t.sessionOf(t.token)).toBeNull();

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login.ok && login.value.kind).toBe('session');
  });

  it('answers already for an open account and missing for no account', async () => {
    const t = await signedIn();

    expect(await t.auth.accounts.enable({ userId: t.userId })).toEqual({ result: 'already' });
    expect(await t.auth.accounts.enable({ userId: 'user_404' })).toEqual({ result: 'missing' });
    expect(t.audit.types()).not.toContain('account.enabled');
  });

  it('reports a store that cannot clear the state, with or without the compare-and-set', async () => {
    const t = await signedIn();

    t.stores.users.transitionDisabled = async () => {
      throw new Error('user store down');
    };

    await expect(t.auth.accounts.enable({ userId: t.userId })).rejects.toMatchObject({
      step: 'state',
    });

    // A store with no deletion support clears the state in one plain write.
    Object.assign(t.stores.users, { transitionDisabled: undefined });

    t.stores.users.enableAccount = async () => {
      throw new Error('user store down');
    };

    await expect(t.auth.accounts.enable({ userId: t.userId })).rejects.toMatchObject({
      step: 'state',
    });
  });

  it('refuses to open an account an erasure is under way on, even one that began meanwhile', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    const erasing = { disabledAt: t.clock.now(), reason: 'deletion', actor: 'support-7' };
    const transition = t.stores.users.transitionDisabled.bind(t.stores.users);
    let raced = false;

    // The erasure takes the state over between enable's read and its write.
    t.stores.users.transitionDisabled = async (userId, from, to) => {
      if (!raced) {
        raced = true;
        await transition(userId, from, erasing);
      }

      return transition(userId, from, to);
    };

    expect(await t.auth.accounts.enable({ userId: t.userId })).toEqual({
      result: 'deletion_in_progress',
    });

    expect(await t.auth.accounts.enable({ userId: t.userId })).toEqual({
      result: 'deletion_in_progress',
    });

    expect((await t.stores.users.findDisabled(t.userId))?.reason).toBe('deletion');
    expect(t.audit.types()).not.toContain('account.enabled');
  });

  it('reads the state again when another write moved it, and gives up after three reads', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    let stale = 1;

    t.stores.users.transitionDisabled = async () => (stale-- > 0 ? 'stale' : 'done');

    expect(await t.auth.accounts.enable({ userId: t.userId })).toEqual({ result: 'enabled' });

    t.stores.users.transitionDisabled = async () => 'stale';

    await expect(t.auth.accounts.enable({ userId: t.userId })).rejects.toMatchObject({
      step: 'state',
    });

    t.stores.users.transitionDisabled = async () => 'missing';

    expect(await t.auth.accounts.enable({ userId: t.userId })).toEqual({ result: 'missing' });
  });

  it('voids the links before it clears the state, and reports a failure there', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    t.stores.tokens.deleteByUser = async () => {
      throw new Error('token store down');
    };

    await expect(t.auth.accounts.enable({ userId: t.userId })).rejects.toMatchObject({
      step: 'tokens',
    });

    // Still closed: nothing opened while a link might have been left.
    expect(await t.auth.accounts.status(t.userId)).toMatchObject({ disabled: true });
  });
});

describe('a disabled account in every flow', () => {
  it('login answers like a wrong password, counted the same', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    const right = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    const wrong = await t.auth.login({ email: EMAIL, password: 'not the password', meta: meta() });

    expect(right).toEqual({ ok: false, code: 'invalid_credentials', reason: 'disabled_account' });
    expect(!wrong.ok && wrong.code).toBe('invalid_credentials');

    expect(t.audit.events.filter((e) => e.type === 'login.failure').at(-2)).toMatchObject({
      userId: t.userId,
      reason: 'disabled_account',
    });
  });

  it('with revealDisabled, answers account_disabled only after the correct password', async () => {
    const t = await signedIn({ accounts: { revealDisabled: true } });

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    const right = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    const wrong = await t.auth.login({ email: EMAIL, password: 'not the password', meta: meta() });

    expect(!right.ok && right.code).toBe('account_disabled');
    expect(!wrong.ok && wrong.code).toBe('invalid_credentials');
  });

  it('with revealDisabled, a plugin check before its own challenge still refuses the account', async () => {
    const t = await signedIn({ accounts: { revealDisabled: true } });
    const user = (await t.stores.users.findById(t.userId)) as AuthUser;

    await stateOnly(t);

    // Only a password login leaves the state to the issue after its factors.
    expect(
      await t.auth.context.refuseBeforeChallenge(user, { via: 'sso', meta: meta() }),
    ).toMatchObject({ code: 'invalid_credentials', reason: 'disabled_account' });
  });

  it('a reset request sends nothing and answers like any other', async () => {
    const t = await signedIn();

    await t.auth.accounts.disable({ userId: t.userId, reason: 'banned' });

    const sent = t.mailer.sent.length;
    const result = await t.auth.requestPasswordReset({ email: EMAIL, meta: meta() });

    await settled();

    expect(result).toEqual({ ok: true, value: undefined });
    expect(t.mailer.sent).toHaveLength(sent);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'password.reset_request_ignored',
      reason: 'disabled_account',
    });
  });

  it('a link or code that outlived a failed void is refused', async () => {
    const t = await signedIn({ passwordReset: { kind: 'code' } });

    await t.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
    await settled();

    const code = t.mailer.last('password-reset-code')?.code ?? '';

    await stateOnly(t);

    const checked = await t.auth.verifyPasswordResetCode({ email: EMAIL, code, meta: meta() });

    expect(checked).toMatchObject({ ok: false, code: 'invalid_token' });
  });

  it('a reset link checked or applied after the state is written is refused', async () => {
    const t = await signedIn();

    await t.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
    await settled();

    const link = tokenOf(t.mailer.last('password-reset')?.url);

    await stateOnly(t);

    expect(await t.auth.inspectPasswordReset({ token: link, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(
      await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'reset_disabled_account' });
  });

  it('session validation ends a session a failed revocation left behind', async () => {
    const t = await signedIn();

    await stateOnly(t);

    expect(await t.auth.validateRequest({ token: t.token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });

    expect(await t.stores.sessions.listByUser(t.userId)).toHaveLength(0);
  });

  it('email verification, an email change and reauthentication refuse it', async () => {
    const t = await signedIn();
    const session = t.session as StoredSession<Record<string, never>>;

    await t.auth.requestEmailVerification({ session, meta: meta() });
    await settled();

    const link = tokenOf(t.mailer.last('verify-email')?.url);

    await stateOnly(t);

    expect(
      await t.auth.verifyEmailLink({ token: link, session: null, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(await t.auth.requestEmailVerification({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
    });

    expect(
      await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'session_expired' });

    expect(
      await t.auth.requestEmailChange({ session, newEmail: 'grace@example.com', meta: meta() }),
    ).toMatchObject({ ok: false, code: 'session_expired', reason: 'disabled_account' });
  });

  it('no session is issued for it by any path, and a re-issue answers session_expired', async () => {
    const t = await signedIn();
    const user = (await t.stores.users.findById(t.userId)) as AuthUser;

    await stateOnly(t);

    expect(await t.auth.context.issueSession(user, { via: 'sso', meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'disabled_account',
    });

    expect(
      await t.auth.context.issueSession(user, {
        via: 'sso-refresh',
        meta: meta(),
        inherit: t.session as never,
      }),
    ).toMatchObject({ ok: false, code: 'session_expired' });
  });
});

const ALL_METHODS = ['findDisabled', 'disableAccount', 'enableAccount'];

/** Takes methods off a store, as a store written before the disabled state would be. */
function withoutMethods(store: object, names: readonly string[]) {
  for (const name of names) Reflect.set(store, name, undefined);
}

describe('startup checks', () => {
  const base = () => ({
    allowTestHelpers: true,
    stores: memoryStores(),
    password: { hasher: plainHasher(), breachCheck: false as const },
    secret: SECRET,
    mailer: recordingMailer(),
    urls: { verifyEmail: () => '', resetPassword: () => '', confirmEmailChange: () => '' },
  });

  it('refuses a user store with only some of the disabled state methods', () => {
    const config = base();

    withoutMethods(config.stores.users, ['enableAccount']);

    expect(() => createAuth(config)).toThrow(
      /all of findDisabled, disableAccount and enableAccount/u,
    );
  });

  it('refuses revealDisabled without the disabled state, and one that is not a boolean', () => {
    const config = base();

    expect(() => createAuth({ ...config, accounts: { revealDisabled: 'yes' as never } })).toThrow(
      /accounts\.revealDisabled/u,
    );

    withoutMethods(config.stores.users, ALL_METHODS);

    expect(() => createAuth({ ...config, accounts: { revealDisabled: true } })).toThrow(
      /revealDisabled needs a user store/u,
    );
  });

  it('accounts calls throw without the disabled state, and nothing else reads it', async () => {
    const config = base();

    withoutMethods(config.stores.users, ALL_METHODS);

    const auth = createAuth(config);

    await expect(auth.accounts.disable({ userId: 'u', reason: 'banned' })).rejects.toThrow(
      AuthConfigError,
    );

    await expect(auth.accounts.enable({ userId: 'u' })).rejects.toThrow(AuthConfigError);
    await expect(auth.accounts.status('u')).rejects.toThrow(AuthConfigError);

    const registered = await auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(registered.ok).toBe(true);

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login.ok).toBe(true);
  });
});
