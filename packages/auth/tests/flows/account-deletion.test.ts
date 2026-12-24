// auth.accounts.delete, requestDeletion, the cancel link and the deletion
// job: what each erases, answers and audits, the order of the steps and a
// repeat after a failed one, the grace period, and the config checks.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AccountStepError, AuthConfigError, type AccountDeletionJob } from '../../src';
import { DISABLED_REASON } from '../../src/core/hooks';
import { KEYED_HASH_PURPOSE, TOKEN_PURPOSE } from '../../src/crypto/purposes';
import type { Logger } from '../../src/ports/logger';
import { cancelToken, graceApp, graceConfig } from './deletion-setup';
import { changed } from './email-change-support';
import { meta, PASSWORD, settled, setup } from './setup';

const ACTOR = 'support-7';

describe('accounts.delete', () => {
  it('erases the sessions, every token and the user row, and frees the address', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser();
    const userId = session.userId;

    await t.auth.requestPasswordReset({ email: 'ada@example.com', meta: meta() });
    await t.auth.flush();

    expect(await t.auth.accounts.delete({ userId, actor: ACTOR, meta: meta() })).toEqual({
      result: 'deleted',
    });

    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.users.findById(userId)).toBeNull();
    expect(await t.stores.tokens.findByUser(TOKEN_PURPOSE.passwordReset, userId)).toBeNull();
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
    expect(await t.stores.sessions.getEpoch(userId)).toBeGreaterThan(0);

    const again = await t.auth.register({
      email: 'ada@example.com',
      password: PASSWORD,
      meta: meta(),
    });

    expect(again.ok).toBe(true);

    expect((await t.stores.users.findCredentialByEmail('ada@example.com' as never))?.id).not.toBe(
      userId,
    );
  });

  it('writes the start and the end, with the actor and a keyed pseudonym', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const userId = session.userId;

    await t.auth.accounts.delete({ userId, actor: ACTOR, meta: meta() });

    expect(t.audit.events.find((e) => e.type === 'account.deletion_started')).toMatchObject({
      userId,
      data: { actor: ACTOR },
    });

    const deleted = t.audit.events.find((e) => e.type === 'account.deleted');

    expect(deleted).toMatchObject({ userId, data: { actor: ACTOR } });
    expect(deleted?.data?.['pseudonym']).toBe(t.auth.accounts.auditPseudonym(userId));
    expect(deleted?.data?.['pseudonym']).toMatch(/^[0-9a-f]{64}$/u);
    expect(deleted?.data?.['pseudonym']).not.toContain(userId);

    expect(t.audit.events.find((e) => e.type === 'sessions.revoked')).toMatchObject({
      userId,
      reason: 'account-deleted',
    });
  });

  it('answers missing for an unknown user and for a repeat, and writes nothing', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    expect(await t.auth.accounts.delete({ userId: 'nobody', actor: ACTOR })).toEqual({
      result: 'missing',
    });

    await t.auth.accounts.delete({ userId: session.userId, actor: ACTOR });

    const rows = t.audit.events.length;

    expect(await t.auth.accounts.delete({ userId: session.userId, actor: ACTOR })).toEqual({
      result: 'missing',
    });

    expect(t.audit.events.length).toBe(rows);
  });

  it('erases an account that support disabled, keeping nothing of it', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.accounts.disable({ userId: session.userId, reason: 'banned' });

    expect(await t.auth.accounts.delete({ userId: session.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.stores.users.findById(session.userId)).toBeNull();
  });

  it('keeps a tombstone with a keyed hash in place of the address when asked', async () => {
    const t = setup({ accounts: { deletion: { tombstone: true } } });
    const { session } = await t.signedInUser();
    const deleteUser = vi.spyOn(t.stores.users, 'deleteUser');

    t.clock.advance(12_345);
    await t.auth.accounts.delete({ userId: session.userId, actor: ACTOR });

    // Stamped with the auth clock, never the store's own.
    expect(deleteUser.mock.calls[0]?.[1]?.tombstone?.deletedAt).toBe(t.clock.now());

    const tombstone = deleteUser.mock.calls[0]?.[1]?.tombstone?.email ?? '';

    expect(tombstone).toMatch(/^[0-9a-f]{64}$/u);
    expect(tombstone).not.toContain('ada');

    expect(tombstone).toBe(
      t.auth.context.keyedHash(
        KEYED_HASH_PURPOSE.accountTombstone,
        `${session.userId}\nada@example.com`,
      ),
    );

    expect(await t.stores.users.findById(session.userId)).toBeNull();

    // The address is free, and deleting its next account keeps a second, distinct tombstone.
    expect(
      (await t.auth.register({ email: 'ada@example.com', password: PASSWORD, meta: meta() })).ok,
    ).toBe(true);

    const next = await t.stores.users.findCredentialByEmail('ada@example.com' as never);

    await t.auth.accounts.delete({ userId: next?.id ?? '', actor: ACTOR });

    expect(deleteUser.mock.calls[1]?.[1]?.tombstone?.email).toMatch(/^[0-9a-f]{64}$/u);
    expect(deleteUser.mock.calls[1]?.[1]?.tombstone?.email).not.toBe(tombstone);
  });

  it('refuses malformed input as a config error', async () => {
    const t = setup();

    await expect(t.auth.accounts.delete({ userId: '', actor: ACTOR })).rejects.toThrow(
      AuthConfigError,
    );

    await expect(
      t.auth.accounts.delete({ userId: 'u', actor: undefined as unknown as string }),
    ).rejects.toThrow(AuthConfigError);

    await expect(
      t.auth.accounts.delete({
        userId: 'u',
        actor: ACTOR,
        scopes: { org_1: { action: 'nothing' } as never },
      }),
    ).rejects.toThrow(AuthConfigError);
  });

  it('needs a user store that can delete', async () => {
    const t = setup();

    (t.stores.users as { deleteUser?: unknown }).deleteUser = undefined;

    await expect(t.auth.accounts.delete({ userId: 'u', actor: ACTOR })).rejects.toThrow(
      /deleteUser/u,
    );
  });

  it('a store that says it cannot delete the way asked refuses before anything is written', async () => {
    for (const tombstone of [false, true]) {
      const jobs: AccountDeletionJob[] = [];
      const config = graceConfig(jobs);

      const t = setup({
        ...config,
        accounts: { deletion: { ...config.accounts.deletion, tombstone } },
      });

      const { token, session } = await t.signedInUser();
      const asked: boolean[] = [];

      Object.assign(t.stores.users, {
        deleteUserProblem: (options: { readonly tombstone: boolean }) => {
          asked.push(options.tombstone);

          return 'no deletedAt column';
        },
      });

      await expect(
        t.auth.accounts.delete({ userId: session.userId, actor: ACTOR }),
      ).rejects.toThrow(/accounts\.delete: no deletedAt column/u);

      await expect(t.auth.accounts.requestDeletion({ session, meta: meta() })).rejects.toThrow(
        AuthConfigError,
      );

      await expect(
        t.auth.jobs.processAccountDeletion({
          userId: session.userId,
          deleteAt: 0,
          requestId: 'none',
        }),
      ).rejects.toThrow(AuthConfigError);

      expect(asked).toEqual([tombstone, tombstone, tombstone]);
      expect(await t.sessionOf(token)).not.toBeNull();
      expect(await t.auth.accounts.status(session.userId)).toEqual({ disabled: false });
      expect(jobs).toEqual([]);
      expect(t.audit.types()).not.toContain('account.deletion_started');
    }
  });
});

describe('accounts.delete: the order of the steps and a repeat', () => {
  it('a failed hook keeps the user row, with no session left; a repeat finishes', async () => {
    let fail = true;

    const t = setup({
      hooks: {
        onAccountDeleted: () => {
          if (fail) throw new Error('app store down');
        },
      },
    });

    const { token, session } = await t.signedInUser();
    const userId = session.userId;

    const failed = await t.auth.accounts
      .delete({ userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect(failed).toBeInstanceOf(AccountStepError);
    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);

    // Credentials first, the row last: the account is there, closed, with
    // no session and no way to sign in.
    expect(await t.stores.users.findById(userId)).not.toBeNull();
    expect(await t.sessionOf(token)).toBeNull();
    expect((await t.auth.accounts.status(userId)).disabled).toBe(true);

    expect(
      (await t.auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() })).ok,
    ).toBe(false);

    fail = false;

    expect(await t.auth.accounts.delete({ userId, actor: ACTOR })).toEqual({ result: 'deleted' });
    expect(await t.stores.users.findById(userId)).toBeNull();
  });

  it('a session store failure stops before the row, and the other steps still run', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const userId = session.userId;
    const revokeAll = t.stores.sessions.listByUser.bind(t.stores.sessions);

    await t.auth.requestPasswordReset({ email: 'ada@example.com', meta: meta() });
    await t.auth.flush();

    t.stores.sessions.listByUser = async () => {
      throw new Error('session store down');
    };

    const failed = await t.auth.accounts
      .delete({ userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['sessions']);
    expect(await t.stores.users.findById(userId)).not.toBeNull();
    // The tokens step ran after the failure.
    expect(await t.stores.tokens.findByUser(TOKEN_PURPOSE.passwordReset, userId)).toBeNull();

    t.stores.sessions.listByUser = revokeAll;

    expect(await t.auth.accounts.delete({ userId, actor: ACTOR })).toEqual({ result: 'deleted' });
  });

  it('a failed row delete throws step user; a repeat deletes it', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const userId = session.userId;
    const deleteUser = t.stores.users.deleteUser.bind(t.stores.users);

    t.stores.users.deleteUser = async () => {
      throw new Error('users down');
    };

    const failed = await t.auth.accounts
      .delete({ userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).step).toBe('user');
    expect(t.audit.types()).not.toContain('account.deleted');

    t.stores.users.deleteUser = deleteUser;

    expect(await t.auth.accounts.delete({ userId, actor: ACTOR })).toEqual({ result: 'deleted' });
    expect(t.audit.types()).toContain('account.deleted');
  });

  it('a failed state write writes nothing else', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser();

    t.stores.users.transitionDisabled = async () => {
      throw new Error('users down');
    };

    const failed = await t.auth.accounts
      .delete({ userId: session.userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).step).toBe('state');
    expect(await t.sessionOf(token)).not.toBeNull();
    expect(t.audit.types()).not.toContain('account.deletion_started');
  });
});

describe('accounts.requestDeletion without a grace period', () => {
  it('a failed step names the erasure id; a retry job carrying it finishes the erasure', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const userId = session.userId;
    const deleteUser = t.stores.users.deleteUser.bind(t.stores.users);

    t.stores.users.deleteUser = async () => {
      throw new Error('users down');
    };

    const failed = await t.auth.accounts
      .requestDeletion({ session, meta: meta() })
      .catch((error: unknown) => error);

    const requestId = (failed as AccountStepError).requestId as string;

    expect((failed as AccountStepError).step).toBe('user');
    expect(requestId).toMatch(/^[\w-]{22}$/u);
    expect(requestId).toBe((await t.stores.users.findDisabled(userId))?.ref);

    t.stores.users.deleteUser = deleteUser;

    const retry = { userId, deleteAt: t.clock.now(), requestId };

    expect(
      await t.auth.jobs.processAccountDeletion({ ...retry, requestId: `${requestId}x` }),
    ).toEqual({ result: 'not_pending' });

    expect(await t.auth.jobs.processAccountDeletion(retry)).toEqual({ result: 'deleted' });
  });

  it('erases the account of a fresh session at once', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser();

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toEqual({
      ok: true,
      value: { deleteAt: null },
    });

    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.users.findById(session.userId)).toBeNull();

    expect(t.audit.events.find((e) => e.type === 'account.deleted')).toMatchObject({
      data: { actor: 'self' },
    });
  });

  it('refuses a session older than the fresh-auth window, and writes nothing', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    t.clock.advance(11 * 60_000);

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'fresh_auth_required',
    });

    expect(await t.stores.users.findById(session.userId)).not.toBeNull();
    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);

    expect(t.audit.events.find((e) => e.type === 'account.deletion_refused')).toMatchObject({
      reason: 'stale_authentication',
    });
  });

  it('refuses a session that is no longer live', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.sessions.revokeAll({ session, meta: meta() });

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
    });

    expect(await t.stores.users.findById(session.userId)).not.toBeNull();
  });

  it('asks the beforeSensitiveAction hooks with action account_delete', async () => {
    const seen: string[] = [];

    const t = setup({
      hooks: {
        beforeSensitiveAction: ({ action, secondFactor }) => {
          seen.push(action);

          return secondFactor === '123456'
            ? undefined
            : { refuse: true as const, code: 'second_factor_required' as const, reason: 'no_code' };
        },
      },
    });

    const { session } = await t.signedInUser();

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'second_factor_required',
    });

    expect(await t.stores.users.findById(session.userId)).not.toBeNull();

    expect(
      (await t.auth.accounts.requestDeletion({ session, secondFactor: '123456', meta: meta() })).ok,
    ).toBe(true);

    expect(seen).toEqual(['account_delete', 'account_delete']);
  });

  it('answers a deletion for a session whose user is gone, deleting nothing', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    vi.spyOn(t.stores.users, 'findById').mockResolvedValue(null);

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toEqual({
      ok: true,
      value: { deleteAt: null },
    });

    expect(t.audit.types()).not.toContain('account.deletion_started');
  });
});

describe('accounts.requestDeletion with a grace period', () => {
  it('closes the account, mails the cancel link and schedules the job', async () => {
    const t = graceApp();
    const { token, session } = await t.signedInUser();
    const userId = session.userId;
    const now = t.clock.now();

    const requested = await t.auth.accounts.requestDeletion({ session, meta: meta() });
    const deleteAt = now + 7 * 86_400_000;

    expect(requested).toEqual({ ok: true, value: { deleteAt } });
    expect(t.jobs).toEqual([{ userId, deleteAt, requestId: expect.any(String) as string }]);
    expect((await t.stores.users.findDisabled(userId))?.ref).toBe(t.jobs[0]?.requestId);

    await t.auth.flush();

    const mail = t.mailer.last('account-deletion-requested');

    expect(mail).toMatchObject({ to: 'ada@example.com', userId, deleteAt: new Date(deleteAt) });
    expect(cancelToken(t)).toMatch(/^[0-9a-f]{64}$/u);

    // Closed: no session, no sign-in, the row still there.
    expect(await t.sessionOf(token)).toBeNull();
    expect((await t.auth.accounts.status(userId)).disabled).toBe(true);
    expect(await t.stores.users.findById(userId)).not.toBeNull();

    expect(
      (await t.auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() })).ok,
    ).toBe(false);

    expect(t.audit.events.find((e) => e.type === 'account.deletion_requested')).toMatchObject({
      userId,
      data: { deleteAt: String(deleteAt) },
    });
  });

  it('stores only a hash of the cancel link, expiring with the period', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });
    await t.auth.flush();

    const stored = await t.stores.tokens.findByUser(
      TOKEN_PURPOSE.accountDeletionCancel,
      session.userId,
    );

    expect(stored?.hash).toMatch(/^[0-9a-f]{64}$/u);
    expect(stored?.hash).not.toBe(cancelToken(t));
    expect(stored?.expiresAt).toBe(t.clock.now() + 7 * 86_400_000);
  });

  it('the job runs only after the period, and erases the account then', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });

    const [job] = t.jobs;

    if (!job) throw new Error('no job');

    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({
      result: 'not_due',
      deleteAt: job.deleteAt,
    });

    expect(await t.stores.users.findById(session.userId)).not.toBeNull();

    t.clock.advance(7 * 86_400_000);

    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'deleted' });
    expect(await t.stores.users.findById(session.userId)).toBeNull();
    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'not_pending' });
  });

  it('the cancel link opens the account again, once; the job then does nothing', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });
    await t.auth.flush();

    const token = cancelToken(t);

    expect(await t.auth.accounts.inspectDeletionCancel({ token, meta: meta() })).toEqual({
      ok: true,
      value: { deleteAt: t.jobs[0]?.deleteAt },
    });

    expect(await t.auth.accounts.cancelDeletion({ token, meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });

    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);

    expect(
      (await t.auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() })).ok,
    ).toBe(true);

    expect(t.audit.types()).toContain('account.deletion_cancelled');

    t.clock.advance(7 * 86_400_000);

    expect(await t.auth.jobs.processAccountDeletion(t.jobs[0] as AccountDeletionJob)).toEqual({
      result: 'not_pending',
    });

    expect(await t.stores.users.findById(session.userId)).not.toBeNull();
  });

  it('support enabling the account voids the link and cancels the deletion', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });
    await t.auth.flush();
    await t.auth.accounts.enable({ userId: session.userId, actor: ACTOR });

    expect(
      await t.auth.accounts.cancelDeletion({ token: cancelToken(t), meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    t.clock.advance(7 * 86_400_000);

    expect(await t.auth.jobs.processAccountDeletion(t.jobs[0] as AccountDeletionJob)).toEqual({
      result: 'not_pending',
    });
  });

  it('support disabling the account voids the link: the owner cannot reopen it', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });
    await t.auth.flush();
    await t.auth.accounts.disable({ userId: session.userId, reason: 'fraud_hold', actor: ACTOR });

    expect(
      await t.auth.accounts.cancelDeletion({ token: cancelToken(t), meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'cancel_link_unknown' });

    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(true);
  });

  it('refuses the request before anything is written when scheduling fails', async () => {
    const t = graceApp({
      accounts: {
        deletion: {
          gracePeriod: '7d',
          schedule: async () => {
            throw new Error('queue down');
          },
        },
      },
    });

    const { token, session } = await t.signedInUser();

    await expect(t.auth.accounts.requestDeletion({ session, meta: meta() })).rejects.toThrow(
      'queue down',
    );

    expect(await t.sessionOf(token)).not.toBeNull();
    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);
  });

  it('a cancel URL builder that throws fails the request without quoting the token', async () => {
    const t = graceApp({
      urls: {
        resetPassword: (token) => `https://app.example/reset#${token}`,
        verifyEmail: (token) => `https://app.example/verify#${token}`,
        confirmEmailChange: (token) => `https://app.example/email/confirm#${token}`,
        revertEmailChange: (token) => `https://app.example/email/revert#${token}`,
        cancelAccountDeletion: (token) => {
          throw new Error(`cannot build ${token}`);
        },
      },
    });

    const { session } = await t.signedInUser();

    const thrown = await t.auth.accounts
      .requestDeletion({ session, meta: meta() })
      .catch((error: unknown) => error as Error);

    expect((thrown as Error).message).toBe(
      'urls.cancelAccountDeletion threw; the deletion was not requested',
    );

    expect((thrown as Error).cause).toBeUndefined();
    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);
  });
});

describe('the deletion config', () => {
  const grace =
    (deletion: object, urls: object = {}) =>
    () =>
      setup({
        accounts: { deletion },
        urls: {
          resetPassword: (token: string) => `https://app.example/reset#${token}`,
          ...urls,
        },
      } as never);

  it('needs schedule and the cancel URL with a grace period', () => {
    expect(grace({ gracePeriod: '7d' }, { cancelAccountDeletion: () => '' })).toThrow(
      'accounts.deletion.schedule is required with a gracePeriod',
    );

    expect(grace({ gracePeriod: '7d', schedule: async () => undefined })).toThrow(
      'urls.cancelAccountDeletion is required with a gracePeriod',
    );
  });

  it('refuses a grace period under an hour, and options of the wrong type', () => {
    const ok = { schedule: async () => undefined };
    const url = { cancelAccountDeletion: () => '' };

    expect(grace({ ...ok, gracePeriod: '59m' }, url)).toThrow(
      'accounts.deletion.gracePeriod must be at least 1 hour',
    );

    expect(grace({ ...ok, gracePeriod: 'soon' }, url)).toThrow(AuthConfigError);
    expect(grace({ tombstone: 'yes' })).toThrow(AuthConfigError);
    expect(grace({ schedule: 'queue' })).toThrow(AuthConfigError);
    expect(grace({}, { cancelAccountDeletion: 'url' })).toThrow(AuthConfigError);
    expect(grace({ ...ok, gracePeriod: '1h' }, url)).not.toThrow();
  });
});

describe('accounts.delete and what an email change or a resend leaves', () => {
  it('deletes a revert link and the hold on the old address', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const userId = session.userId;
    const after = await changed(t, session, 'ada@new.example');

    expect(after.revert).not.toBe('');
    expect(await t.auth.isAddressHeld('ada@example.com')).toBe(true);

    await t.auth.accounts.delete({ userId, actor: ACTOR });

    expect(await t.stores.tokens.findByUser(TOKEN_PURPOSE.emailRevert, userId)).toBeNull();
    expect(await t.stores.tokens.findByUser(TOKEN_PURPOSE.emailReserved, userId)).toBeNull();
    expect(await t.auth.isAddressHeld('ada@example.com')).toBe(false);

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(
      (await t.auth.register({ email: 'ada@example.com', password: PASSWORD, meta: meta() })).ok,
    ).toBe(true);
  });

  it('a resend asked for without a session mails nothing to an account pending deletion', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    const verifyMails = () => t.mailer.sent.filter((mail) => mail.type === 'verify-email').length;

    expect((await t.auth.accounts.requestDeletion({ session, meta: meta() })).ok).toBe(true);
    await settled();

    const before = verifyMails();

    await t.auth.resendEmailVerification({ email: 'ada@example.com', meta: meta() });
    await settled();

    expect(verifyMails()).toBe(before);

    expect(
      t.audit.events.find((e) => e.type === 'email.verification_request_ignored'),
    ).toMatchObject({ userId: session.userId, reason: DISABLED_REASON });
  });
});

describe('accounts.delete with a logger that fails', () => {
  const unhandled = vi.fn();

  afterEach(() => {
    process.off('unhandledRejection', unhandled);
    unhandled.mockClear();
  });

  const failures: [string, () => void][] = [
    [
      'throws',
      () => {
        throw new Error('logger down');
      },
    ],
    ['rejects', (() => Promise.reject(new Error('logger down'))) as () => void],
  ];

  /** A logger that keeps the messages it was told, then fails. */
  function failingLogger(fail: () => void) {
    const lines: string[] = [];

    const log: Logger['error'] = (message) => {
      lines.push(message);

      return fail();
    };

    return { logger: { warn: log, error: log }, lines };
  }

  it.each(failures)(
    'a failed step still throws AccountStepError and a repeat finishes (the logger %s)',
    async (_how, fail) => {
      process.on('unhandledRejection', unhandled);

      const { logger, lines } = failingLogger(fail);
      let down = true;

      const t = setup({
        logger,
        audit: {
          emit: async () => {
            if (down) throw new Error('audit down');
          },
        },
        hooks: {
          onAccountDeleted: () => {
            if (down) throw new Error('app store down');
          },
        },
      });

      const { session } = await t.signedInUser();
      const userId = session.userId;

      const failed = await t.auth.accounts
        .delete({ userId, actor: ACTOR })
        .catch((error: unknown) => error);

      await settled();
      expect(unhandled).not.toHaveBeenCalled();
      expect(failed).toBeInstanceOf(AccountStepError);
      expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);
      expect(lines).toContain('An account step failed; call again to finish');
      expect(lines).toContain('Audit sink failed');

      down = false;

      expect(await t.auth.accounts.delete({ userId, actor: ACTOR })).toEqual({
        result: 'deleted',
      });
    },
  );

  it.each(failures)(
    'a cancel URL builder that throws fails the request without the token (the logger %s)',
    async (_how, fail) => {
      process.on('unhandledRejection', unhandled);

      const { logger } = failingLogger(fail);

      const t = graceApp({
        logger,
        urls: {
          resetPassword: (token) => `https://app.example/reset#${token}`,
          verifyEmail: (token) => `https://app.example/verify#${token}`,
          confirmEmailChange: (token) => `https://app.example/email/confirm#${token}`,
          revertEmailChange: (token) => `https://app.example/email/revert#${token}`,
          cancelAccountDeletion: (token) => {
            throw new Error(`cannot build ${token}`);
          },
        },
      });

      const { session } = await t.signedInUser();

      const thrown = await t.auth.accounts
        .requestDeletion({ session, meta: meta() })
        .catch((error: unknown) => error as Error);

      await settled();
      expect(unhandled).not.toHaveBeenCalled();

      expect((thrown as Error).message).toBe(
        'urls.cancelAccountDeletion threw; the deletion was not requested',
      );
    },
  );
});
