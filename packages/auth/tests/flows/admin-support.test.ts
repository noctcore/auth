/**
 * The support tools (`auth.admin`): listing and ending another user's
 * sessions, and sending a reset on their behalf. What each call answers,
 * what it ends, the audit rows it writes with the actor, and the input it
 * refuses. The attacks on them are A215 to A218.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

import { requestCode } from './email-change-support';
import { meta, NEW_PASSWORD, PASSWORD, settled, setup } from './setup';
import { AuthConfigError, definePlugin, refuse, type PasswordResetJob } from '../../src';
import { sha256Hex } from '../../src/crypto/hash';
import { counterKeys } from '../../src/throttle/counter-keys';
import { SUPPORT_MAIL_TIMEOUT_MS } from '../../src/flows/password-reset-request';
import { recordingLogger } from '../api-keys/setup';
import { invitationApp, SCOPE } from '../invitations/setup';
import { twoFactorApp } from '../two-factor/setup';

const ACTOR = 'support-7';
const OTHER = 'grace@example.com';
const NEW = 'ada@new.example';

const tokenOf = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

/** An app with a hook that records every `onSessionsRevoked` call. */
function app(overrides: Parameters<typeof setup>[0] = {}) {
  const revoked: Array<{ userId: string; sessionHandles: readonly string[]; reason: string }> = [];

  const t = setup({
    ...overrides,
    hooks: {
      onSessionsRevoked: ({ userId, sessionHandles, reason }) =>
        void revoked.push({ userId, sessionHandles, reason }),
      ...overrides.hooks,
    },
  });

  /** A second sign-in of the same user, from another device. */
  async function secondDevice(email = 'ada@example.com') {
    const login = await t.auth.login({ email, password: PASSWORD, meta: meta('198.51.100.9') });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    return login.value.session;
  }

  return { ...t, revoked, secondDevice };
}

describe('admin.sessions.list', () => {
  it("lists the user's live sessions by handle, newest activity first, with current false", async () => {
    const t = app();
    const first = await t.signedInUser();

    t.clock.advance(5_000);

    const second = await t.secondDevice();

    await t.signedInUser(OTHER);

    const list = await t.auth.admin.sessions.list({
      userId: first.session.userId,
      actor: ACTOR,
      meta: meta(),
    });

    expect(list.map((s) => s.handle)).toEqual([
      t.auth.sessions.handle(second.session.id),
      t.auth.sessions.handle(first.session.id),
    ]);

    expect(list.every((s) => s.current === false)).toBe(true);

    expect(list[0]).toEqual({
      handle: t.auth.sessions.handle(second.session.id),
      current: false,
      createdAt: second.session.createdAt,
      lastActiveAt: second.session.lastActiveAt,
      expiresAt: second.session.expiresAt,
      ip: '198.51.100.9',
      userAgent: 'vitest',
    });
  });

  it('writes admin.sessions_listed with the actor and the count', async () => {
    const t = app();
    const { session } = await t.signedInUser();

    await t.auth.admin.sessions.list({ userId: session.userId, actor: ACTOR, meta: meta() });

    expect(t.audit.events.at(-1)).toEqual({
      type: 'admin.sessions_listed',
      userId: session.userId,
      data: { actor: ACTOR, count: 1 },
      meta: meta(),
    });
  });

  it('answers an empty list for a user with no session, or no such user', async () => {
    const t = app();

    expect(await t.auth.admin.sessions.list({ userId: 'nobody', actor: ACTOR })).toEqual([]);
  });
});

describe('admin.sessions.revoke', () => {
  it('ends the one session the handle names and tells the hooks, reason admin', async () => {
    const t = app();
    const first = await t.signedInUser();
    const second = await t.secondDevice();
    const handle = t.auth.sessions.handle(second.session.id);
    const userId = first.session.userId;

    expect(
      await t.auth.admin.sessions.revoke({ userId, handle, actor: ACTOR, meta: meta() }),
    ).toEqual({ revoked: true });

    expect(await t.sessionOf(second.token)).toBeNull();
    expect(await t.sessionOf(first.token)).not.toBeNull();
    expect(t.revoked).toEqual([{ userId, sessionHandles: [handle], reason: 'admin' }]);

    expect(t.audit.events.filter((e) => e.type === 'session.revoked')).toEqual([
      { type: 'session.revoked', userId, reason: 'admin', data: { actor: ACTOR }, meta: meta() },
    ]);
  });

  it("answers revoked false, and writes nothing, for another user's handle, garbage or a spent one", async () => {
    const t = app();
    const ada = await t.signedInUser();
    const grace = await t.signedInUser(OTHER);
    const userId = ada.session.userId;
    const theirs = t.auth.sessions.handle(grace.session.id);
    const rows = t.audit.events.length;

    for (const handle of [theirs, 'not-a-handle', ada.session.id])
      expect(await t.auth.admin.sessions.revoke({ userId, handle, actor: ACTOR })).toEqual({
        revoked: false,
      });

    expect(await t.sessionOf(grace.token)).not.toBeNull();
    expect(await t.sessionOf(ada.token)).not.toBeNull();

    const mine = t.auth.sessions.handle(ada.session.id);

    await t.auth.admin.sessions.revoke({ userId, handle: mine, actor: ACTOR });

    expect(await t.auth.admin.sessions.revoke({ userId, handle: mine, actor: ACTOR })).toEqual({
      revoked: false,
    });

    expect(t.audit.events.slice(rows).map((e) => e.type)).toEqual(['session.revoked']);
    expect(t.revoked).toHaveLength(1);
  });
});

describe('admin.sessions.revokeAll', () => {
  it('ends every session, writes sessions.revoked with the actor and tells the hooks', async () => {
    const t = app();
    const first = await t.signedInUser();
    const second = await t.secondDevice();
    const grace = await t.signedInUser(OTHER);
    const userId = first.session.userId;

    expect(await t.auth.admin.sessions.revokeAll({ userId, actor: ACTOR, meta: meta() })).toEqual({
      revoked: 2,
    });

    expect(await t.sessionOf(first.token)).toBeNull();
    expect(await t.sessionOf(second.token)).toBeNull();
    expect(await t.sessionOf(grace.token)).not.toBeNull();

    expect(t.revoked).toEqual([
      {
        userId,
        sessionHandles: expect.arrayContaining([
          t.auth.sessions.handle(first.session.id),
          t.auth.sessions.handle(second.session.id),
        ]) as never,
        reason: 'admin',
      },
    ]);

    expect(t.audit.events.at(-1)).toEqual({
      type: 'sessions.revoked',
      userId,
      reason: 'admin',
      data: { actor: ACTOR },
      meta: meta(),
    });

    // The user signs in again as usual.
    expect(await t.secondDevice()).toBeTruthy();
  });

  it('voids a pending email change, as signing out everywhere does', async () => {
    const t = app();
    const { session } = await t.signedInUser();

    await requestCode(t, session, NEW);
    await t.auth.admin.sessions.revokeAll({ userId: session.userId, actor: ACTOR });

    expect(await t.stores.tokens.findByUser('email-change', session.userId)).toBeNull();
  });

  it('voids the email change and throws, with no row, when the session store fails', async () => {
    const t = app();
    const { session } = await t.signedInUser();

    await requestCode(t, session, NEW);
    t.stores.sessions.bumpEpoch = () => Promise.reject(new Error('store down'));

    const rows = t.audit.events.length;

    await expect(
      t.auth.admin.sessions.revokeAll({ userId: session.userId, actor: ACTOR }),
    ).rejects.toThrow('store down');

    expect(await t.stores.tokens.findByUser('email-change', session.userId)).toBeNull();
    expect(t.audit.events.slice(rows)).toEqual([]);
    expect(t.revoked).toEqual([]);
  });

  it('does not run secureAccount: support ending sessions is not the owner taking it back', async () => {
    const secured: string[] = [];
    const t = app({ hooks: { secureAccount: ({ reason }) => void secured.push(reason) } });
    const { session } = await t.signedInUser();

    await t.auth.admin.sessions.revokeAll({ userId: session.userId, actor: ACTOR });

    expect(secured).toEqual([]);
  });
});

describe('admin.sendPasswordReset', () => {
  it("mails the account's own address a normal reset link that applies like any other", async () => {
    const t = app();
    const { session, token } = await t.signedInUser();
    const userId = session.userId;

    expect(
      await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR, meta: meta('192.0.2.50') }),
    ).toEqual({ sent: true });

    await settled();

    const mail = t.mailer.last('password-reset');

    expect(mail).toMatchObject({ to: 'ada@example.com', userId });
    // The support request's IP is not the user's: the mail shows none.
    expect(mail && 'meta' in mail).toBe(false);

    const reset = await t.auth.resetPassword({
      token: tokenOf(mail?.url),
      password: NEW_PASSWORD,
      meta: meta(),
    });

    expect(reset.ok).toBe(true);
    // A reset ends every session, as any reset does.
    expect(await t.sessionOf(token)).toBeNull();
  });

  it('writes reset_requested and reset_issued with the user and the actor', async () => {
    const t = app();
    const { session } = await t.signedInUser();
    const userId = session.userId;
    const rows = t.audit.events.length;

    await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR, meta: meta('192.0.2.50') });

    expect(t.audit.events.slice(rows)).toEqual([
      {
        type: 'password.reset_requested',
        userId,
        data: { actor: ACTOR },
        meta: meta('192.0.2.50'),
      },
      {
        type: 'password.reset_issued',
        userId,
        data: { kind: 'link', actor: ACTOR },
        meta: meta('192.0.2.50'),
      },
    ]);
  });

  it('hands the mail over itself, so a full background queue does not drop it', async () => {
    const t = app({ background: { maxPending: 1 } });
    const { session } = await t.signedInUser();
    const handed: string[] = [];

    // The first mail hangs and holds the only background slot.
    t.mailer.send = (event) => {
      handed.push(event.type);

      return handed.length === 1 ? new Promise<void>(() => undefined) : Promise.resolve();
    };

    await t.signedInUser(OTHER);
    expect(handed).toEqual(['verify-email']);

    // A user's own reset now has its mail dropped by the cap...
    await t.auth.requestPasswordReset({ email: OTHER, meta: meta() });
    await settled();
    expect(handed).toEqual(['verify-email']);

    // ...while the support call waits for the send and reports it.
    expect(await t.auth.admin.sendPasswordReset({ userId: session.userId, actor: ACTOR })).toEqual({
      sent: true,
    });

    expect(handed).toEqual(['verify-email', 'password-reset']);
  });

  it('mails a code in code mode', async () => {
    const t = app({ passwordReset: { kind: 'code' } });
    const { session } = await t.signedInUser();

    expect(await t.auth.admin.sendPasswordReset({ userId: session.userId, actor: ACTOR })).toEqual({
      sent: true,
    });

    await settled();

    expect(t.mailer.last('password-reset-code')).toMatchObject({ to: 'ada@example.com' });
  });

  it('sends nothing, and says why, for no such user, a disabled account, a hook refusal or the mail limit', async () => {
    const t = app({
      hooks: {
        beforePasswordResetRequest: ({ user }) =>
          user.email === OTHER ? refuse('sso_only') : undefined,
      },
    });

    const ada = await t.signedInUser();
    const grace = await t.signedInUser(OTHER);
    const send = (userId: string) => t.auth.admin.sendPasswordReset({ userId, actor: ACTOR });

    expect(await send('nobody')).toEqual({ sent: false, reason: 'unknown_user' });
    expect(await send(grace.session.userId)).toEqual({ sent: false, reason: 'sso_only' });

    // Three resets an hour per account by default, counted with the user's own.
    for (let i = 0; i < 3; i++) expect(await send(ada.session.userId)).toEqual({ sent: true });

    expect(await send(ada.session.userId)).toEqual({ sent: false, reason: 'mail_limit' });

    await t.auth.accounts.disable({ userId: grace.session.userId, reason: 'banned' });

    expect(await send(grace.session.userId)).toEqual({
      sent: false,
      reason: 'disabled_account',
    });

    const ignored = t.audit.events.filter((e) => e.type === 'password.reset_request_ignored');

    expect(ignored.map((e) => [e.userId, e.reason, e.data])).toEqual([
      ['nobody', 'unknown_user', { actor: ACTOR }],
      [grace.session.userId, 'sso_only', { actor: ACTOR }],
      [ada.session.userId, 'mail_limit', { actor: ACTOR }],
      [grace.session.userId, 'disabled_account', { actor: ACTOR }],
    ]);
  });
});

describe('admin: what the plugins end on reason admin', () => {
  it('the two-factor plugin deletes the trusted devices, on revoke and on revokeAll', async () => {
    for (const all of [false, true]) {
      const t = twoFactorApp();
      const { userId } = await t.enrolled();
      const hash = sha256Hex('device');

      await t.store.addTrustedDevice(
        { userId, hash, epoch: 0, createdAt: t.clock.now(), expiresAt: t.clock.now() + 60_000 },
        5,
      );

      if (all) await t.auth.admin.sessions.revokeAll({ userId, actor: ACTOR });
      else {
        const [listed] = await t.auth.admin.sessions.list({ userId, actor: ACTOR });

        await t.auth.admin.sessions.revoke({ userId, handle: listed?.handle ?? '', actor: ACTOR });
      }

      expect(await t.store.findTrustedDevice(userId, hash)).toBeNull();
    }
  });

  it('the invitations plugin deletes the invitations the user sent, on revoke and on revokeAll', async () => {
    for (const all of [false, true]) {
      const t = invitationApp();
      const inviter = await t.user({ canInvite: true });
      const userId = inviter.userId;

      await t.invite(inviter, 'bob@example.com');

      if (all) await t.auth.admin.sessions.revokeAll({ userId, actor: ACTOR });
      else
        await t.auth.admin.sessions.revoke({
          userId,
          handle: t.auth.sessions.handle(inviter.session.id),
          actor: ACTOR,
        });

      expect(await t.store.listByScope(SCOPE, t.clock.now())).toEqual([]);
    }
  });
});

describe('a urls.resetPassword that throws', () => {
  it("is replaced by an error without the token on a user's own reset too", async () => {
    const tokens: string[] = [];
    const jobs: PasswordResetJob[] = [];

    const t = setup({
      passwordReset: { enqueue: async (job) => void jobs.push(job) },
      urls: {
        resetPassword: (token) => {
          tokens.push(token);

          throw new Error(`no link for ${token}`);
        },
        verifyEmail: (token) => `https://app.example/verify#${token}`,
      },
    });

    await t.signedInUser();
    await t.auth.requestPasswordReset({ email: 'ada@example.com', meta: meta() });

    const [job] = jobs;

    if (!job) throw new Error('no job');

    const error = await t.auth.jobs.processPasswordReset(job).then(
      () => null,
      (thrown: unknown) => thrown,
    );

    expect(error).toEqual(new Error('urls.resetPassword threw; no reset mail was sent'));
    expect(tokens).toHaveLength(1);
    expect(String((error as Error).stack)).not.toContain(tokens[0]);
  });
});

describe('admin: input and wiring', () => {
  it('refuses a missing or unwritable user id, actor or handle with AuthConfigError', async () => {
    const t = app();
    const { session, token } = await t.signedInUser();
    const userId = session.userId;

    const calls = [
      () => t.auth.admin.sessions.list({ userId, actor: '' }),
      () => t.auth.admin.sessions.list({ userId: '', actor: ACTOR }),
      () => t.auth.admin.sessions.list({ userId, actor: 'a\nb' }),
      () => t.auth.admin.sessions.list({ userId, actor: 'x'.repeat(256) }),
      () => t.auth.admin.sessions.list({ userId } as never),
      () => t.auth.admin.sessions.revoke({ userId, handle: 1, actor: ACTOR } as never),
      () => t.auth.admin.sessions.revoke({ userId, handle: 'h' } as never),
      () => t.auth.admin.sessions.revokeAll({ userId, actor: '\u0000' }),
      () => t.auth.admin.sendPasswordReset({ userId, actor: '' }),
      () => t.auth.admin.sendPasswordReset({ userId: 7, actor: ACTOR } as never),
    ];

    for (const call of calls) await expect(call()).rejects.toThrow(AuthConfigError);

    // Nothing was ended or sent.
    expect(await t.sessionOf(token)).not.toBeNull();
    expect(t.audit.types()).not.toContain('sessions.revoked');
    expect(t.audit.types()).not.toContain('password.reset_requested');
  });

  it('refuses a plugin whose id is admin: the core flows hold the name', () => {
    expect(() => setup({ plugins: [definePlugin({ id: 'admin', flows: () => ({}) })] })).toThrow(
      'Plugin id admin collides with a core flow',
    );
  });
});

describe('the ended mark while the counter store is down', () => {
  /** A signed-in user whose counter store throws on reading an ended mark. */
  async function markUnreadable() {
    const { logger, lines } = recordingLogger();
    const t = app({ logger });
    const { session } = await t.signedInUser();
    const get = t.stores.counters.get.bind(t.stores.counters);

    t.stores.counters.get = async (key) => {
      if (key.startsWith('ends:')) throw new Error('counters down');

      return get(key);
    };

    const warned = () =>
      lines.filter(
        (line) => line.message === 'Ended-session mark unreadable; the re-issue went ahead',
      );

    return { t, session, lines, warned };
  }

  it('reads the mark once more after a failed read, so a re-issue of an ended session is still rolled back', async () => {
    const { logger, lines } = recordingLogger();
    const t = app({ logger });
    const { session } = await t.signedInUser();
    const key = counterKeys.endedSession(session.id);
    const get = t.stores.counters.get.bind(t.stores.counters);
    let failures = 0;

    // The mark support wrote, then one read of it that fails.
    await t.stores.counters.increment(key, 60_000);

    t.stores.counters.get = async (read) => {
      if (read === key && failures === 0) {
        failures += 1;
        throw new Error('counters blip');
      }

      return get(read);
    };

    const answer = await t.auth.sessions.revokeOthers({ session, meta: meta() });

    expect(failures).toBe(1);
    expect(answer).toEqual({ ok: false, code: 'session_expired', reason: 'reissue_source_ended' });
    expect(lines).toEqual([]);
  });

  it('lets signing out the other devices go ahead: the user keeps one working session', async () => {
    const { t, session, warned } = await markUnreadable();
    const handle = t.auth.sessions.handle(session.id);
    const answer = await t.auth.sessions.revokeOthers({ session, meta: meta() });

    if (!answer.ok) throw new Error(`revokeOthers failed: ${answer.reason}`);

    const live = await t.stores.sessions.listByUser(session.userId);

    expect(await t.sessionOf(answer.value.token)).not.toBeNull();
    expect(live.map((row) => row.id)).toEqual([answer.value.session.id]);

    expect(warned()).toEqual([
      expect.objectContaining({ level: 'warn', details: { sessionHandle: handle } }),
    ]);
  });

  it('lets a step-up go ahead: the user keeps one working session', async () => {
    const { t, session, warned } = await markUnreadable();
    const handle = t.auth.sessions.handle(session.id);
    const answer = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    if (!answer.ok) throw new Error(`reauthenticate failed: ${answer.reason}`);

    const live = await t.stores.sessions.listByUser(session.userId);

    expect(await t.sessionOf(answer.value.token)).not.toBeNull();
    expect(live.map((row) => row.id)).toEqual([answer.value.session.id]);

    expect(warned()).toEqual([
      expect.objectContaining({ level: 'warn', details: { sessionHandle: handle } }),
    ]);
  });
});

describe('the ended mark write while the counter store is down', () => {
  it('makes the admin revoke throw before it deletes: the session stays live', async () => {
    const t = app();
    const { token, session } = await t.signedInUser();
    const increment = t.stores.counters.increment.bind(t.stores.counters);

    t.stores.counters.increment = async (key, windowMs) => {
      if (key.startsWith('ends:')) throw new Error('counters down');

      return increment(key, windowMs);
    };

    const handle = t.auth.sessions.handle(session.id);

    await expect(
      t.auth.admin.sessions.revoke({ userId: session.userId, handle, actor: ACTOR }),
    ).rejects.toThrow('counters down');

    expect(await t.sessionOf(token)).not.toBeNull();
    expect(t.revoked).toEqual([]);
  });
});

describe('the support reset mail', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('writes reset_issued only once the mailer took the mail', async () => {
    const t = app();
    const { session } = await t.signedInUser();
    const rows = t.audit.events.length;
    const send = t.mailer.send.bind(t.mailer);
    const typesAtSend: string[][] = [];

    t.mailer.send = async (event) => {
      typesAtSend.push(t.audit.events.slice(rows).map((row) => row.type));
      await send(event);
    };

    expect(await t.auth.admin.sendPasswordReset({ userId: session.userId, actor: ACTOR })).toEqual({
      sent: true,
    });

    expect(typesAtSend).toEqual([['password.reset_requested']]);

    expect(t.audit.events.slice(rows).map((row) => row.type)).toEqual([
      'password.reset_requested',
      'password.reset_issued',
    ]);
  });

  it('writes reset_request_ignored with mail_failed and the actor, and no reset_issued, when the mailer throws', async () => {
    const t = app();
    const { session } = await t.signedInUser();
    const userId = session.userId;
    const rows = t.audit.events.length;

    t.mailer.send = () => Promise.reject(new Error('smtp down'));

    expect(await t.auth.admin.sendPasswordReset({ userId, actor: ACTOR })).toEqual({
      sent: false,
      reason: 'mail_failed',
    });

    expect(t.audit.events.slice(rows)).toEqual([
      { type: 'password.reset_requested', userId, data: { actor: ACTOR } },
      {
        type: 'password.reset_request_ignored',
        userId,
        reason: 'mail_failed',
        data: { actor: ACTOR },
      },
    ]);
  });

  it('stops waiting for a hung mailer after the timeout and answers mail_timeout', async () => {
    const t = app({ passwordReset: { kind: 'code' } });
    const { session } = await t.signedInUser();
    const userId = session.userId;
    const rows = t.audit.events.length;

    t.mailer.send = () => new Promise<void>(() => undefined);
    vi.useFakeTimers();

    let answer: unknown = null;

    const call = t.auth.admin.sendPasswordReset({ userId, actor: ACTOR }).then((value) => {
      answer = value;
    });

    await vi.advanceTimersByTimeAsync(SUPPORT_MAIL_TIMEOUT_MS - 1);
    expect(answer).toBeNull();

    await vi.advanceTimersByTimeAsync(1);
    await call;

    expect(SUPPORT_MAIL_TIMEOUT_MS).toBe(30_000);
    expect(answer).toEqual({ sent: false, reason: 'mail_timeout' });

    expect(t.audit.events.slice(rows)).toEqual([
      { type: 'password.reset_requested', userId, data: { actor: ACTOR } },
      {
        type: 'password.reset_request_ignored',
        userId,
        reason: 'mail_timeout',
        data: { actor: ACTOR },
      },
    ]);
  });
});
