// Email change corners: a link confirmation after the permanent lock, and the context
// logged when the user view of a change request cannot be made.
import { describe, expect, it, vi } from 'vitest';

import { changed } from './email-change-support';
import { meta, PASSWORD, settled, setup } from './setup';

const EMAIL = 'ada@example.com';
const NEW = 'ada.new@example.com';
const MIN = 60_000;

const tokenOf = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

describe('confirming an email change link under the permanent lock', () => {
  it('refuses, and leaves the link unspent for after the lock is cleared', async () => {
    const t = setup({
      emailChange: { kind: 'link' },
      throttle: {
        lockout: {
          perAccount: { limit: 2, window: '15m' },
          perAccountIp: { limit: 100, window: '15m' },
          permanent: { afterLocks: 1 },
        },
      },
    });

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
    await settled();

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const { session, deviceCookie } = login.value.session;

    await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });
    await settled();

    const token = tokenOf(t.mailer.last('email-change-confirm')?.url);

    const lockOnce = async () => {
      for (let i = 0; i < 3; i++)
        await t.auth.login({
          email: EMAIL,
          password: 'wrong passphrase!',
          meta: meta(`192.0.2.${i}`),
        });

      await settled();
    };

    await lockOnce();
    t.clock.advance(5 * MIN);
    await lockOnce();

    const back = await t.auth.login({
      email: EMAIL,
      password: PASSWORD,
      deviceToken: deviceCookie.value,
      meta: meta('198.51.100.20'),
    });

    if (!back.ok || back.value.kind !== 'session') throw new Error('device sign-in failed');

    const live = back.value.session.session;
    const refused = await t.auth.confirmEmailChangeLink({ token, session: live, meta: meta() });

    expect(!refused.ok && refused.reason).toBe('permanently_locked');

    await t.auth.lockout.clear({ userId: session.userId, meta: meta() });

    expect((await t.auth.confirmEmailChangeLink({ token, session: live, meta: meta() })).ok).toBe(
      true,
    );
  });
});

describe('a change request for a user that cannot be read', () => {
  it('is refused and logged under the email-change context', async () => {
    const logged: { message: string; context: Record<string, unknown> | undefined }[] = [];

    const t = setup({
      logger: {
        warn: () => undefined,
        error: (message: string, context?: Record<string, unknown>) =>
          void logged.push({ message, context }),
      },
    } as never);

    const { session } = await t.signedInUser();
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => {
      const found = await findById(id);

      if (!found) return found;

      return Object.defineProperty({}, 'id', {
        get() {
          throw new Error('unreadable');
        },
      }) as never;
    };

    const result = await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    expect(result).toMatchObject({ ok: false, reason: 'user_not_readable' });

    expect(logged).toContainEqual({
      message: 'A user handed to the hooks could not be frozen; refused',
      context: { context: 'email-change', reason: 'user_not_readable' },
    });
  });
});

type Logged = { message: string; details: Record<string, unknown> | undefined };

/** A setup whose error log is kept with its details. */
function logging(extra: Record<string, unknown> = {}) {
  const logged: Logged[] = [];

  const t = setup({
    logger: {
      warn: () => undefined,
      error: (message: string, details?: Record<string, unknown>) =>
        void logged.push({ message, details }),
    },
    ...extra,
  } as never);

  return { t, logged };
}

/** A revert of a change whose old address was taken, so its lockout is written and then the removal does `second`. */
async function lockedButNotCleared(
  second: (write: () => Promise<unknown>) => Promise<never>,
  extra: Record<string, unknown> = {},
) {
  const { t, logged } = logging(extra);
  const { session } = await t.signedInUser();
  const after = await changed(t, session, NEW);

  await t.stores.users.create({ email: EMAIL as never, passwordHash: 'x' });

  const users = t.stores.users;
  const write = users.changeEmail.bind(users);

  vi.spyOn(users, 'changeEmail')
    .mockImplementationOnce(write)
    .mockImplementation(async (...args) => second(() => write(...args)));

  return { t, logged, session, after };
}

describe('a revert that wrote its lockout but could not finish', () => {
  it('ends the sessions for the reverted-email reason', async () => {
    const { t, session, after } = await lockedButNotCleared(async () => 'stale' as never);

    await t.auth.revertEmailChange({ token: after.revert, meta: meta() });

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'sessions.revoked',
        userId: session.userId,
        reason: 'email-reverted',
      }),
    );
  });

  it('logs a failure to end the sessions with the user and the cause, and throws that cause', async () => {
    const { t, logged, session, after } = await lockedButNotCleared(async () => 'stale' as never);
    const cause = new Error('session store down');

    vi.spyOn(t.auth.context, 'revokeAllSessions').mockRejectedValueOnce(cause);

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toBe(
      cause,
    );

    expect(logged).toContainEqual({
      message: expect.stringContaining('Ending the sessions') as string,
      details: { userId: session.userId, error: 'session store down' },
    });
  });

  it('logs a failure to stretch the link with the user and the cause, and still answers the refusal', async () => {
    const { t, logged, session, after } = await lockedButNotCleared(async () => 'stale' as never);

    vi.spyOn(t.auth.context.tokens, 'extendLink').mockRejectedValueOnce(
      new Error('token store down'),
    );

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_stale',
    });

    expect(logged).toContainEqual({
      message: expect.stringContaining('Stretching the revert link') as string,
      details: { userId: session.userId, error: 'token store down' },
    });
  });
});

describe('the lockout of a revert whose old address is taken', () => {
  it('is written once, however many writes the revert tries', async () => {
    const { t, after } = await lockedButNotCleared(async () => 'stale' as never);
    const issue = vi.spyOn(t.auth.context.tokens, 'issueLink');

    await t.auth.revertEmailChange({ token: after.revert, meta: meta() });

    expect(issue.mock.calls.filter((call) => call[0] === 'email-revert-lockout')).toHaveLength(1);
  });
});

describe('a revert that has no lockout to hold', () => {
  it('leaves the sessions alone when the account is gone on the first read', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const revoke = vi.spyOn(t.auth.context, 'revokeAllSessions');
    const extend = vi.spyOn(t.auth.context.tokens, 'extendLink');

    vi.spyOn(t.stores.users, 'findById').mockResolvedValue(null);

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'user_missing',
    });

    expect(revoke).not.toHaveBeenCalled();
    expect(extend).not.toHaveBeenCalled();
  });

  it('leaves the sessions alone when every write loses its race', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const revoke = vi.spyOn(t.auth.context, 'revokeAllSessions');

    vi.spyOn(t.stores.users, 'changeEmail').mockResolvedValue('stale');

    expect(await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_stale',
    });

    expect(revoke).not.toHaveBeenCalled();
    expect(await t.auth.context.tokens.findLive('email-revert-lockout', session.userId)).toBeNull();
  });

  it('writes no lockout when the old address is free', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    expect((await t.auth.revertEmailChange({ token: after.revert, meta: meta() })).ok).toBe(true);
    expect(await t.auth.context.tokens.findLive('email-revert-lockout', session.userId)).toBeNull();
  });
});

describe('the marker of a failed revert', () => {
  /** A revert whose `secureAccount` step fails once the address is back. */
  async function failedRevert(extra: Record<string, unknown> = {}) {
    const { t, logged } = logging({
      hooks: {
        secureAccount: () => {
          throw new Error('store down');
        },
      },
      ...extra,
    });

    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);

    return { t, logged, session, revert: after.revert };
  }

  it('is logged with the user and the cause when it cannot be written', async () => {
    const { t, logged, session, revert } = await failedRevert();
    const put = t.auth.context.tokens.putKeyed.bind(t.auth.context.tokens);

    t.auth.context.tokens.putKeyed = async (purpose, ...rest) => {
      if (purpose === 'email-revert-retry') throw new Error('token store down');

      return put(purpose, ...rest);
    };

    await expect(t.auth.revertEmailChange({ token: revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(logged).toContainEqual({
      message: expect.stringContaining('retry marker was not written') as string,
      details: { userId: session.userId, error: 'token store down' },
    });
  });

  it('is not filed when the write threw and the account cannot be read afterwards', async () => {
    const { t, logged } = logging();
    const { session } = await t.signedInUser();
    const after = await changed(t, session, NEW);
    const users = t.stores.users;
    const write = users.changeEmail.bind(users);
    const find = users.findById.bind(users);
    let reads = 0;

    vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
      await write(...args);

      throw new Error('connection lost after commit');
    });

    vi.spyOn(users, 'findById').mockImplementation(async (id) => {
      if (++reads > 1) throw new Error('replica down');

      return find(id);
    });

    await expect(t.auth.revertEmailChange({ token: after.revert, meta: meta() })).rejects.toThrow(
      'connection lost after commit',
    );

    expect(await t.auth.context.tokens.findKeyed('email-revert-retry', after.revert)).toBeNull();

    expect(logged.map((line) => line.message)).not.toContain(
      'The email revert retry marker was not written',
    );
  });

  it('does not let a retry undo a move the account made since the failed run', async () => {
    const { t, session, revert } = await failedRevert();

    await expect(t.auth.revertEmailChange({ token: revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    await t.stores.users.setEmail(session.userId, 'third@example.com' as never);

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_address_moved',
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe('third@example.com');
  });

  it('is not enough to retry a link that names no address the account came from', async () => {
    const { t, session, revert } = await failedRevert();
    const tokens = t.auth.context.tokens;

    await expect(t.auth.revertEmailChange({ token: revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    const { token, expiresAt } = await tokens.issueLink('email-revert', session.userId, 60 * MIN, {
      email: EMAIL,
    });

    await tokens.putKeyed('email-revert-retry', session.userId, token, expiresAt - t.clock.now());

    expect((await t.stores.users.findById(session.userId))?.email).toBe(EMAIL);

    expect(await t.auth.revertEmailChange({ token, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'email_revert_address_moved',
    });
  });
});

describe('a change request whose session cannot be read', () => {
  it('is refused and logged under the email-change context', async () => {
    const { t, logged } = logging();
    const { session } = await t.signedInUser();
    const stored = await t.stores.sessions.get(session.id);

    if (!stored) throw new Error('no stored session');

    const unreadable = { ...stored };

    Object.defineProperty(unreadable, 'attributes', {
      get() {
        throw new Error('unreadable');
      },
    });

    vi.spyOn(t.stores.sessions, 'get').mockResolvedValue(unreadable as never);

    const result = await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

    expect(result.ok).toBe(false);

    expect(
      logged.some(
        (line) => (line.details as { context?: string } | undefined)?.context === 'email-change',
      ),
    ).toBe(true);
  });
});
