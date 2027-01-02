// What the flows do when a dependency fails: an audit sink, a mailer, a hook
// or a captcha provider that throws or cannot answer, a store write that is
// refused, and the startup checks on a config that is missing a piece.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAuth, type AuthConfig, type AuthPlugin, type PluginContext } from '../../src';
import type { Logger } from '../../src/ports/logger';
import type { AuthUser } from '../../src/ports/stores';
import type { NormalizedEmail } from '../../src/shared/email';
import { manualClock, memoryStores, plainHasher, recordingMailer } from '../../src/testing';
import { requestCode } from './email-change-support';
import { meta, NEW_PASSWORD, PASSWORD, SECRET, settled, setup } from './setup';

const EMAIL = 'ada@example.com';

function recordingLogger() {
  const lines: {
    level: 'warn' | 'error';
    message: string;
    context?: Record<string, unknown> | undefined;
  }[] = [];

  const logger: Logger = {
    warn: (message, context) => void lines.push({ level: 'warn', message, ...{ context } }),
    error: (message, context) => void lines.push({ level: 'error', message, ...{ context } }),
  };

  return { logger, lines };
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

describe('a logger that fails while a failure is reported', () => {
  const unhandled = vi.fn();

  afterEach(() => {
    process.off('unhandledRejection', unhandled);
    unhandled.mockClear();
  });

  /** TypeScript accepts an async logger as `Logger`; its rejection is nobody's to await. */
  const failures: [string, () => void][] = [
    [
      'throws',
      () => {
        throw new Error('logger down');
      },
    ],
    ['rejects', (() => Promise.reject(new Error('logger down'))) as () => void],
  ];

  /**
   * A logger that keeps what it was told, then fails. Not a `vi.fn`: the spy
   * attaches to a promise it returns, which can hide the rejection.
   */
  function failingLogger(fail: () => void) {
    const lines: { message: string; context?: Record<string, unknown> | undefined }[] = [];

    const log: Logger['error'] = (message, context) => {
      lines.push({ message, context });

      return fail();
    };

    return { logger: { warn: log, error: log }, lines };
  }

  it.each(failures)(
    'confirms an email change whose audit row fails during a slow revocation (the logger %s)',
    async (_how, fail) => {
      process.on('unhandledRejection', unhandled);

      const { logger, lines } = failingLogger(fail);
      let sinkDown = false;

      const t = setup({
        logger,
        audit: {
          emit: async () => {
            if (sinkDown) throw new Error('audit down');
          },
        },
      });

      const { session } = await t.signedInUser();
      const code = await requestCode(t, session, 'ada@new.example');
      const bumpEpoch = t.stores.sessions.bumpEpoch.bind(t.stores.sessions);

      // Long enough for Node to report the audit write's rejection as unhandled.
      t.stores.sessions.bumpEpoch = async (userId) => {
        await new Promise((resolve) => setTimeout(resolve, 20));

        return bumpEpoch(userId);
      };

      sinkDown = true;

      const confirmed = await t.auth.confirmEmailChangeCode({ session, code, meta: meta() });

      await tick();
      expect(unhandled).not.toHaveBeenCalled();
      expect(confirmed.ok).toBe(true);

      expect(lines).toContainEqual({
        message: 'Audit sink failed',
        context: { type: 'email.changed', error: 'audit down' },
      });
    },
  );

  it.each(failures)(
    'keeps a failed background mail off the process (the logger %s)',
    async (_how, fail) => {
      process.on('unhandledRejection', unhandled);

      const { logger, lines } = failingLogger(fail);

      const t = setup({
        logger,
        mailer: { send: () => Promise.reject(new Error('smtp down')) },
      } as never);

      const registered = await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

      expect(registered.ok).toBe(true);
      await t.auth.flush();
      await tick();
      expect(unhandled).not.toHaveBeenCalled();
      expect(lines.map((line) => line.message)).toContain('Mailer failed');
    },
  );

  it.each(failures)(
    'answers when the background queue drops, times out or cannot hand over a mail (the logger %s)',
    async (_how, fail) => {
      process.on('unhandledRejection', unhandled);

      const { logger, lines } = failingLogger(fail);

      const t = setup({
        logger,
        mailer: { send: () => new Promise<void>(() => undefined) },
        background: {
          maxPending: 1,
          timeout: '5ms',
          waitUntil: () => {
            throw new Error('no request');
          },
        },
      } as never);

      const first = await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

      const second = await t.auth.register({
        email: 'bob@example.com',
        password: PASSWORD,
        meta: meta(),
      });

      await t.auth.flush();
      await tick();

      expect([first.ok, second.ok]).toEqual([true, true]);
      expect(unhandled).not.toHaveBeenCalled();

      expect(lines.map((line) => line.message.split(':')[0])).toEqual(
        expect.arrayContaining([
          'Background waitUntil failed',
          'Background task dropped',
          'Background task timed out',
        ]),
      );
    },
  );
});

describe('a failing audit sink, mailer or hook', () => {
  it('logs an audit sink that throws and still answers the flow', async () => {
    const { logger, lines } = recordingLogger();

    const { auth } = setup({
      logger,
      audit: {
        emit: async () => {
          throw new Error('audit down');
        },
      },
    });

    const result = await auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(result.ok).toBe(true);
    expect(lines.some((l) => l.message === 'Audit sink failed')).toBe(true);
  });

  it('logs a mailer that throws and still answers the flow', async () => {
    const { logger, lines } = recordingLogger();

    const { auth } = setup({
      logger,
      mailer: {
        send: async () => {
          throw new Error('smtp down');
        },
      },
    } as never);

    const result = await auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(result.ok).toBe(true);
    await settled();
    expect(lines.some((l) => l.message === 'Mailer failed')).toBe(true);
  });

  it('logs an onSessionsRevoked hook that throws and still revokes', async () => {
    const { logger, lines } = recordingLogger();

    const { auth, signedInUser, sessionOf } = setup({
      logger,
      hooks: {
        onSessionsRevoked: async () => {
          throw new Error('hook down');
        },
      },
    });

    const { token } = await signedInUser(EMAIL);
    const result = await auth.logout({ token, meta: meta() });

    expect(result.cookie.value).toBe('');
    expect(await sessionOf(token)).toBeNull();
    expect(lines.some((l) => l.message === 'onSessionsRevoked hook failed')).toBe(true);
  });

  it('logs a failed lockout notice off the response path', async () => {
    const { logger, lines } = recordingLogger();

    const { auth, signedInUser } = setup({
      logger,
      mailer: {
        send: async (mail: { type: string }) => {
          if (mail.type === 'lockout') throw new Error('smtp down');
        },
      },
      audit: {
        emit: async (event: { type: string }) => {
          if (event.type === 'account.locked') throw new Error('audit down');
        },
      },
    } as never);

    await signedInUser(EMAIL);

    for (let i = 0; i < 11; i++)
      await auth.login({ email: EMAIL, password: 'wrong passphrase!', meta: meta(`192.0.2.${i}`) });

    await tick();

    expect(lines.some((l) => l.message === 'Audit sink failed')).toBe(true);
  });
});

describe('a sign-out whose session delete fails', () => {
  it('fences every session of the user, answers the blank cookie and reports the fence', async () => {
    const revoked: { sessionIds: readonly string[]; reason: string }[] = [];

    const t = setup({
      hooks: {
        onSessionsRevoked: async ({ sessionIds, reason }) =>
          void revoked.push({ sessionIds, reason }),
      },
    });

    const device = await t.signedInUser(EMAIL);
    const laptop = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!laptop.ok || laptop.value.kind !== 'session') throw new Error('login failed');

    const laptopToken = laptop.value.session.token;
    const deleteSessions = vi.spyOn(t.stores.sessions, 'delete');

    deleteSessions.mockRejectedValue(new Error('session store unavailable'));

    const result = await t.auth.logout({ token: device.token, meta: meta() });

    expect(result.cookie.value).toBe('');
    expect(result.cookie.attributes.maxAge).toBe(0);

    deleteSessions.mockRestore();

    expect(await t.sessionOf(device.token)).toBeNull();
    expect(await t.sessionOf(laptopToken)).toBeNull();

    const logout = t.audit.events.find((e) => e.type === 'logout');

    expect(logout).toMatchObject({ userId: device.session.userId, data: { fenced: true } });
    expect(t.audit.events.at(-1)).toMatchObject({ type: 'sessions.revoked', reason: 'logout' });
    expect(revoked).toHaveLength(1);
    expect(revoked[0]?.reason).toBe('logout');

    expect([...(revoked[0]?.sessionIds ?? [])].sort()).toEqual(
      [device.session.id, laptop.value.session.session.id].sort(),
    );
  });

  it('throws when the epoch bump fails too, leaving the session valid', async () => {
    const t = setup();
    const device = await t.signedInUser(EMAIL);

    const deleteSessions = vi
      .spyOn(t.stores.sessions, 'delete')
      .mockRejectedValue(new Error('session store unavailable'));

    const bump = vi
      .spyOn(t.stores.sessions, 'bumpEpoch')
      .mockRejectedValue(new Error('epoch write failed'));

    await expect(t.auth.logout({ token: device.token, meta: meta() })).rejects.toThrow(
      'session store unavailable',
    );

    deleteSessions.mockRestore();
    bump.mockRestore();

    expect(t.audit.types()).not.toContain('logout');
    expect(await t.sessionOf(device.token)).not.toBeNull();
  });

  it('keeps a plain sign-out to the one session, with no fence', async () => {
    const t = setup();
    const device = await t.signedInUser(EMAIL);
    const laptop = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!laptop.ok || laptop.value.kind !== 'session') throw new Error('login failed');

    await t.auth.logout({ token: device.token, meta: meta() });

    expect(await t.sessionOf(laptop.value.session.token)).not.toBeNull();
    expect(t.audit.events.find((e) => e.type === 'logout')?.data).toBeUndefined();
    expect(t.audit.types()).not.toContain('sessions.revoked');
  });
});

describe('a metrics port that throws', () => {
  it('logs it and still finishes a password change, the mail included', async () => {
    const { logger, lines } = recordingLogger();

    const app = setup({
      logger,
      metrics: {
        count: () => {
          throw new Error('statsd down');
        },
      },
    });

    const { session } = await app.signedInUser(EMAIL);

    const changed = await app.auth.changePassword({
      session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    await settled();

    expect(changed.ok).toBe(true);
    expect(app.mailer.last('password-changed')?.to).toBe(EMAIL);
    expect(app.audit.types()).toContain('password.changed');

    expect(lines).toContainEqual({
      level: 'error',
      message: 'Metrics port failed',
      context: { name: 'auth_event', error: 'statsd down' },
    });
  });
});

describe('an async metrics port that rejects', () => {
  it('logs it and still finishes a password change, with no unhandled rejection', async () => {
    const { logger, lines } = recordingLogger();

    const app = setup({
      logger,
      metrics: {
        // TypeScript accepts it as `Metrics`; the guard must handle its promise.
        count: (async () => {
          throw new Error('statsd down');
        }) as unknown as () => void,
      },
    });

    const { session } = await app.signedInUser(EMAIL);

    const changed = await app.auth.changePassword({
      session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    await settled();

    expect(changed.ok).toBe(true);
    expect(app.mailer.last('password-changed')?.to).toBe(EMAIL);

    expect(lines).toContainEqual({
      level: 'error',
      message: 'Metrics port failed',
      context: { name: 'auth_event', error: 'statsd down' },
    });
  });
});

describe('a captcha provider that cannot answer', () => {
  it('answers captcha_unavailable, never a pass', async () => {
    const { auth } = setup({ captcha: { verify: async () => 'unavailable' } });
    const result = await auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(result).toMatchObject({ ok: false, code: 'captcha_unavailable' });
  });
});

describe('session attributes that fail the schema at issue time', () => {
  it('answers a login as a wrong password, writes the audit row and logs the schema error', async () => {
    const { logger, lines } = recordingLogger();

    const { auth, audit } = setup({
      logger,
      session: {
        attributes: {
          parse: () => {
            throw new Error('bad attributes');
          },
        },
      },
    } as never);

    await auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    const result = await auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    const wrong = await auth.login({ email: EMAIL, password: 'not it', meta: meta() });

    expect(result).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'invalid_session_attributes',
    });

    expect(wrong).toMatchObject({ ok: false, code: 'invalid_credentials' });

    expect(audit.events).toContainEqual(
      expect.objectContaining({ type: 'login.failure', reason: 'invalid_session_attributes' }),
    );

    expect(
      lines.some((l) => l.message === 'Session attributes failed the schema at issue time'),
    ).toBe(true);
  });

  it('refuses another issue path as forbidden', async () => {
    const { auth } = setup({
      registration: { revealExisting: true, autoLogin: true },
      session: {
        attributes: {
          parse: () => {
            throw new Error('bad attributes');
          },
        },
      },
    } as never);

    const registered = await auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(registered).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'invalid_session_attributes',
    });
  });
});

describe('session values the core cannot copy for the hooks', () => {
  it('answers a login for a stored user whose id is not text as a wrong password, logged and audited', async () => {
    const { logger, lines } = recordingLogger();
    const env = setup({ logger });

    await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    const find = env.stores.users.findCredentialById.bind(env.stores.users);

    // A store that hands back the credential with an id that is not text.
    env.stores.users.findCredentialById = async (id) => {
      const found = await find(id);

      return found && ({ ...found, id: 42 } as never);
    };

    const result = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(result).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'user_id_not_text',
    });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'login.failure', reason: 'user_id_not_text' }),
    );

    expect(lines).toContainEqual(
      expect.objectContaining({
        message: 'A user handed to the hooks could not be frozen; refused',
        context: { context: 'login', reason: 'user_id_not_text' },
      }),
    );
  });

  it('refuses an issue for a user nested too deep with a result, not a stack overflow', async () => {
    let context: PluginContext<AuthUser, Record<string, never>> | undefined;

    const env = setup({
      plugins: [
        {
          id: 'appSessions',
          flows: (c: PluginContext<AuthUser, Record<string, never>>) => {
            context = c;

            return {};
          },
        } as never,
      ],
    });

    const { session } = await env.signedInUser();
    const stored = await env.stores.users.findById(session.userId);

    if (!stored || !context) throw new Error('setup');

    let deep: Record<string, unknown> = {};
    const user = { ...stored, profile: deep };

    for (let level = 0; level < 100_000; level++) {
      const next = {};

      deep['next'] = next;
      deep = next;
    }

    expect(await context.issueSession(user, { via: 'app-issue', meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'user_too_deep',
    });

    expect(env.audit.events).toContainEqual(
      expect.objectContaining({ type: 'login.failure', reason: 'user_too_deep' }),
    );
  });

  it('answers a login whose attributes cannot be copied as a wrong password, with its own log line', async () => {
    const { logger, lines } = recordingLogger();

    const { auth, audit } = setup({
      logger,
      hooks: { sessionAttributes: () => ({ callback: () => 1 }) as never },
    });

    await auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    const result = await auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(result).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'session_attributes_not_cloneable',
    });

    expect(audit.events).toContainEqual(
      expect.objectContaining({
        type: 'login.failure',
        reason: 'session_attributes_not_cloneable',
      }),
    );

    expect(lines.map((l) => l.message)).toContain(
      'Session attributes could not be copied at issue time',
    );

    expect(lines.map((l) => l.message)).not.toContain(
      'Session attributes failed the schema at issue time',
    );
  });

  it('refuses a re-issue of a session a custom store handed over with a value it cannot copy', async () => {
    const { logger, lines } = recordingLogger();
    const env = setup({ logger });
    const { session } = await env.signedInUser();
    const get = env.stores.sessions.get.bind(env.stores.sessions);

    // A store that hands back a field the structured clone refuses.
    env.stores.sessions.get = async (id) => {
      const stored = await get(id);

      return stored && ({ ...stored, toString: () => 'session' } as typeof stored);
    };

    const changed = await env.auth.changePassword({
      session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    expect(changed).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'reissued_session_not_cloneable',
    });

    expect(lines.map((l) => l.message)).toContain(
      'The session a re-issue replaces could not be copied for the hooks',
    );
  });
});

describe('a rehash that fails', () => {
  it('logs the failure and keeps the login', async () => {
    const { logger, lines } = recordingLogger();
    const env = setup({ logger, password: { hasher: plainHasher(1), breachCheck: false } });

    await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    const upgraded = setup({
      logger,
      password: {
        hasher: {
          ...plainHasher(2),
          hash: async () => {
            throw new Error('hasher down');
          },
          verify: plainHasher(1).verify,
        },
        breachCheck: false,
      },
    });

    const user = await env.stores.users.findCredentialByEmail(EMAIL as never);

    // Move the registered account into the second instance's stores.
    await upgraded.stores.users.create({
      email: EMAIL as never,
      passwordHash: user?.passwordHash ?? '',
    });

    const result = await upgraded.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(result.ok).toBe(true);
    expect(lines.some((l) => l.message === 'Password rehash failed')).toBe(true);
  });
});

describe('email verification edges', () => {
  it('rate limits code and link verification per IP', async () => {
    const one = { limit: 1, window: '1m' } as const;
    const env = setup({ throttle: { doors: { 'email-verification': one } } });
    const { session } = await env.signedInUser(EMAIL);

    await env.auth.verifyEmailCode({ session, code: '00000000', meta: meta() });

    const code = await env.auth.verifyEmailCode({ session, code: '00000000', meta: meta() });
    const link = await env.auth.verifyEmailLink({ token: 'x', session, meta: meta() });

    expect(!code.ok && code.code).toBe('rate_limited');
    expect(!link.ok && link.code).toBe('rate_limited');
  });

  it('sends nothing to a verified address and ends a session whose account vanished', async () => {
    const env = setup();
    const { session } = await env.signedInUser(EMAIL);
    const code = env.mailer.last('verify-email')?.code ?? '';

    await env.auth.verifyEmailCode({ session, code, meta: meta() });

    const fresh = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!fresh.ok || fresh.value.kind !== 'session') throw new Error('login failed');

    const verified = await env.auth.requestEmailVerification({
      session: fresh.value.session.session,
      meta: meta(),
    });

    const ghost = await env.auth.requestEmailVerification({
      session: { ...fresh.value.session.session, userId: 'no-such-user' },
      meta: meta(),
    });

    expect(verified).toEqual({ ok: true, value: { sent: false } });
    expect(ghost).toMatchObject({ ok: false, code: 'session_expired', reason: 'user_missing' });
  });

  it('refuses the code when the verified flag cannot be written', async () => {
    const env = setup();
    const { session } = await env.signedInUser(EMAIL);
    const code = env.mailer.last('verify-email')?.code ?? '';

    env.stores.users.markEmailVerified = async () => false;

    const result = await env.auth.verifyEmailCode({ session, code, meta: meta() });

    expect(result).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'verification_write_refused',
    });
  });
});

describe('password reset by code with a malformed address', () => {
  it('counts the guess against the raw input and refuses it', async () => {
    const env = setup({ passwordReset: { kind: 'code', enqueue: async () => undefined } });

    const result = await env.auth.verifyPasswordResetCode({
      email: 'not-an-email',
      code: '00000000',
      meta: meta(),
    });

    expect(!result.ok && result.code).toBe('invalid_token');
  });
});

describe('createAuth startup checks', () => {
  const base = () => ({
    allowTestHelpers: true,
    stores: memoryStores(manualClock()),
    password: { hasher: plainHasher(), breachCheck: false as const },
    secret: SECRET,
    mailer: recordingMailer(),
  });

  const build = (config: object) => () =>
    createAuth(config as AuthConfig<AuthUser, Record<string, never>, readonly AuthPlugin[]>);

  it('refuses a config missing a store, the hasher or the mailer', () => {
    const { stores } = base();

    expect(build({ ...base(), stores: { ...stores, counters: undefined } })).toThrow(
      /stores\.users, stores\.sessions/u,
    );

    expect(build({ ...base(), stores: undefined })).toThrow(/stores\.users/u);
    expect(build({ ...base(), password: {} })).toThrow(/password\.hasher is required/u);
    expect(build({ ...base(), mailer: undefined })).toThrow(/mailer is required/u);

    expect(
      build({
        ...base(),
        urls: { resetPassword: (token: string) => `https://app.example/r#${token}` },
      }),
    ).not.toThrow();
  });

  it('accepts a later password after a refused one', async () => {
    const env = setup();
    const { session } = await env.signedInUser(EMAIL);

    const short = await env.auth.changePassword({
      session,
      currentPassword: PASSWORD,
      newPassword: 'short',
      meta: meta(),
    });

    const changed = await env.auth.changePassword({
      session,
      currentPassword: PASSWORD,
      newPassword: NEW_PASSWORD,
      meta: meta(),
    });

    expect(!short.ok && short.code).toBe('weak_password');
    expect(changed.ok).toBe(true);
  });
});

describe('a store that fails after a reset wrote the password', () => {
  /** The step and error of each `Step after a password write failed` line. */
  const stepFailures = (lines: ReturnType<typeof recordingLogger>['lines']) =>
    lines
      .filter((l) => l.level === 'error' && l.message === 'Step after a password write failed')
      .map((l) => ({ step: l.context?.['step'], error: l.context?.['error'] }));

  async function resetLink(app: ReturnType<typeof setup>) {
    await app.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
    await settled();

    return (app.mailer.last('password-reset')?.url ?? '').split('#')[1] ?? '';
  }

  const hashOf = async (app: ReturnType<typeof setup>) =>
    (await app.stores.users.findCredentialByEmail(EMAIL as NormalizedEmail))?.passwordHash;

  it('writes password.reset_failed before it throws when the sweep or the write throws', async () => {
    for (const fail of ['sweep', 'write'] as const) {
      const app = setup();
      const { session } = await app.signedInUser(EMAIL);
      const token = await resetLink(app);
      const before = await hashOf(app);

      if (fail === 'sweep')
        vi.spyOn(app.stores.tokens, 'deleteByUser').mockRejectedValueOnce(new Error('redis down'));
      else
        vi.spyOn(app.stores.users, 'setPasswordHash').mockRejectedValueOnce(new Error('db down'));

      await expect(
        app.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() }),
      ).rejects.toThrow(fail === 'sweep' ? 'redis down' : 'db down');

      vi.restoreAllMocks();

      expect(await hashOf(app)).toBe(before);

      expect(
        app.audit.events
          .filter((e) => e.type === 'password.reset_failed')
          .map((e) => [e.userId, e.reason]),
      ).toEqual([[session.userId, 'write_failed']]);

      // The link was spent before the write: it does not work again.
      const again = await app.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

      expect(!again.ok && again.code).toBe('invalid_token');
    }
  });

  it('logs a close that fails after a write that threw, and still throws the write error', async () => {
    const { logger, lines } = recordingLogger();
    const app = setup({ logger });
    const laptop = await app.signedInUser(EMAIL);

    // The write does not commit, so the read back finds the old hash.
    vi.spyOn(app.stores.users, 'setPasswordHash').mockRejectedValueOnce(
      new Error('connection reset'),
    );

    vi.spyOn(app.stores.sessions, 'bumpEpoch').mockRejectedValueOnce(new Error('redis down'));

    await expect(
      app.auth.changePassword({
        session: laptop.session,
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        meta: meta(),
      }),
    ).rejects.toThrow('connection reset');

    vi.restoreAllMocks();

    expect(lines).toContainEqual({
      level: 'error',
      message: 'Closing after a password write that threw failed',
      context: { userId: laptop.session.userId, error: 'redis down' },
    });
  });

  /** The password flows, each run once with the write it is handed in place of the store's. */
  async function passwordWrite(
    flow: 'reset' | 'change',
    replace: (
      app: ReturnType<typeof setup>,
      write: ReturnType<typeof setup>['stores']['users']['setPasswordHash'],
    ) => ReturnType<typeof setup>['stores']['users']['setPasswordHash'],
  ) {
    const app = setup();
    const laptop = await app.signedInUser(EMAIL);
    const phone = await app.signedInUser(EMAIL, '198.51.100.2');
    const before = await hashOf(app);
    const write = app.stores.users.setPasswordHash.bind(app.stores.users);
    const token = flow === 'reset' ? await resetLink(app) : '';

    vi.spyOn(app.stores.users, 'setPasswordHash').mockImplementationOnce(replace(app, write));

    const run = () =>
      flow === 'reset'
        ? app.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() })
        : app.auth.changePassword({
            session: laptop.session,
            currentPassword: PASSWORD,
            newPassword: NEW_PASSWORD,
            meta: meta(),
          });

    return { app, laptop, phone, before, run };
  }

  it('finishes a write that commits and still throws, in a reset and in a change', async () => {
    for (const flow of ['reset', 'change'] as const) {
      // The connection drops after the commit: the hash is saved, the call throws.
      const { app, laptop, phone, before, run } = await passwordWrite(
        flow,
        (_app, write) =>
          async (...args) => {
            await write(...args);

            throw new Error('connection reset');
          },
      );

      const result = await run();

      vi.restoreAllMocks();
      await settled();

      expect(result.ok).toBe(true);
      expect(await hashOf(app)).not.toBe(before);

      // The password did change: no session from before it lives on, and the owner is told.
      expect(await app.sessionOf(laptop.token)).toBeNull();
      expect(await app.sessionOf(phone.token)).toBeNull();
      expect(app.audit.types()).toContain(flow === 'reset' ? 'password.reset' : 'password.changed');

      expect(app.audit.types()).not.toContain(
        flow === 'reset' ? 'password.reset_failed' : 'password.change_failed',
      );

      expect(app.mailer.sent.some((m) => m.type === 'password-changed')).toBe(true);
    }
  });

  it('ends every session and throws when the write throws and the read back fails, in a reset and in a change', async () => {
    for (const flow of ['reset', 'change'] as const) {
      const { app, laptop, phone, run } = await passwordWrite(
        flow,
        (app, write) =>
          async (...args) => {
            await write(...args);

            vi.spyOn(app.stores.users, 'findCredentialById').mockRejectedValueOnce(
              new Error('read failed'),
            );

            throw new Error('connection reset');
          },
      );

      await expect(run()).rejects.toThrow('connection reset');
      vi.restoreAllMocks();

      expect(await app.sessionOf(laptop.token)).toBeNull();
      expect(await app.sessionOf(phone.token)).toBeNull();

      const type = flow === 'reset' ? 'password.reset_failed' : 'password.change_failed';

      expect(app.audit.events.filter((e) => e.type === type).map((e) => e.reason)).toEqual([
        'write_failed',
      ]);

      expect(app.audit.types()).toContain('sessions.revoked');
    }
  });

  it('answers ok, logs the lock it could not lift and keeps the lock', async () => {
    const { logger, lines } = recordingLogger();
    const app = setup({ logger });

    await app.signedInUser(EMAIL);

    for (let i = 0; i < 20; i++)
      await app.auth.login({ email: EMAIL, password: 'wrong guess', meta: meta(`192.0.2.${i}`) });

    expect((await app.auth.lockout.inspect({ email: EMAIL })).locked).toBe(true);

    const token = await resetLink(app);
    const before = await hashOf(app);

    vi.spyOn(app.stores.counters, 'reset').mockRejectedValue(new Error('redis down'));

    const reset = await app.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

    vi.restoreAllMocks();

    expect(reset.ok).toBe(true);
    expect(await hashOf(app)).not.toBe(before);

    expect(stepFailures(lines)).toContainEqual({ step: 'lift lockout', error: 'redis down' });

    // Fail closed: the lock it could not lift is still there.
    expect((await app.auth.lockout.inspect({ email: EMAIL })).locked).toBe(true);
  });

  it('answers ok and logs an address it could not mark verified', async () => {
    const { logger, lines } = recordingLogger();
    const app = setup({ logger });

    await app.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
    await settled();

    const token = await resetLink(app);

    vi.spyOn(app.stores.users, 'markEmailVerified').mockRejectedValueOnce(new Error('db down'));

    const reset = await app.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

    expect(reset.ok).toBe(true);

    expect(stepFailures(lines)).toContainEqual({ step: 'mark email verified', error: 'db down' });
  });
});
