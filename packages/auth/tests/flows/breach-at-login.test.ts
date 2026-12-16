import { describe, expect, it, vi } from 'vitest';

import { AuthConfigError, type BreachVerdict, type Logger } from '../../src';
import { plainHasher } from '../../src/testing';
import { meta, PASSWORD, setup } from './setup';

const EMAIL = 'ada@example.com';
const YEAR_MS = 365 * 24 * 60 * 60 * 1000;

function recordingLogger() {
  return { warn: vi.fn(), error: vi.fn() } satisfies Logger;
}

/** An app with the check on at login, whose checker answers `verdict` after sign-up. */
async function app(
  options: {
    verdict?: BreachVerdict;
    atLogin?: boolean;
    overrides?: Parameters<typeof setup>[0];
  } = {},
) {
  const counted: string[] = [];
  const logger = recordingLogger();
  const onBreachedPassword = vi.fn();
  let verdict: BreachVerdict = 'clean';
  const breachCheck = vi.fn(async (_password: string) => verdict);

  const env = setup({
    password: {
      hasher: plainHasher(),
      breachCheck,
      ...(options.atLogin === false ? {} : { breachCheckAtLogin: true }),
    },
    metrics: {
      count: (name, labels) => counted.push(`${name}:${JSON.stringify(labels ?? {})}`),
    },
    logger,
    hooks: { onBreachedPassword },
    ...options.overrides,
  });

  const registered = await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

  if (!registered.ok) throw new Error(registered.reason);

  await env.auth.flush();
  breachCheck.mockClear();
  counted.length = 0;
  verdict = options.verdict ?? 'breached';

  const userId = (await env.stores.users.findCredentialByEmail(EMAIL as never))?.id ?? '';

  async function login(password = PASSWORD, ip?: string) {
    const answer = await env.auth.login({ email: EMAIL, password, meta: meta(ip) });

    await env.auth.flush();

    return answer;
  }

  const setVerdict = (next: BreachVerdict) => {
    verdict = next;
  };

  return { ...env, breachCheck, counted, logger, onBreachedPassword, userId, login, setVerdict };
}

const breachMails = (env: Awaited<ReturnType<typeof app>>) =>
  env.mailer.sent.filter((m) => m.type === 'password-breached');

describe('the breach check at login', () => {
  it('is off by default: a login runs no check', async () => {
    const env = await app({ atLogin: false });

    expect((await env.login()).ok).toBe(true);
    expect(env.breachCheck).not.toHaveBeenCalled();
    expect(breachMails(env)).toEqual([]);
  });

  it('checks a correct password once, normalized as at write time, and counts it apart', async () => {
    const env = await app({ verdict: 'clean' });

    expect((await env.login()).ok).toBe(true);
    expect(env.breachCheck.mock.calls).toEqual([[PASSWORD, { cached: true }]]);
    expect(env.counted).toContain('auth_login_breach_check:{"verdict":"clean"}');
    expect(env.counted.filter((c) => c.startsWith('auth_breach_check'))).toEqual([]);
  });

  it('hands the checker the normalized password, as the write path does', async () => {
    const composed = 'café au lait, extra long';
    const check = vi.fn(async (_password: string) => 'clean' as const);

    const atLogin = setup({
      password: { hasher: plainHasher(), breachCheck: check, breachCheckAtLogin: true },
    });

    await atLogin.auth.register({ email: EMAIL, password: composed, meta: meta() });
    await atLogin.auth.flush();
    check.mockClear();

    const answer = await atLogin.auth.login({
      email: EMAIL,
      password: composed.normalize('NFD'),
      meta: meta(),
    });

    await atLogin.auth.flush();

    expect(answer.ok).toBe(true);
    expect(check.mock.calls).toEqual([[composed, { cached: true }]]);
  });

  it('on a breached password: signs in, writes the row, runs the hooks and mails the owner', async () => {
    const env = await app();
    const answer = await env.login();

    expect(answer.ok && answer.value.kind).toBe('session');

    expect(env.audit.events.filter((e) => e.type === 'password.breached_at_login')).toEqual([
      { type: 'password.breached_at_login', userId: env.userId, meta: meta() },
    ]);

    expect(env.onBreachedPassword.mock.calls).toEqual([
      [{ userId: env.userId, email: EMAIL, meta: meta() }],
    ]);

    expect(breachMails(env)).toEqual([
      {
        type: 'password-breached',
        to: EMAIL,
        userId: env.userId,
        meta: { ip: meta().ip, userAgent: 'vitest' },
        dedupeKey: expect.any(String) as string,
      },
    ]);

    expect(env.counted).toContain('auth_login_breach_check:{"verdict":"breached"}');
  });

  it('mails and runs the hooks once a year per stored password, while the row comes every time', async () => {
    const env = await app();

    await env.login();
    await env.login();
    env.clock.advance(YEAR_MS - 1000);
    await env.login();

    expect(breachMails(env)).toHaveLength(1);
    expect(env.onBreachedPassword).toHaveBeenCalledTimes(1);
    expect(env.audit.events.filter((e) => e.type === 'password.breached_at_login')).toHaveLength(3);

    env.clock.advance(1000);
    await env.login();

    expect(breachMails(env)).toHaveLength(2);
    expect(env.onBreachedPassword).toHaveBeenCalledTimes(2);
  });

  it('mails again about a new password', async () => {
    const env = await app();

    await env.login();

    // A new stored hash, as a password change writes.
    const hash = await plainHasher().hash(`${PASSWORD} `);

    await env.stores.users.setPasswordHash(env.userId, hash);
    await env.login(`${PASSWORD} `);

    expect(breachMails(env)).toHaveLength(2);
  });

  it('keeps each account apart', async () => {
    const env = await app();

    env.setVerdict('clean');
    await env.auth.register({ email: 'bob@example.com', password: PASSWORD, meta: meta() });
    await env.auth.flush();
    env.setVerdict('breached');
    await env.login();
    await env.auth.login({ email: 'bob@example.com', password: PASSWORD, meta: meta() });
    await env.auth.flush();

    expect(breachMails(env).map((m) => m.to)).toEqual([EMAIL, 'bob@example.com']);
  });

  it('does nothing more on a clean password', async () => {
    const env = await app({ verdict: 'clean' });

    await env.login();

    expect(env.onBreachedPassword).not.toHaveBeenCalled();
    expect(breachMails(env)).toEqual([]);
    expect(env.audit.events.map((e) => e.type)).not.toContain('password.breached_at_login');
    expect(env.audit.events.map((e) => e.type)).not.toContain('password.breach_check_unavailable');
  });

  it('fails open on unavailable: logged, counted and audited with the user id, nothing else', async () => {
    const env = await app({ verdict: 'unavailable' });

    expect((await env.login()).ok).toBe(true);

    expect(env.logger.warn.mock.calls).toStrictEqual([
      [
        'Breached-password check unavailable at login; the sign-in went ahead',
        { userId: env.userId },
      ],
    ]);

    expect(env.counted).toContain('auth_login_breach_check:{"verdict":"unavailable"}');

    expect(env.audit.events.filter((e) => e.type === 'password.breach_check_unavailable')).toEqual([
      {
        type: 'password.breach_check_unavailable',
        userId: env.userId,
        data: { accepted: true, at: 'login' },
        meta: meta(),
      },
    ]);

    expect(env.onBreachedPassword).not.toHaveBeenCalled();
    expect(breachMails(env)).toEqual([]);
  });

  it('leaves the write path as it was: no user id, no `at`, its own metric', async () => {
    const counted: string[] = [];
    const logger = recordingLogger();

    const env = setup({
      password: {
        hasher: plainHasher(),
        breachCheck: async () => 'unavailable',
        breachCheckAtLogin: true,
      },
      metrics: { count: (name, labels) => counted.push(`${name}:${JSON.stringify(labels ?? {})}`) },
      logger,
    });

    await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
    await env.auth.flush();

    expect(env.audit.events.filter((e) => e.type === 'password.breach_check_unavailable')).toEqual([
      { type: 'password.breach_check_unavailable', data: { accepted: true }, meta: meta() },
    ]);

    expect(counted).toContain('auth_breach_check:{"verdict":"unavailable"}');
    expect(counted.filter((c) => c.startsWith('auth_login_breach_check'))).toEqual([]);

    expect(logger.warn).toHaveBeenCalledWith(
      'Breached-password check unavailable; accepting the password unchecked',
    );
  });

  it('logs a failing hook and still runs the next hook and the mail', async () => {
    const second = vi.fn();

    const env = await app({
      overrides: {
        hooks: {
          onBreachedPassword: [
            () => {
              throw new Error('flag store down');
            },
            second,
          ],
        },
      },
    });

    expect((await env.login()).ok).toBe(true);

    expect(env.logger.error).toHaveBeenCalledWith('onBreachedPassword hook failed', {
      userId: env.userId,
      error: 'flag store down',
    });

    expect(second).toHaveBeenCalledTimes(1);
    expect(breachMails(env)).toHaveLength(1);
  });

  it('does not let a hung hook hold the mail back', async () => {
    const env = await app({
      overrides: { hooks: { onBreachedPassword: () => new Promise<void>(() => undefined) } },
    });

    await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    for (let i = 0; i < 5; i++) await new Promise((resolve) => setTimeout(resolve, 5));

    expect(breachMails(env)).toHaveLength(1);
  });

  it('keys the marker on the hash stored after the login, so a hash upgrade sends no second mail', async () => {
    let version = 1;

    const hasher = {
      hash: (password: string) => plainHasher(version).hash(password),
      verify: (hash: string, password: string) => plainHasher().verify(hash, password),
      needsRehash: (hash: string) => plainHasher(version).needsRehash(hash),
    };

    const env = await app({
      overrides: {
        password: {
          hasher,
          breachCheck: async (_password: string) => (version === 1 ? 'clean' : 'breached'),
          breachCheckAtLogin: true,
        },
      },
    });

    // New parameters: the next login rehashes, then the check finds the password listed.
    version = 2;
    await env.login();
    await env.login();

    expect(env.audit.events.map((e) => e.type)).toContain('password.rehashed');
    expect(breachMails(env)).toHaveLength(1);
  });

  it('keeps the hash it had when the rehash fails, and logs the failure', async () => {
    let version = 1;

    const hasher = {
      hash: async (password: string) => {
        if (version === 2) throw new Error('hasher down');

        return plainHasher(version).hash(password);
      },
      verify: (hash: string, password: string) => plainHasher().verify(hash, password),
      needsRehash: (hash: string) => plainHasher(version).needsRehash(hash),
    };

    const env = await app({
      overrides: {
        password: {
          hasher,
          breachCheck: async (_password: string) => (version === 1 ? 'clean' : 'breached'),
          breachCheckAtLogin: true,
        },
      },
    });

    version = 2;
    await env.login();
    await env.login();

    expect(env.logger.warn).toHaveBeenCalledWith('Password rehash failed', {
      userId: env.userId,
      error: 'hasher down',
    });

    expect(breachMails(env)).toHaveLength(1);
  });

  it('keeps the hash it had when the rehash stores nothing', async () => {
    let version = 1;

    const hasher = {
      hash: (password: string) => plainHasher(version).hash(password),
      verify: (hash: string, password: string) => plainHasher().verify(hash, password),
      needsRehash: (hash: string) => plainHasher(version).needsRehash(hash),
    };

    const env = await app({
      overrides: {
        password: {
          hasher,
          breachCheck: async (_password: string) => (version === 1 ? 'clean' : 'breached'),
          breachCheckAtLogin: true,
        },
      },
    });

    const stored = (await env.stores.users.findCredentialByEmail(EMAIL as never))?.passwordHash;
    const keys: string[] = [];
    const increment = env.stores.counters.increment.bind(env.stores.counters);

    env.stores.counters.increment = async (key, windowMs) => (
      keys.push(key),
      increment(key, windowMs)
    );

    env.stores.users.setPasswordHash = async () => false;
    version = 2;
    await env.login();

    const { sha256Hex } = await import('../../src/crypto/hash');

    expect(keys).toContain(`bpn:${sha256Hex(`breach-notice:${env.userId}:${stored ?? ''}`)}`);
  });

  it('fails open on a checker that throws at login, logging the error class, never its message', async () => {
    class LookupError extends Error {
      override name = 'LookupError';
    }

    for (const [thrown, name] of [
      [new LookupError(`98DEC ${PASSWORD}`), 'LookupError'],
      [`98DEC ${PASSWORD}`, 'string'],
    ] as const) {
      const env = await app({ verdict: 'clean' });

      env.breachCheck.mockImplementation(async () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error -- a checker that throws a bare value
        throw thrown;
      });

      expect((await env.login()).ok).toBe(true);

      expect(env.logger.warn).toHaveBeenCalledWith(
        'Breached-password check unavailable at login; the sign-in went ahead',
        { userId: env.userId, error: name },
      );

      expect(JSON.stringify(env.logger.warn.mock.calls)).not.toContain('98DEC');
      expect(env.counted).toContain('auth_login_breach_check:{"verdict":"unavailable"}');
      expect(env.audit.events.map((e) => e.type)).toContain('password.breach_check_unavailable');
    }
  });

  it('fails open on a checker that throws at write time too, with the error class', async () => {
    const logger = recordingLogger();

    const env = setup({
      password: {
        hasher: plainHasher(),
        breachCheck: async () => {
          throw new TypeError(`secret ${PASSWORD}`);
        },
      },
      logger,
    });

    const answer = await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(answer.ok).toBe(true);

    expect(logger.warn).toHaveBeenCalledWith(
      'Breached-password check unavailable; accepting the password unchecked',
      { error: 'TypeError' },
    );
  });

  it('starts no hooks task when there are no hooks', async () => {
    const waitUntil = vi.fn();
    const env = await app({ overrides: { hooks: {}, background: { waitUntil } } });

    waitUntil.mockClear();
    await env.login();

    // The breach check and its audit row; the mail is sent inside the check's task.
    expect(waitUntil).toHaveBeenCalledTimes(2);
    expect(breachMails(env)).toHaveLength(1);
  });

  it('runs the hooks even when the background cap is full', async () => {
    const env = await app({ overrides: { background: { maxPending: 1 } } });

    expect((await env.login()).ok).toBe(true);
    expect(env.onBreachedPassword).toHaveBeenCalledTimes(1);
  });

  it('names the hooks task and the user when it outlives the background timeout', async () => {
    const env = await app({
      overrides: {
        background: { timeout: '20ms' },
        hooks: { onBreachedPassword: () => new Promise<void>(() => undefined) },
      },
    });

    await env.login();

    expect(env.logger.error).toHaveBeenCalledWith(
      'Background task timed out: onBreachedPassword hooks',
      { userId: env.userId, timeoutMs: 20 },
    );
  });

  it('keeps the write path refusals and their reasons', async () => {
    const env = await app();

    const refusals = await Promise.all(
      ['short', 'x'.repeat(257), 'another breached passphrase'].map((password) =>
        env.auth.register({ email: 'bob@example.com', password, meta: meta() }),
      ),
    );

    expect(refusals.map((r) => !r.ok && r.reason)).toEqual([
      'password_too_short',
      'password_over_max_length',
      'password_breached',
    ]);
  });

  it('sends no mail when the marker cannot be written, and still writes the row and runs the hooks', async () => {
    const env = await app();
    const increment = env.stores.counters.increment.bind(env.stores.counters);

    env.stores.counters.increment = async (key, windowMs) => {
      if (key.startsWith('bpn:')) throw new Error('counters down');

      return increment(key, windowMs);
    };

    expect((await env.login()).ok).toBe(true);

    expect(env.logger.error).toHaveBeenCalledWith(
      'Breach notice marker failed; the mail was not sent',
      { userId: env.userId, error: 'counters down' },
    );

    expect(breachMails(env)).toEqual([]);
    expect(env.onBreachedPassword).toHaveBeenCalledTimes(1);
    expect(env.audit.events.map((e) => e.type)).toContain('password.breached_at_login');
  });

  it('stores the marker hashed, for a year', async () => {
    const env = await app();
    const keys: [string, number][] = [];
    const increment = env.stores.counters.increment.bind(env.stores.counters);

    env.stores.counters.increment = async (key, windowMs) => {
      keys.push([key, windowMs]);

      return increment(key, windowMs);
    };

    await env.login();

    const marker = keys.filter(([key]) => key.startsWith('bpn:'));

    expect(marker).toEqual([[expect.stringMatching(/^bpn:[0-9a-f]{64}$/u), YEAR_MS]]);
    expect(marker[0]?.[0]).not.toContain(env.userId);
  });

  it('runs before a second-factor challenge, once the password counts as correct', async () => {
    const env = await app({
      overrides: {
        hooks: { loginChallenge: () => ({ challenge: 'c', methods: ['totp'] }) },
      },
    });

    const answer = await env.login();

    expect(answer.ok && answer.value.kind).toBe('challenge');
    expect(env.breachCheck).toHaveBeenCalledTimes(1);
  });

  it('never runs for a wrong password, a locked account or an account a hook refused', async () => {
    const refused = await app({
      overrides: {
        hooks: {
          beforeSessionCreate: () => ({ refuse: true, code: 'forbidden', reason: 'banned' }),
        },
      },
    });

    expect((await refused.login()).ok).toBe(false);
    expect(refused.breachCheck).not.toHaveBeenCalled();

    const env = await app();

    for (let i = 0; i < 12; i++) await env.login('wrong passphrase!');

    // Locked by now: the correct password is refused too.
    expect((await env.login()).ok).toBe(false);
    expect(env.breachCheck).not.toHaveBeenCalled();
    expect(breachMails(env)).toEqual([]);
  });

  it('needs a breach checker and a boolean', () => {
    expect(() =>
      setup({ password: { hasher: plainHasher(), breachCheck: false, breachCheckAtLogin: true } }),
    ).toThrow(new AuthConfigError('password.breachCheckAtLogin needs password.breachCheck'));

    expect(() =>
      setup({
        password: {
          hasher: plainHasher(),
          breachCheck: async () => 'clean',
          breachCheckAtLogin: 'yes' as unknown as boolean,
        },
      }),
    ).toThrow(new AuthConfigError('password.breachCheckAtLogin must be true or false'));

    expect(() =>
      setup({ password: { hasher: plainHasher(), breachCheck: false, breachCheckAtLogin: false } }),
    ).not.toThrow();
  });
});
