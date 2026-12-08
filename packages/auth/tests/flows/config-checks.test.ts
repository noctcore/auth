/**
 * Option values that arrive from the environment as strings ("false") or as
 * `Number(undefined)` (NaN) are refused when createAuth starts: read by
 * truthiness or compared with `>`, each would quietly turn a check off.
 */
import { describe, expect, it } from 'vitest';
import { AuthConfigError, DEFAULT_DOOR_LIMITS } from '../../src';
import { plainHasher } from '../../src/testing';
import { meta, PASSWORD, setup } from './setup';

const NOT_BOOLEANS = ['false', 'true', 0, 1] as const;
const NOT_COUNTS = [Number.NaN, 0, -1, 1.5, Number.POSITIVE_INFINITY, '5'] as const;

type Overrides = Parameters<typeof setup>[0];

/** Nests `value` under a dotted path: `at('a.b', 1)` is `{ a: { b: 1 } }`. */
function at(path: string, value: unknown): Overrides {
  return path
    .split('.')
    .reduceRight<unknown>((inner, key) => ({ [key]: inner }), value) as Overrides;
}

describe('boolean options', () => {
  const options: [path: string, valid: Overrides][] = [
    ['registration.revealExisting', { registration: { revealExisting: true } }],
    ['registration.autoLogin', { registration: { revealExisting: true, autoLogin: true } }],
    ['passwordReset.markEmailVerified', { passwordReset: { markEmailVerified: false } }],
    ['session.cookie.secure', { session: { cookie: { secure: false } } }],
    ['throttle.lockout.revealLocked', { throttle: { lockout: { revealLocked: true } } }],
  ];

  it.each(options)('refuses %s unless it is true or false', (path, valid) => {
    for (const value of NOT_BOOLEANS) {
      expect(() => setup(at(path, value))).toThrow(AuthConfigError);
      expect(() => setup(at(path, value))).toThrow(`${path} must be true or false`);
    }

    expect(() => setup(valid)).not.toThrow();
    expect(() => setup(at(path, null))).not.toThrow();
  });

  it('refuses throttle.lockout.permanent.trustedDevices unless it is true or false', () => {
    const lockout = (trustedDevices: unknown) => () =>
      setup({
        throttle: { lockout: { permanent: { afterLocks: 1, trustedDevices } as never } },
      });

    for (const value of NOT_BOOLEANS) {
      expect(lockout(value)).toThrow(
        'throttle.lockout.permanent.trustedDevices must be true or false',
      );
    }

    expect(lockout(false)).not.toThrow();
    expect(lockout(undefined)).not.toThrow();
  });

  it('refuses the string "false" for revealExisting, so sign-up never answers email_in_use by mistake', () => {
    expect(() => setup({ registration: { revealExisting: 'false' as never } })).toThrow(
      'registration.revealExisting must be true or false',
    );
  });
});

describe('maxAttempts', () => {
  for (const path of [
    'emailVerification.maxAttempts',
    'passwordReset.maxAttempts',
    'emailChange.maxAttempts',
  ]) {
    it(`refuses a ${path} that is not a whole number of at least 1`, () => {
      for (const value of NOT_COUNTS) {
        expect(() => setup(at(path, value))).toThrow(
          `${path} must be a whole number of at least 1`,
        );
      }

      expect(() => setup(at(path, 1))).not.toThrow();
      expect(() => setup(at(path, null))).not.toThrow();
    });
  }
});

describe('lockout rules', () => {
  for (const rule of ['perAccountIp', 'perAccount', 'perDevice']) {
    const path = `throttle.lockout.${rule}`;

    it(`refuses a ${path}.limit that is not a whole number of at least 1`, () => {
      for (const limit of NOT_COUNTS) {
        expect(() => setup(at(path, { limit, window: '15m' }))).toThrow(
          `${path}.limit must be a whole number of at least 1`,
        );
      }

      expect(() => setup(at(path, { limit: 1, window: '15m' }))).not.toThrow();
    });

    it(`refuses a zero ${path}.window`, () => {
      expect(() => setup(at(path, { limit: 5, window: 0 }))).toThrow(
        `${path}.window must be longer than zero`,
      );
    });
  }

  for (const key of ['baseLock', 'maxLock']) {
    it(`refuses a zero throttle.lockout.${key}`, () => {
      expect(() => setup(at(`throttle.lockout.${key}`, 0))).toThrow(
        `throttle.lockout.${key} must be longer than zero`,
      );

      expect(() => setup(at(`throttle.lockout.${key}`, '1m'))).not.toThrow();
    });
  }
});

describe('door rules', () => {
  it('refuses a door limit that is not a whole number of at least 1, or a missing one', () => {
    for (const limit of [...NOT_COUNTS, undefined]) {
      expect(() =>
        setup({ throttle: { doors: { login: { limit, window: '1m' } as never } } }),
      ).toThrow('throttle.doors.login.limit must be a whole number of at least 1');
    }
  });

  it('refuses a zero door window', () => {
    expect(() => setup({ throttle: { doors: { register: { limit: 3, window: 0 } } } })).toThrow(
      'throttle.doors.register.window must be longer than zero',
    );
  });

  it('refuses a door window that is missing or not a duration', () => {
    for (const window of [undefined, Number.NaN, 'soon'])
      expect(() =>
        setup({ throttle: { doors: { login: { limit: 3, window } as never } } }),
      ).toThrow('throttle.doors.login.window must be a duration');
  });

  it('boots with a null door rule and gives that door its default limit', async () => {
    const { auth } = setup({ throttle: { doors: { login: null as never } } });
    const codes: (string | false)[] = [];

    // Different addresses, so only the door's own budget (10 per minute) refuses.
    for (let i = 0; i < DEFAULT_DOOR_LIMITS.login.limit + 1; i += 1) {
      const result = await auth.login({
        email: `u${i}@example.com`,
        password: PASSWORD,
        meta: meta(),
      });

      codes.push(!result.ok && result.code);
    }

    expect(codes.at(-2)).toBe('invalid_credentials');
    expect(codes.at(-1)).toBe('rate_limited');
  });

  it('accepts a whole-number door rule', () => {
    expect(() =>
      setup({ throttle: { doors: { login: { limit: 1, window: '1s' } } } }),
    ).not.toThrow();
  });

  it('refuses a door mode that is not enforce or log', () => {
    for (const mode of ['off', 'LOG', true, 1]) {
      expect(() =>
        setup({ throttle: { doors: { login: { limit: 3, window: '1m', mode } as never } } }),
      ).toThrow("throttle.doors.login.mode must be 'enforce' or 'log'");
    }

    for (const mode of ['enforce', 'log', undefined, null])
      expect(() =>
        setup({ throttle: { doors: { login: { limit: 3, window: '1m', mode } as never } } }),
      ).not.toThrow();
  });

  it('enforces every door by default, the two daily budgets included', async () => {
    expect(Object.values(DEFAULT_DOOR_LIMITS).filter((rule) => rule.mode !== undefined)).toEqual(
      [],
    );

    const { auth } = setup({ throttle: { doors: { 'login-daily': { limit: 1, window: '24h' } } } });
    const reasons: (string | false)[] = [];

    for (let i = 0; i < 2; i++) {
      const answer = await auth.login({
        email: `u${i}@example.com`,
        password: PASSWORD,
        meta: meta('203.0.113.9'),
      });

      reasons.push(!answer.ok && answer.reason);
    }

    expect(reasons).toEqual(['unknown_user', 'ip_daily_budget']);
  });

  it('refuses a key that names no door, and lists the doors', () => {
    // The list runs through every door, the daily budgets last.
    const doors = 'login, register, password-reset-request,';

    // A well-formed rule under a misspelt key would never be read, so the door
    // it meant would keep its default: refused, as null and undefined are.
    for (const rule of [
      { limit: 300, window: '24h' },
      { limit: 0, window: '24h' },
      null,
      undefined,
    ])
      expect(() => setup({ throttle: { doors: { login_daily: rule } as never } })).toThrow(
        `throttle.doors.login_daily is not a door; the doors are ${doors}`,
      );

    expect(() => setup({ throttle: { doors: { login_daily: null } as never } })).toThrow(
      /, login-daily, register-daily$/,
    );

    // Null or undefined under a real door keeps its default.
    for (const rule of [null, undefined])
      expect(() => setup({ throttle: { doors: { login: rule } as never } })).not.toThrow();
  });

  it('refuses a daily budget window under a minute', () => {
    for (const door of ['login-daily', 'register-daily'] as const) {
      expect(() => setup({ throttle: { doors: { [door]: { limit: 5, window: '59s' } } } })).toThrow(
        `throttle.doors.${door}.window must be at least 1m on a daily budget`,
      );

      expect(() =>
        setup({ throttle: { doors: { [door]: { limit: 5, window: '1m' } } } }),
      ).not.toThrow();
    }

    // The burst doors take any window.
    expect(() =>
      setup({ throttle: { doors: { login: { limit: 5, window: '10s' } } } }),
    ).not.toThrow();
  });

  it('enforces a door the app puts in enforce mode, and logs one it puts in log mode', async () => {
    const enforced = setup({ throttle: { doors: { register: { limit: 1, window: '1m' } } } });

    const logged = setup({
      throttle: { doors: { register: { limit: 1, window: '1m', mode: 'log' } } },
    });

    const twice = async (t: ReturnType<typeof setup>) => {
      await t.auth.register({ email: 'a@example.com', password: PASSWORD, meta: meta() });

      const second = await t.auth.register({
        email: 'b@example.com',
        password: PASSWORD,
        meta: meta(),
      });

      return second.ok || second.reason;
    };

    expect(await twice(enforced)).toBe('rate_limited:register');
    expect(await twice(logged)).toBe(true);

    expect(logged.audit.events.find((e) => e.type === 'rate_limit.logged')?.reason).toBe(
      'register',
    );
  });

  it('refuses perAddress on a door other than the two daily budgets', () => {
    expect(() =>
      setup({
        throttle: {
          doors: { login: { limit: 3, window: '1m', perAddress: { '203.0.113.9': 5 } } },
        },
      }),
    ).toThrow('throttle.doors.login.perAddress is only for login-daily and register-daily');

    // Left out as null, it is no entry at all.
    expect(() =>
      setup({
        throttle: { doors: { login: { limit: 3, window: '1m', perAddress: null } as never } },
      }),
    ).not.toThrow();
  });

  it('refuses a perAddress entry that is not an address, or whose limit is not a count', () => {
    const daily = (perAddress: unknown) => () =>
      setup({
        throttle: {
          doors: { 'login-daily': { limit: 3, window: '24h', perAddress } as never },
        },
      });

    expect(daily({ 'office.example': 5 })).toThrow(
      "throttle.doors.login-daily.perAddress: 'office.example' is not an IP address",
    );

    expect(daily({ '2001:db8::/64': 5 })).toThrow('is not an IP address');

    for (const limit of [...NOT_COUNTS, null])
      expect(daily({ '203.0.113.9': limit })).toThrow(
        "throttle.doors.login-daily.perAddress['203.0.113.9'] must be a whole number of at least 1",
      );

    expect(daily('203.0.113.9')).toThrow(
      'throttle.doors.login-daily.perAddress must map client addresses to limits',
    );

    expect(daily({ '203.0.113.9': 5, '2001:db8::1': 7 })).not.toThrow();
    expect(daily(null)).not.toThrow();
  });

  it('refuses two perAddress entries that name one caller', () => {
    const daily = (perAddress: Record<string, number>) => () =>
      setup({ throttle: { doors: { 'register-daily': { limit: 3, window: '24h', perAddress } } } });

    // Two addresses of one /64, and two spellings of one address.
    for (const pair of [
      { '2001:db8:1:2::1': 5, '2001:db8:1:2::ffff': 9 },
      { '203.0.113.9': 5, '::ffff:203.0.113.9': 9 },
    ]) {
      expect(daily(pair)).toThrow("throttle.doors.register-daily.perAddress: '");
      expect(daily(pair)).toThrow('names a caller another entry already names');
    }

    // With `ipv6Prefix: 128` the two /64 neighbours are two callers.
    expect(() =>
      setup({
        throttle: {
          ipv6Prefix: 128,
          doors: {
            'register-daily': {
              limit: 3,
              window: '24h',
              perAddress: { '2001:db8:1:2::1': 5, '2001:db8:1:2::ffff': 9 },
            },
          },
        },
      }),
    ).not.toThrow();
  });
});

describe('password policy lengths', () => {
  const withPolicy = (policy: Record<string, unknown>) => () =>
    setup({ password: { hasher: plainHasher(), breachCheck: false, policy } as never });

  it('refuses a minLength below 8 or not a whole number', () => {
    for (const minLength of [Number.NaN, 8.5, Number.POSITIVE_INFINITY, '12']) {
      expect(withPolicy({ minLength })).toThrow('password.policy.minLength must be a whole number');
    }

    expect(withPolicy({ minLength: 7 })).toThrow('password.policy.minLength must be at least 8');
  });

  it('refuses a maxLength that is not a whole number or is below minLength', () => {
    for (const maxLength of [Number.NaN, 300.5, Number.POSITIVE_INFINITY, 11]) {
      expect(withPolicy({ maxLength })).toThrow(
        'password.policy.maxLength must be a whole number of at least password.policy.minLength',
      );
    }

    expect(withPolicy({ minLength: 8, maxLength: 8 })).not.toThrow();
  });

  it('keeps the default length for a key left undefined or null', async () => {
    for (const value of [undefined, null]) {
      for (const key of ['minLength', 'maxLength'])
        expect(withPolicy({ [key]: value })).not.toThrow();

      const { auth } = withPolicy({ minLength: value, maxLength: value })();

      const short = await auth.register({
        email: 'a@example.com',
        password: 'x'.repeat(11),
        meta: meta(),
      });

      const long = await auth.register({
        email: 'b@example.com',
        password: 'x'.repeat(257),
        meta: meta(),
      });

      expect([!short.ok && short.code, !long.ok && long.code]).toEqual([
        'weak_password',
        'password_too_long',
      ]);
    }
  });
});
