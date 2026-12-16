/**
 * A lifetime from config that ends up in a cookie `Max-Age` is capped at 400
 * days when createAuth starts (browsers cap it there anyway). Without a cap a
 * huge value such as `'99999999999d'` serialises as `Max-Age=1e+21`, which a browser
 * discards as malformed, so the cookie would silently become a session cookie.
 */
import { describe, expect, it } from 'vitest';
import { AuthConfigError } from '../../src';
import { COOKIE_LIFETIME_CEILING_DAYS } from '../../src/shared/config-checks';
import { twoFactor } from '../../src/plugins/two-factor';
import { MemoryTwoFactorStore } from '../../src/testing';
import { testCipher } from '../two-factor/setup';
import { setup } from './setup';

type Overrides = Parameters<typeof setup>[0];

/** Nests `value` under a dotted path: `at('a.b', 1)` is `{ a: { b: 1 } }`. */
function at(path: string, value: unknown): Overrides {
  return path
    .split('.')
    .reduceRight<unknown>((inner, key) => ({ [key]: inner }), value) as Overrides;
}

const TOO_LONG = [
  `${COOKIE_LIFETIME_CEILING_DAYS + 1}d`,
  '99999999999d',
  1e18,
  400 * 86_400 + 1,
] as const;

describe('cookie lifetime ceiling', () => {
  it('has a ceiling of 400 days', () => {
    expect(COOKIE_LIFETIME_CEILING_DAYS).toBe(400);
  });

  it.each(['session.rememberMeTtl', 'session.absoluteTtl', 'throttle.lockout.deviceMaxAge'])(
    'refuses %s above the ceiling, naming the key',
    (path) => {
      for (const value of TOO_LONG) {
        const boot = () => setup(at(path, value));

        expect(boot).toThrow(AuthConfigError);
        expect(boot).toThrow(`${path} must be at most 400 days`);
      }
    },
  );

  it.each(['session.rememberMeTtl', 'session.absoluteTtl', 'throttle.lockout.deviceMaxAge'])(
    'accepts %s of exactly 400 days',
    (path) => {
      expect(() => setup(at(path, '400d'))).not.toThrow();
    },
  );

  it('refuses twoFactor trustedDevices.ttl above the ceiling, naming the key', () => {
    const store = new MemoryTwoFactorStore();
    const { cipher } = testCipher();

    const make = (ttl: unknown) => () =>
      twoFactor({
        store,
        cipher,
        issuer: 'Acme',
        trustedDevices: { ttl },
      } as Parameters<typeof twoFactor>[0]);

    for (const ttl of TOO_LONG) {
      expect(make(ttl)).toThrow(AuthConfigError);
      expect(make(ttl)).toThrow('twoFactor: trustedDevices.ttl must be at most 400 days');
    }

    expect(make('400d')).not.toThrow();
  });
});
