import { describe, expect, it } from 'vitest';
import { readConfig } from '../src/lib/config';

const secrets = { AUTH_SECRET: 'a'.repeat(32), CSRF_SECRET: 'c'.repeat(32) };

describe('readConfig TRUST_PROXY', () => {
  it('reads a whole number of proxies', () => {
    expect(readConfig({ ...secrets, TRUST_PROXY: '0' }).trustedHops).toBe(0);
    expect(readConfig({ ...secrets, TRUST_PROXY: ' 2 ' }).trustedHops).toBe(2);
  });

  it('defaults to 0 outside production when unset', () => {
    expect(readConfig(secrets).trustedHops).toBe(0);
  });

  it('refuses an unset value in production', () => {
    expect(() => readConfig({ ...secrets, NODE_ENV: 'production' })).toThrow(/Set TRUST_PROXY/u);
  });

  it.each(['', '   ', 'one', '1.5', '-1', 'true'])(
    'refuses %j instead of reading it as 0',
    (raw) => {
      expect(() => readConfig({ ...secrets, NODE_ENV: 'production', TRUST_PROXY: raw })).toThrow(
        /TRUST_PROXY must be a whole number/u,
      );
    },
  );
});
