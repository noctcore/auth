import { describe, expect, it } from 'vitest';
import { readConfig } from '../src/lib/config';

const secrets = {
  AUTH_SECRET: 'a'.repeat(32),
  CSRF_SECRET: 'c'.repeat(32),
  TOTP_KEY: Buffer.alloc(32, 7).toString('base64'),
};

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

describe('readConfig TOTP_KEY', () => {
  it('reads 32 bytes of base64', () => {
    expect(readConfig(secrets).totpKey).toHaveLength(32);
  });

  it.each([undefined, '', Buffer.alloc(16).toString('base64')])('refuses %j', (raw) => {
    expect(() => readConfig({ ...secrets, TOTP_KEY: raw })).toThrow(/TOTP_KEY/u);
  });
});

describe('readConfig email verification and fresh auth', () => {
  it('defaults to a code and ten minutes', () => {
    const config = readConfig(secrets);

    expect(config.emailVerification).toBe('code');
    expect(config.freshAuthAge).toBe('10m');
  });

  it('takes a link and another duration', () => {
    const config = readConfig({ ...secrets, EMAIL_VERIFICATION: 'link', FRESH_AUTH_AGE: '30s' });

    expect(config.emailVerification).toBe('link');
    expect(config.freshAuthAge).toBe('30s');
  });

  it('refuses anything else', () => {
    expect(() => readConfig({ ...secrets, EMAIL_VERIFICATION: 'magic' })).toThrow(
      /EMAIL_VERIFICATION/u,
    );

    expect(() => readConfig({ ...secrets, FRESH_AUTH_AGE: 'soon' })).toThrow(/FRESH_AUTH_AGE/u);
  });
});

describe('readConfig GitHub', () => {
  it('is off without credentials', () => {
    expect(readConfig(secrets).github).toBeNull();
  });

  it('builds the callback URL from the origin', () => {
    const config = readConfig({
      ...secrets,
      APP_ORIGIN: 'https://app.example',
      GITHUB_CLIENT_ID: 'id',
      GITHUB_CLIENT_SECRET: 'secret',
    });

    expect(config.github).toEqual({
      clientId: 'id',
      clientSecret: 'secret',
      redirectUri: 'https://app.example/auth/github/callback',
    });
  });

  it('refuses half a pair', () => {
    expect(() => readConfig({ ...secrets, GITHUB_CLIENT_ID: 'id' })).toThrow(/both/u);
  });

  it('refuses the test stand-in in production', () => {
    expect(() =>
      readConfig({
        ...secrets,
        NODE_ENV: 'production',
        TRUST_PROXY: '0',
        E2E_GITHUB_ORIGIN: 'http://localhost:3103',
      }),
    ).toThrow(/E2E_GITHUB_ORIGIN/u);
  });
});
