import { describe, expect, it } from 'vitest';
import { readConfig } from '../src/server/config';

const BASE = {
  AUTH_SECRET: 'a'.repeat(32),
  CSRF_SECRET: 'b'.repeat(32),
  TOTP_KEY: Buffer.alloc(32, 1).toString('base64'),
};

describe('readConfig', () => {
  it('reads the defaults for local development', () => {
    const config = readConfig(BASE);

    expect(config).toMatchObject({
      host: '127.0.0.1',
      port: 3200,
      origin: 'http://localhost:3200',
      trustedHops: 0,
      secureCookies: true,
      emailVerification: 'link',
      freshAuthAge: '10m',
      cleanupEveryMinutes: 10,
    });

    expect(config.totpKey).toHaveLength(32);
  });

  it('reads LISTEN_HOST and ignores an ambient HOST variable', () => {
    expect(readConfig({ ...BASE, HOST: '0.0.0.0' }).host).toBe('127.0.0.1');
    expect(readConfig({ ...BASE, HOST: '0.0.0.0', LISTEN_HOST: '0.0.0.0' }).host).toBe('0.0.0.0');
  });

  it('refuses missing or shared secrets and a short TOTP key', () => {
    expect(() => readConfig({ ...BASE, CSRF_SECRET: undefined })).toThrow(/CSRF_SECRET/u);
    expect(() => readConfig({ ...BASE, CSRF_SECRET: BASE.AUTH_SECRET })).toThrow(/separate/u);
    expect(() => readConfig({ ...BASE, TOTP_KEY: 'c2hvcnQ=' })).toThrow(/TOTP_KEY/u);
  });

  it('refuses a production server without TRUST_PROXY or with plain-HTTP cookies', () => {
    expect(() => readConfig({ ...BASE, NODE_ENV: 'production' })).toThrow(/TRUST_PROXY/u);

    expect(() =>
      readConfig({ ...BASE, NODE_ENV: 'production', TRUST_PROXY: '1', SECURE_COOKIES: 'false' }),
    ).toThrow(/SECURE_COOKIES/u);
  });

  it('refuses values that would read as something else', () => {
    expect(() => readConfig({ ...BASE, TRUST_PROXY: '' })).toThrow(/whole number/u);
    expect(() => readConfig({ ...BASE, EMAIL_VERIFICATION: 'sms' })).toThrow(/code/u);
    expect(() => readConfig({ ...BASE, FRESH_AUTH_AGE: 'ten minutes' })).toThrow(/duration/u);
  });
});
