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

describe('readConfig secrets', () => {
  it('refuses a missing secret and one secret used twice', () => {
    expect(() => readConfig({ AUTH_SECRET: 'a'.repeat(32) })).toThrow(/Set AUTH_SECRET/u);

    expect(() => readConfig({ AUTH_SECRET: 'a'.repeat(32), CSRF_SECRET: 'a'.repeat(32) })).toThrow(
      /separate secrets/u,
    );
  });
});

describe('readConfig GitHub', () => {
  it('leaves GitHub sign-in off without credentials', () => {
    expect(readConfig(secrets).github).toBeNull();
  });

  it('turns it on with both, with the callback on the app origin', () => {
    expect(
      readConfig({
        ...secrets,
        APP_ORIGIN: 'https://app.example',
        GITHUB_CLIENT_ID: 'id',
        GITHUB_CLIENT_SECRET: 'secret',
      }).github,
    ).toEqual({
      clientId: 'id',
      clientSecret: 'secret',
      redirectUri: 'https://app.example/auth/oauth/github/callback',
    });
  });

  it('refuses one credential without the other', () => {
    expect(() => readConfig({ ...secrets, GITHUB_CLIENT_ID: 'id' })).toThrow(/both/u);
  });
});

describe('readConfig E2E_GITHUB_ORIGIN', () => {
  it('is null unless set', () => {
    expect(readConfig(secrets).githubStandIn).toBeNull();
  });

  it('is refused outside the end-to-end suite', () => {
    expect(() => readConfig({ ...secrets, E2E_GITHUB_ORIGIN: 'http://localhost:3302' })).toThrow(
      /APP_ENV=test/u,
    );
  });

  it('takes an http origin on localhost under APP_ENV=test', () => {
    expect(
      readConfig({ ...secrets, APP_ENV: 'test', E2E_GITHUB_ORIGIN: 'http://localhost:3302/' })
        .githubStandIn,
    ).toBe('http://localhost:3302');
  });

  it.each(['https://localhost:3302', 'http://evil.example', 'http://localhost.evil.example'])(
    'refuses %s',
    (origin) => {
      expect(() => readConfig({ ...secrets, APP_ENV: 'test', E2E_GITHUB_ORIGIN: origin })).toThrow(
        /http origin on localhost/u,
      );
    },
  );
});
