import { describe, expect, it } from 'vitest';
import { checkedLocation } from '../src/app/auth/redirect';

describe('checkedLocation', () => {
  it('lets a path on the site through, query and fragment included', () => {
    expect(checkedLocation('/')).toBe('/');
    expect(checkedLocation('/account?linked=github')).toBe('/account?linked=github');
    expect(checkedLocation('/two-factor#abc')).toBe('/two-factor#abc');
  });

  it('lets an absolute URL through only on an allowed origin, without credentials', () => {
    const url = 'https://github.com/login/oauth/authorize?client_id=x&state=y';
    const origins = ['https://github.com', 'http://localhost:3302'];

    expect(checkedLocation(url, origins)).toBe(url);

    expect(checkedLocation('HTTP://localhost:3302/login/oauth/authorize', origins)).toBe(
      'HTTP://localhost:3302/login/oauth/authorize',
    );
  });

  it.each([
    ['https://evil.com/', ['https://github.com']],
    ['https://evil.com/', []],
    ['https://github.com.evil.com/login', ['https://github.com']],
    ['http://github.com/login', ['https://github.com']],
    ['https://github.com@evil.com/', ['https://github.com']],
    ['https://user:pass@github.com/', ['https://github.com']],
    ['https://github.com:8443/', ['https://github.com']],
  ])('refuses %s outside the allowed origins %j', (url, origins) => {
    expect(() => checkedLocation(url, origins)).toThrow(/Refusing a redirect/u);
  });

  it.each([
    '//evil.com',
    '/\\evil.com',
    '/\t/evil.com',
    '/\n/evil.com',
    '@evil.com',
    'evil.com',
    '',
    'javascript:alert(1)',
  ])('refuses %j', (location) => {
    expect(() => checkedLocation(location)).toThrow(/Refusing a redirect/u);
  });
});
