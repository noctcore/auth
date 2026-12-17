import { describe, expect, it } from 'vitest';
import { checkedLocation } from '../src/app/auth/redirect';

describe('checkedLocation', () => {
  it('lets a path on the site through, query and fragment included', () => {
    expect(checkedLocation('/')).toBe('/');
    expect(checkedLocation('/account?linked=github')).toBe('/account?linked=github');
    expect(checkedLocation('/two-factor#abc')).toBe('/two-factor#abc');
  });

  it('lets an absolute http(s) URL without credentials through', () => {
    const url = 'https://github.com/login/oauth/authorize?client_id=x&state=y';

    expect(checkedLocation(url)).toBe(url);

    expect(checkedLocation('HTTP://localhost:3302/login/oauth/authorize')).toBe(
      'HTTP://localhost:3302/login/oauth/authorize',
    );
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
    'https://user:pass@evil.com/',
    'https://user@evil.com/',
  ])('refuses %j', (location) => {
    expect(() => checkedLocation(location)).toThrow(/Refusing a redirect/u);
  });
});
