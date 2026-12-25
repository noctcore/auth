// The proxy's redirect target: the request's own origin, a checked path.
import { AuthConfigError } from '@noctcore/auth';
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import { sameOriginLocation } from '../src/same-origin';

const request = new NextRequest('https://app.example.com/account/sessions?tab=1#frag');

describe('sameOriginLocation', () => {
  it('names the path on the request origin and drops the query and fragment', () => {
    expect(sameOriginLocation(request, '/sign-in')).toBe('https://app.example.com/sign-in');

    expect(sameOriginLocation(request, '/auth/sign-in')).toBe(
      'https://app.example.com/auth/sign-in',
    );
  });

  it('keeps the port of the request origin', () => {
    const local = new NextRequest('http://localhost:3000/account?x=1');

    expect(sameOriginLocation(local, '/sign-in')).toBe('http://localhost:3000/sign-in');
  });

  it.each([
    ['a protocol-relative path', '//evil.com'],
    ['a backslash after the slash', '/\\evil.com'],
    ['a backslash in the path', '/a\\b'],
    ['a tab after the slash', '/\t/evil.com'],
    ['a newline after the slash', '/\n/evil.com'],
    ['a carriage return', '/\r/evil.com'],
    ['a space', '/a b'],
    ['a DEL character', '/a\u007fb'],
    ['no leading slash', 'evil.com'],
    ['an absolute URL', 'https://evil.com/'],
    ['an at sign host trick', '@evil.com'],
    ['an empty path', ''],
  ])('refuses %s', (_what, path) => {
    expect(() => sameOriginLocation(request, path)).toThrow(AuthConfigError);

    expect(() => sameOriginLocation(request, path)).toThrow(
      'A redirect path must start with a single "/" and name no other host',
    );
  });

  it('refuses a result that left the request origin', () => {
    // A request whose clone is on another origin: the check that backs the
    // path rules, should a URL implementation ever read a path as a host.
    const strayed = {
      nextUrl: {
        origin: 'https://app.example.com',
        clone: () => new URL('https://evil.example/'),
      },
    } as unknown as NextRequest;

    expect(() => sameOriginLocation(strayed, '/sign-in')).toThrow(AuthConfigError);

    expect(() => sameOriginLocation(strayed, '/sign-in')).toThrow(
      'A redirect from the proxy must stay on the request origin',
    );
  });
});
