import { describe, expect, it } from 'vitest';

import { AuthConfigError } from '../../src';
import { checkReturnTo, returnToCheck, safeReturnTo } from '../../src/http/return-to';

const ORIGIN = 'https://app.example';
const options = { origin: ORIGIN, fallback: '/home' };

describe('safeReturnTo', () => {
  it('keeps a path on the origin, with its query and fragment, normalised', () => {
    expect(safeReturnTo('/settings', options)).toBe('/settings');
    expect(safeReturnTo('/a/b/../c?x=1&y=%2F#keys', options)).toBe('/a/c?x=1&y=%2F#keys');
    expect(safeReturnTo('/café menu', options)).toBe('/caf%C3%A9%20menu');
    expect(safeReturnTo('/', options)).toBe('/');
  });

  it('returns an absolute URL on the origin as its path', () => {
    expect(safeReturnTo('https://app.example/x?y=1#z', options)).toBe('/x?y=1#z');
    expect(safeReturnTo('HTTPS://APP.EXAMPLE:443/x', options)).toBe('/x');
  });

  it('keeps an absolute URL on an allowed origin whole, and nothing on another', () => {
    const allowing = { ...options, allow: ['https://docs.example', 'http://localhost:3000/'] };

    expect(safeReturnTo('https://docs.example/guide?q=1#a', allowing)).toBe(
      'https://docs.example/guide?q=1#a',
    );

    expect(safeReturnTo('http://localhost:3000/x', allowing)).toBe('http://localhost:3000/x');
    expect(safeReturnTo('https://docs.example:8443/', allowing)).toBe('/home');
    expect(safeReturnTo('http://docs.example/', allowing)).toBe('/home');
    expect(safeReturnTo('https://localhost:3000/x', allowing)).toBe('/home');
  });

  it('gives the fallback for anything that is not a string or is empty', () => {
    for (const value of [undefined, null, 42, ['/a'], { toString: () => '/a' }, ''])
      expect(safeReturnTo(value, options)).toBe('/home');
  });

  it('gives the fallback for a value over the length limit, and keeps one at it', () => {
    const at = `/${'a'.repeat(1023)}`;

    expect(safeReturnTo(at, options)).toBe(at);
    expect(safeReturnTo(`${at}a`, options)).toBe('/home');
  });

  it('refuses surrounding whitespace, which the parser would strip', () => {
    for (const value of [' //evil.example', '/settings ', ' /settings', ' /settings'])
      expect(safeReturnTo(value, options), JSON.stringify(value)).toBe('/home');
  });

  it('refuses a control character or DEL anywhere, and keeps other characters', () => {
    for (const value of ['/a\u0000b', '/a\u001fb', '/a\u007fb', '/a\u0085b', '/a\u009fb'])
      expect(safeReturnTo(value, options), JSON.stringify(value)).toBe('/home');

    expect(safeReturnTo('/a\u00a0b', options)).toBe('/a%C2%A0b');
  });

  it('refuses a path with a leading // after normalising, or an encoded slash, backslash, percent or control', () => {
    for (const value of [
      'https://app.example//evil.example',
      '/a/..//evil.example',
      '/%2f%2fevil.example',
      '/%5Cevil.example',
      '/%252f%252fevil.example',
      '/a%09b',
      '/a%7Fb',
    ])
      expect(safeReturnTo(value, options), value).toBe('/home');

    // In the query or the fragment they stay: the browser never reads a host there.
    expect(safeReturnTo('/a?next=%2F%2Fevil.example#%5C', options)).toBe(
      '/a?next=%2F%2Fevil.example#%5C',
    );
  });

  it('refuses an absolute URL the parser cannot read', () => {
    expect(safeReturnTo('https://exa mple.com/', options)).toBe('/home');
    expect(safeReturnTo('https://[::1/', options)).toBe('/home');
  });

  it('refuses user info, even an empty one', () => {
    for (const value of [
      'https://app.example@evil.example/',
      'https://user:pass@app.example/',
      'https://@app.example/',
      'https://:@app.example/',
    ])
      expect(safeReturnTo(value, options), value).toBe('/home');
  });

  it('accepts a fallback on an allowed origin, and returns it whole', () => {
    expect(
      safeReturnTo('//evil.example', {
        origin: ORIGIN,
        allow: ['https://docs.example'],
        fallback: 'https://docs.example/start',
      }),
    ).toBe('https://docs.example/start');
  });

  it('normalises a same-origin absolute fallback to its path', () => {
    expect(safeReturnTo(null, { origin: ORIGIN, fallback: 'https://app.example/home' })).toBe(
      '/home',
    );
  });
});

describe('returnToCheck', () => {
  it('checks the options once and every value after', () => {
    const check = returnToCheck({ origin: `${ORIGIN}/`, fallback: '/home' });

    expect(check('/a')).toBe('/a');
    expect(check('//evil.example')).toBe('/home');
  });

  it('refuses options that are missing or not an object', () => {
    for (const bad of [undefined, null, 'https://app.example'])
      expect(() => returnToCheck(bad as never)).toThrow(AuthConfigError);
  });

  it('refuses an origin that is not a plain http or https origin', () => {
    for (const origin of [
      undefined,
      42,
      'app.example',
      'not a url',
      'ftp://app.example',
      'javascript:alert(1)',
      'https://user@app.example',
      'https://user:pw@app.example',
      'https://app.example/path',
      'https://app.example/?q',
      'https://app.example/#h',
    ])
      expect(() => returnToCheck({ origin, fallback: '/' } as never), String(origin)).toThrow(
        /returnTo: origin must be an http or https origin/u,
      );
  });

  it('refuses an allow list that is not a list of plain origins', () => {
    expect(() => returnToCheck({ ...options, allow: 'https://docs.example' as never })).toThrow(
      'returnTo: allow must be a list of origins',
    );

    expect(() => returnToCheck({ ...options, allow: ['https://docs.example/path'] })).toThrow(
      /returnTo: allow must be an http or https origin/u,
    );
  });

  it('refuses a missing fallback, or one that would itself be refused', () => {
    for (const fallback of [undefined, '', '//evil.example', 'https://evil.example/', 'home'])
      expect(() => returnToCheck({ origin: ORIGIN, fallback } as never), String(fallback)).toThrow(
        /returnTo: fallback is required/u,
      );
  });

  it('never echoes the refused value in an error', () => {
    expect(() => returnToCheck({ origin: 'https://secret@app.example', fallback: '/' })).toThrow(
      expect.objectContaining({ message: expect.not.stringContaining('secret') as unknown }),
    );
  });
});

describe('checkReturnTo, paths only', () => {
  it('refuses an absolute URL on the origin, and keeps a path', () => {
    const none = new Set<string>();

    expect(checkReturnTo('https://app.example/x', ORIGIN, none, true)).toBeNull();
    expect(checkReturnTo('/x?y', ORIGIN, none, true)?.href).toBe('https://app.example/x?y');
  });
});
