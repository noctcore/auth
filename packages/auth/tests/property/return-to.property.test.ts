// Properties of the return-to check (the fuzz target for open redirects).
// Whatever string arrives, the target is the fallback, a path the browser
// resolves on the configured origin from any page of it, or a URL on an
// allowed origin. A target that resolved anywhere else would be an open
// redirect through the app's own domain.
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import { returnToCheck } from '../../src/http/return-to';
import { runs } from './runs';

const ORIGIN = 'https://app.example';
const ALLOWED = 'https://docs.example';
const FALLBACK = '/home';
const check = returnToCheck({ origin: ORIGIN, allow: [ALLOWED], fallback: FALLBACK });

/** Pages the browser could be on when it follows the target. */
const PAGES = [`${ORIGIN}/`, `${ORIGIN}/a/b/c?x=1#y`, `${ALLOWED}/guide/`];

/** Pieces open-redirect payloads are built from, run together in any order. */
const piece = fc.constantFrom(
  '/',
  '//',
  '\\',
  '/\\',
  '.',
  '..',
  '%2f',
  '%2F',
  '%5c',
  '%25',
  '%2e',
  '%',
  '%%32%66',
  '%c0%af',
  '%e0%80%af',
  '%09',
  '\t',
  '\n',
  ' ',
  '。',
  '．',
  '／',
  '@',
  '#',
  '?',
  ':',
  'https:',
  'http:',
  'https://',
  'javascript:',
  'data:',
  'app.example',
  'docs.example',
  'evil.example',
  ':443',
  ':8443',
  'user:pass@',
);

/**
 * The usual shape of a payload: a scheme or a path start, dot segments,
 * slashes in some spelling, a host, then anything.
 */
const shaped = fc
  .tuple(
    fc.constantFrom('', '/', 'https://app.example', 'https:', 'https://', '\\', ' '),
    fc.array(fc.constantFrom('..', '.', '%2e%2e', 'a'), { maxLength: 3 }),
    fc.constantFrom(
      '/',
      '//',
      '///',
      '/\\',
      '\\\\',
      '/\t/',
      '%2f%2f',
      '%252f%252f',
      '\uff0f\uff0f',
    ),
    fc.constantFrom('evil.example', 'evil\u3002example', 'app.example@evil.example', ''),
    fc.array(piece, { maxLength: 3 }),
  )
  .map(([start, dots, slashes, host, rest]) =>
    [start, dots.map((d) => `/${d}`).join(''), slashes, host, ...rest].join(''),
  );

/**
 * An absolute URL with one to four slashes after the scheme, in any case,
 * and user info: the parser skips extra slashes and still reads the user info.
 */
const withUserInfo = fc
  .tuple(
    fc.constantFrom('https:', 'HTTPS:', 'hTtPs:', 'http:', 'HTTP:'),
    fc.integer({ min: 1, max: 4 }),
    fc.constantFrom('', '@', 'user@', 'user:pass@', ':pass@', 'u:p@', 'evil.example@'),
    fc.constantFrom('docs.example', 'app.example', 'evil.example'),
    fc.constantFrom('', '/', '/x', '/x?y=1#z'),
  )
  .map(
    ([scheme, slashes, info, host, path]) => `${scheme}${'/'.repeat(slashes)}${info}${host}${path}`,
  );

const payload = fc.oneof(
  shaped,
  withUserInfo,
  fc.array(piece, { maxLength: 12 }).map((parts) => parts.join('')),
  fc.string({ unit: 'binary', maxLength: 64 }),
  fc.webUrl({ withQueryParameters: true, withFragments: true }),
);

describe('return-to check', () => {
  it('gives a target that stays on a configured origin from every page', () => {
    fc.assert(
      fc.property(payload, (value) => {
        const target = check(value);

        for (const page of PAGES) expect([ORIGIN, ALLOWED]).toContain(new URL(target, page).origin);

        // A target is a URL on the allowed origin, or a path that cannot name a host.
        expect(target.startsWith(`${ALLOWED}/`) || /^\/(?![/\\])[^\\]*$/u.test(target)).toBe(true);

        // No target carries user info, whatever the slashes before it.
        const resolved = new URL(target, ORIGIN);

        expect(resolved.username + resolved.password).toBe('');

        // Its path decodes as UTF-8: no lone `%` and no overlong byte a lax decoder reads as `/`.
        expect(() => decodeURIComponent(resolved.pathname)).not.toThrow();
      }),
      runs(),
    );
  });

  it('is stable: a target checked again is the same target', () => {
    fc.assert(
      fc.property(payload, (value) => {
        const target = check(value);

        expect(check(target)).toBe(target);
      }),
      runs(),
    );
  });

  it('keeps every plain nested path, with its query and fragment', () => {
    const word = fc.stringMatching(/^[a-z0-9_-]{1,12}$/u);

    fc.assert(
      fc.property(
        fc.array(word, { minLength: 1, maxLength: 8 }),
        fc.array(fc.tuple(word, word), { maxLength: 4 }),
        fc.option(word, { nil: undefined }),
        (segments, query, fragment) => {
          const search = query.length > 0 ? `?${query.map(([k, v]) => `${k}=${v}`).join('&')}` : '';
          const path = `/${segments.join('/')}${search}${fragment === undefined ? '' : `#${fragment}`}`;

          expect(check(path)).toBe(path);
        },
      ),
      runs(),
    );
  });
});
