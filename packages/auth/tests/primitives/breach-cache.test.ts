import { sha1 } from '@oslojs/crypto/sha1';
import { encodeHexUpperCase } from '@oslojs/encoding';
import { describe, expect, it, vi } from 'vitest';

import { AuthConfigError } from '../../src';
import { pwnedPasswords, type PwnedPasswordsOptions } from '../../src/password/breach';
import { manualClock } from '../../src/testing';

const digest = (password: string) => encodeHexUpperCase(sha1(new TextEncoder().encode(password)));
const prefixOf = (password: string) => digest(password).slice(0, 5);
const suffixOf = (password: string) => digest(password).slice(5);

/** Passwords whose SHA-1 prefixes all differ, so each is its own cache entry. */
function distinctPrefixes(count: number): string[] {
  const seen = new Set<string>();
  const found: string[] = [];

  for (let i = 0; found.length < count; i++) {
    const password = `password ${i}`;
    const prefix = prefixOf(password);

    if (seen.has(prefix)) continue;

    seen.add(prefix);
    found.push(password);
  }

  return found;
}

/** A checker whose every check asks for the cache, as the check at login does. */
function cachedChecker(options: PwnedPasswordsOptions) {
  const checker = pwnedPasswords(options);

  return Object.assign((password: string) => checker(password, { cached: true }), {
    check: (password: string) => checker.check(password, { cached: true }),
  });
}

/** Two passwords whose SHA-1 prefixes are the same. */
function samePrefix(): [string, string] {
  const byPrefix = new Map<string, string>();

  for (let i = 0; ; i++) {
    const password = `password ${i}`;
    const prefix = prefixOf(password);
    const earlier = byPrefix.get(prefix);

    if (earlier !== undefined) return [earlier, password];

    byPrefix.set(prefix, password);
  }
}

/** A fetch that lists `listed` as breached (count 3) for every prefix, and records each URL. */
function rangeApi(listed: readonly string[] = []) {
  const urls: string[] = [];

  const fetch = vi.fn(async (url: string | URL | Request) => {
    urls.push(url as string);

    return new Response(
      [...listed.map((p) => `${suffixOf(p)}:3`), `${'0'.repeat(35)}:0`].join('\r\n'),
    );
  });

  return { fetch: fetch as unknown as typeof globalThis.fetch, urls };
}

const HOUR = 3_600_000;

describe('pwnedPasswords range cache', () => {
  it('asks the API once per prefix within the hour, for every password sharing it', async () => {
    const clock = manualClock(0);
    const api = rangeApi(['password']);
    const checker = cachedChecker({ fetch: api.fetch, clock });

    expect(await checker('password')).toBe('breached');
    expect(await checker('password')).toBe('breached');

    expect(api.urls).toEqual(['https://api.pwnedpasswords.com/range/5BAA6']);
  });

  it('answers a different password with the same prefix from the cached range', async () => {
    const clock = manualClock(0);
    const [first, second] = samePrefix();
    const api = rangeApi([first]);
    const checker = cachedChecker({ fetch: api.fetch, clock });

    expect(await checker(first)).toBe('breached');
    // Same prefix, a suffix the range does not list.
    expect(await checker(second)).toBe('clean');
    expect(api.fetch).toHaveBeenCalledTimes(1);
  });

  it('keeps an answer for one hour by default, then asks again', async () => {
    const clock = manualClock(0);
    const api = rangeApi();
    const checker = cachedChecker({ fetch: api.fetch, clock });

    await checker('password');
    clock.advance(HOUR - 1);
    await checker('password');
    expect(api.fetch).toHaveBeenCalledTimes(1);

    clock.advance(1);
    await checker('password');
    expect(api.fetch).toHaveBeenCalledTimes(2);

    // The new answer is kept from when it was fetched.
    clock.advance(HOUR - 1);
    await checker('password');
    expect(api.fetch).toHaveBeenCalledTimes(2);
  });

  it('takes its own lifetime', async () => {
    const clock = manualClock(0);
    const api = rangeApi();
    const checker = cachedChecker({ fetch: api.fetch, clock, cache: { ttlMs: 10 } });

    await checker('password');
    clock.advance(9);
    await checker('password');
    expect(api.fetch).toHaveBeenCalledTimes(1);

    clock.advance(1);
    await checker('password');
    expect(api.fetch).toHaveBeenCalledTimes(2);
  });

  it('holds 256 prefixes by default and pushes the oldest out first', async () => {
    const clock = manualClock(0);
    const passwords = distinctPrefixes(257);
    const api = rangeApi();
    const checker = cachedChecker({ fetch: api.fetch, clock });

    for (const password of passwords.slice(0, 256)) await checker(password);

    // All 256 are still held.
    for (const password of passwords.slice(0, 256)) await checker(password);

    expect(api.fetch).toHaveBeenCalledTimes(256);

    // The 257th pushes the first out, and only the first.
    await checker(passwords[256] ?? '');
    await checker(passwords[1] ?? '');
    expect(api.fetch).toHaveBeenCalledTimes(257);

    await checker(passwords[0] ?? '');
    expect(api.fetch).toHaveBeenCalledTimes(258);
  });

  it('takes its own size, and a prefix fetched again does not push another out', async () => {
    const clock = manualClock(0);
    const [a = '', b = '', c = ''] = distinctPrefixes(3);
    const api = rangeApi();

    const checker = cachedChecker({
      fetch: api.fetch,
      clock,
      cache: { maxEntries: 2, ttlMs: 10 },
    });

    await checker(a);
    clock.advance(5);
    await checker(b);
    clock.advance(5);

    // a lapsed: fetched again and stored again, with b still held.
    await checker(a);
    await checker(b);
    expect(api.fetch).toHaveBeenCalledTimes(3);

    // c pushes out b, the oldest entry now.
    await checker(c);
    await checker(a);
    expect(api.fetch).toHaveBeenCalledTimes(4);

    await checker(b);
    expect(api.fetch).toHaveBeenCalledTimes(5);
  });

  it('never keeps an answer it could not read', async () => {
    const clock = manualClock(0);

    const answers = [
      new Response('', { status: 503 }),
      new Response('<html>captive portal</html>'),
      new Response(`${suffixOf('password')}:3`),
    ];

    const fetch = vi.fn(async () => answers.shift() ?? new Response(''));
    const checker = cachedChecker({ fetch: fetch as unknown as typeof globalThis.fetch, clock });

    expect(await checker('password')).toBe('unavailable');
    expect(await checker('password')).toBe('unavailable');
    expect(await checker('password')).toBe('breached');
    expect(await checker('password')).toBe('breached');
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it('never reads or fills the cache for a check that does not ask for it, as at write time', async () => {
    const clock = manualClock(0);
    const api = rangeApi(['password']);
    const checker = pwnedPasswords({ fetch: api.fetch, clock });

    // Not filled by a plain check...
    expect(await checker('password')).toBe('breached');
    expect(await checker.check('password', { cached: true })).toEqual({ verdict: 'breached' });
    expect(api.fetch).toHaveBeenCalledTimes(2);

    // ...and not read by one, with the prefix cached.
    expect(await checker('password')).toBe('breached');
    expect(await checker.check('password')).toEqual({ verdict: 'breached' });
    expect(await checker('password', { cached: false })).toBe('breached');
    expect(api.fetch).toHaveBeenCalledTimes(5);

    expect(await checker('password', { cached: true })).toBe('breached');
    expect(api.fetch).toHaveBeenCalledTimes(5);
  });

  it('reads a body over a million characters as no answer, and keeps nothing', async () => {
    const suffix = suffixOf('password');
    const line = `${suffix}:3\r\n`;
    const huge = line.repeat(Math.ceil(1_000_001 / line.length));
    const fit = `${line.repeat(Math.floor(1_000_000 / line.length) - 1)}${'0'.repeat(35)}:0`;
    const answers = [huge, fit];
    const fetch = vi.fn(async () => new Response(answers.shift() ?? ''));
    const checker = cachedChecker({ fetch });

    expect(await checker.check('password')).toEqual({
      verdict: 'unavailable',
      reason: 'unparsable-body',
    });

    expect(await checker('password')).toBe('breached');
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('reads a body of exactly a million characters as an answer', async () => {
    const pad = `${'0'.repeat(35)}:0\n`;
    const head = `${suffixOf('password')}:3\n`;
    const body = `${head}${pad.repeat(Math.floor((1_000_000 - head.length) / pad.length))}`;
    const exact = body + ' '.repeat(1_000_000 - body.length);

    expect(exact).toHaveLength(1_000_000);

    expect(await pwnedPasswords({ fetch: async () => new Response(exact) })('password')).toBe(
      'breached',
    );
  });

  it('asks every time with the cache off', async () => {
    const api = rangeApi();
    const checker = cachedChecker({ fetch: api.fetch, cache: false });

    await checker('password');
    await checker('password');

    expect(api.fetch).toHaveBeenCalledTimes(2);
  });

  it('caches with defaults when the option is null, on the system clock', async () => {
    const api = rangeApi();
    const checker = cachedChecker({ fetch: api.fetch, cache: null as unknown as false });

    await checker('password');
    await checker('password');

    expect(api.fetch).toHaveBeenCalledTimes(1);
  });

  it('reads the time from the system clock by default', async () => {
    vi.useFakeTimers({ now: 0 });

    try {
      const api = rangeApi();
      const checker = cachedChecker({ fetch: api.fetch });

      await checker('password');
      vi.setSystemTime(HOUR - 1);
      await checker('password');
      expect(api.fetch).toHaveBeenCalledTimes(1);

      vi.setSystemTime(HOUR);
      await checker('password');
      expect(api.fetch).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it('matches a whole listed suffix only, never one spread over two entries', async () => {
    const suffix = suffixOf('password');
    // The end of one listed suffix and the start of the next spell `suffix`.
    const body = `${'A'.repeat(18)}${suffix.slice(0, 17)}:2\r\n${suffix.slice(17)}${'B'.repeat(17)}:2`;
    const fetch = async () => new Response(body);

    expect(await pwnedPasswords({ fetch }).check('password')).toEqual({ verdict: 'clean' });
  });

  it('counts a prefix fetched by two checks at once as one entry', async () => {
    const clock = manualClock(0);
    const [a = '', b = ''] = distinctPrefixes(2);
    const api = rangeApi();
    const checker = cachedChecker({ fetch: api.fetch, clock, cache: { maxEntries: 2 } });

    await checker(b);
    await Promise.all([checker(a), checker(a)]);
    expect(api.fetch).toHaveBeenCalledTimes(3);

    // b is still held: the second store of a replaced the first.
    await checker(b);
    expect(api.fetch).toHaveBeenCalledTimes(3);
  });

  it('reads lines split by a bare newline and padded with spaces', async () => {
    const suffix = suffixOf('password');
    const body = `${'0'.repeat(35)}:0\n  ${suffix.toLowerCase()}:4  \n${'1'.repeat(35)}:2`;

    expect(await pwnedPasswords({ fetch: async () => new Response(body) })('password')).toBe(
      'breached',
    );
  });

  it.each([
    ['text before the suffix', (suffix: string) => `Z${suffix}:3`],
    ['text after the count', (suffix: string) => `${suffix}:3Z`],
  ])('reads a line with %s as no answer, and keeps nothing', async (_name, line) => {
    const fetch = vi.fn(async () => new Response(line(suffixOf('password'))));
    const checker = cachedChecker({ fetch });

    expect(await checker.check('password')).toEqual({
      verdict: 'unavailable',
      reason: 'unparsable-body',
    });

    await checker('password');
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('reports every check to onResult, cached or not', async () => {
    const onResult = vi.fn();
    const checker = cachedChecker({ fetch: rangeApi(['password']).fetch, onResult });

    await checker('password');
    await checker('password');

    expect(onResult.mock.calls).toEqual([[{ verdict: 'breached' }], [{ verdict: 'breached' }]]);
  });

  it.each([
    [{ cache: 'yes' }, 'pwnedPasswords: cache must be an object or false'],
    [{ cache: true }, 'pwnedPasswords: cache must be an object or false'],
    [{ cache: { ttlMs: 0 } }, 'pwnedPasswords: cache.ttlMs must be a number above zero'],
    [
      { cache: { maxEntries: 0 } },
      'pwnedPasswords: cache.maxEntries must be a whole number of at least 1',
    ],
    [
      { cache: { maxEntries: 1.5 } },
      'pwnedPasswords: cache.maxEntries must be a whole number of at least 1',
    ],
    [{ clock: {} }, 'pwnedPasswords: clock must be a clock with now()'],
    [{ clock: 'system' }, 'pwnedPasswords: clock must be a clock with now()'],
  ])('refuses %j at startup', (options, message) => {
    expect(() => pwnedPasswords(options as never)).toThrow(new AuthConfigError(message));
  });

  it('takes a clock, a null clock and an empty cache object', () => {
    expect(() => pwnedPasswords({ clock: manualClock(0), cache: {} })).not.toThrow();
    expect(() => pwnedPasswords({ clock: null as never })).not.toThrow();
  });
});
