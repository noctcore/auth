// Properties of the key every per-IP counter uses. If two spellings of one
// address got different keys, or two addresses in one IPv6 network did, a
// caller could pick a fresh bucket per request; if junk threw, a bad header
// could fail a request open or crash it.
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import { parseIp } from '../../src/shared/ip-address';
import { canonicalIp } from '../../src/shared/ip-canonical';
import { rateLimitIpKey } from '../../src/throttle/ip-key';
import { runs } from './runs';

/** An IPv6 address whose first 12 bytes are not the IPv4-mapped prefix. */
const v6 = fc.ipV6().filter((ip) => !/^(0{1,4}:){0,5}:?ffff:/iu.test(ip) && !ip.includes('.'));

/** The same address with every hex digit's case flipped at random. */
const shout = (ip: string, upper: readonly boolean[]) =>
  [...ip].map((c, i) => (upper[i % upper.length] ? c.toUpperCase() : c)).join('');

/** The address with each group written out in four digits and no `::`. */
function expand(ip: string): string {
  const bytes = parseIp(ip) ?? [];
  const groups: string[] = [];

  for (let i = 0; i < 16; i += 2) {
    groups.push((((bytes[i] ?? 0) << 8) | (bytes[i + 1] ?? 0)).toString(16).padStart(4, '0'));
  }

  return groups.join(':');
}

describe('canonicalIp properties', () => {
  it('writes IPv6 the way the WHATWG URL parser does (RFC 5952)', () => {
    fc.assert(
      fc.property(v6, (ip) => {
        const canonical = canonicalIp(ip);

        if (canonical?.includes('.')) return;

        expect(canonical).toBe(new URL(`http://[${ip}]/`).hostname.slice(1, -1));
      }),
      runs(),
    );
  });

  it('is idempotent and names the same bytes', () => {
    fc.assert(
      fc.property(fc.oneof(fc.ipV4(), fc.ipV6()), (ip) => {
        const canonical = canonicalIp(ip);

        expect(canonical).toBeDefined();
        expect(canonicalIp(canonical as string)).toBe(canonical);

        const before = parseIp(ip) as readonly number[];
        const after = parseIp(canonical as string) as readonly number[];

        expect(before.slice(-after.length)).toEqual(after);
      }),
      runs(),
    );
  });

  it('gives every spelling of an address one form', () => {
    fc.assert(
      fc.property(v6, fc.array(fc.boolean(), { minLength: 1 }), (ip, upper) => {
        expect(canonicalIp(shout(ip, upper))).toBe(canonicalIp(ip));
        expect(canonicalIp(expand(ip))).toBe(canonicalIp(ip));
        expect(canonicalIp(`${ip}%zone0`)).toBe(canonicalIp(ip));
      }),
      runs(),
    );
  });

  it('reads an IPv4-mapped address as the IPv4 address', () => {
    fc.assert(
      fc.property(fc.ipV4(), (ip) => {
        expect(canonicalIp(`::ffff:${ip}`)).toBe(ip);
        expect(rateLimitIpKey(`::ffff:${ip}`)).toBe(rateLimitIpKey(ip));
      }),
      runs(),
    );
  });
});

describe('rateLimitIpKey properties', () => {
  it('never throws, and keys junk apart from every address', () => {
    fc.assert(
      fc.property(fc.string(), fc.integer({ min: 32, max: 128 }), (text, prefix) => {
        const key = rateLimitIpKey(text, prefix);
        const junk = canonicalIp(text) === undefined;

        expect(/^\?[0-9a-f]{64}$/u.test(key)).toBe(junk);
        expect(key.startsWith('?')).toBe(junk);
      }),
      runs(),
    );
  });

  it('gives one key to every address in one IPv6 network', () => {
    fc.assert(
      fc.property(
        v6,
        fc.integer({ min: 32, max: 128 }),
        fc.array(fc.integer({ min: 0, max: 255 }), { minLength: 16, maxLength: 16 }),
        (ip, prefix, noise) => {
          const bytes = parseIp(ip) as readonly number[];

          // The same network bits with the host bits replaced by noise.
          const sibling = bytes.map((byte, i) => {
            const keep = Math.min(8, Math.max(0, prefix - i * 8));
            const mask = (0xff << (8 - keep)) & 0xff;

            return (byte & mask) | ((noise[i] ?? 0) & ~mask & 0xff);
          });

          const text = (b: readonly number[]) =>
            Array.from({ length: 8 }, (_, g) =>
              (((b[g * 2] ?? 0) << 8) | (b[g * 2 + 1] ?? 0)).toString(16),
            ).join(':');

          // The mapped prefix reads as IPv4 and is keyed as that instead.
          if (canonicalIp(text(sibling))?.includes('.')) return;

          expect(rateLimitIpKey(text(sibling), prefix)).toBe(rateLimitIpKey(ip, prefix));
          expect(rateLimitIpKey(ip, prefix).endsWith(`/${prefix}`)).toBe(true);
        },
      ),
      runs(),
    );
  });
});
