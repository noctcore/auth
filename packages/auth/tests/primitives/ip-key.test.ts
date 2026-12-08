import { describe, expect, it } from 'vitest';

import { sha256Hex } from '../../src/crypto/hash';
import { canonicalIp, sameIp } from '../../src/shared/ip-canonical';
import {
  DEFAULT_IPV6_PREFIX,
  MAX_IPV6_PREFIX,
  MIN_IPV6_PREFIX,
  rateLimitIpKey,
  resolveIpv6Prefix,
} from '../../src/throttle/ip-key';
import { AuthConfigError } from '../../src/shared/errors';

describe('canonicalIp', () => {
  it.each([
    ['203.0.113.9', '203.0.113.9'],
    ['0.0.0.0', '0.0.0.0'],
    ['255.255.255.255', '255.255.255.255'],
    ['::ffff:203.0.113.9', '203.0.113.9'],
    ['::FFFF:203.0.113.9', '203.0.113.9'],
    ['0:0:0:0:0:ffff:cb00:7109', '203.0.113.9'],
    ['::1', '::1'],
    ['0:0:0:0:0:0:0:1', '::1'],
    ['::', '::'],
    ['0:0:0:0:0:0:0:0', '::'],
    ['2001:DB8::A', '2001:db8::a'],
    ['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
    ['2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'],
    ['2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1'],
    ['2001:0:0:1:0:0:0:1', '2001:0:0:1::1'],
    ['1:0:0:2:0:0:3:4', '1::2:0:0:3:4'],
    ['1:2:3:4:5:6:7:0', '1:2:3:4:5:6:7:0'],
    ['1:2:3:4:5:6:0:0', '1:2:3:4:5:6::'],
    ['0:0:3:4:5:6:7:8', '::3:4:5:6:7:8'],
    ['fe80::1%eth0', 'fe80::1'],
    ['fe80::1%25', 'fe80::1'],
    ['::ffff:0:0', '0.0.0.0'],
    ['::1.2.3.4', '::102:304'],
    ['64:ff9b::203.0.113.9', '64:ff9b::cb00:7109'],
  ])('reads %s as %s', (text, canonical) => {
    expect(canonicalIp(text)).toBe(canonical);
  });

  it.each([
    'unknown',
    '',
    '203.0.113.9%eth0',
    '%eth0',
    '[::1]',
    '203.0.113.9:443',
    '01.2.3.4',
    '1.2.3.256',
    '1:2:3:4:5:6:7:8:9',
    ':::',
  ])('refuses %j', (text) => {
    expect(canonicalIp(text)).toBeUndefined();
  });

  it('refuses a value that is not a string without throwing', () => {
    expect(canonicalIp(undefined as never)).toBeUndefined();
    expect(canonicalIp(42 as never)).toBeUndefined();
  });
});

describe('sameIp', () => {
  it('matches every spelling of one address, and nothing else', () => {
    expect(sameIp('203.0.113.9', '::ffff:203.0.113.9')).toBe(true);
    expect(sameIp('::1', '0:0:0:0:0:0:0:1')).toBe(true);
    expect(sameIp('2001:DB8::A', '2001:db8::a%eth0')).toBe(true);
    expect(sameIp('2001:db8::a', '2001:db8::b')).toBe(false);
    expect(sameIp('203.0.113.9', '203.0.113.10')).toBe(false);
  });

  it('matches text that is not an address only to the same text', () => {
    expect(sameIp('unknown', 'unknown')).toBe(true);
    expect(sameIp('unknown', 'Unknown')).toBe(false);
    expect(sameIp('unknown', '203.0.113.9')).toBe(false);
    expect(sameIp('203.0.113.9', 'unknown')).toBe(false);
  });
});

describe('rateLimitIpKey', () => {
  it('keys IPv4 on the address, in every spelling the same', () => {
    expect(rateLimitIpKey('203.0.113.9')).toBe('203.0.113.9');
    expect(rateLimitIpKey('::ffff:203.0.113.9')).toBe('203.0.113.9');
    expect(rateLimitIpKey('::ffff:203.0.113.9', 128)).toBe('203.0.113.9');
    expect(rateLimitIpKey('203.0.113.9', 32)).toBe('203.0.113.9');
  });

  it('groups IPv6 by a /64 by default', () => {
    expect(DEFAULT_IPV6_PREFIX).toBe(64);
    expect(rateLimitIpKey('2001:db8:1:2:3:4:5:6')).toBe('2001:db8:1:2::/64');
    expect(rateLimitIpKey('2001:DB8:1:2:ffff:ffff:ffff:ffff')).toBe('2001:db8:1:2::/64');
    expect(rateLimitIpKey('2001:db8:1:3::1')).toBe('2001:db8:1:3::/64');
    expect(rateLimitIpKey('::1')).toBe('::/64');
    expect(rateLimitIpKey('0:0:0:0:0:0:0:1')).toBe('::/64');
    expect(rateLimitIpKey('fe80::1%eth0')).toBe('fe80::/64');
  });

  it('cuts at the prefix it is given, inside a group too', () => {
    const ip = '2001:db8:abcd:ef12:3456:789a:bcde:f012';

    expect(rateLimitIpKey(ip, 32)).toBe('2001:db8::/32');
    expect(rateLimitIpKey(ip, 48)).toBe('2001:db8:abcd::/48');
    expect(rateLimitIpKey(ip, 56)).toBe('2001:db8:abcd:ef00::/56');
    expect(rateLimitIpKey(ip, 60)).toBe('2001:db8:abcd:ef10::/60');
    expect(rateLimitIpKey(ip, 63)).toBe('2001:db8:abcd:ef12::/63');
    expect(rateLimitIpKey('2001:db8:abcd:ef13::', 63)).toBe('2001:db8:abcd:ef12::/63');
    expect(rateLimitIpKey(ip, 65)).toBe('2001:db8:abcd:ef12::/65');
    expect(rateLimitIpKey('2001:db8:abcd:ef12:ffff::', 65)).toBe('2001:db8:abcd:ef12:8000::/65');
    expect(rateLimitIpKey(ip, 127)).toBe('2001:db8:abcd:ef12:3456:789a:bcde:f012/127');
    expect(rateLimitIpKey('2001:db8::f013', 127)).toBe('2001:db8::f012/127');
    expect(rateLimitIpKey(ip, 128)).toBe(`${ip}/128`);
  });

  it('keys text that is not an address on its hash, apart from every address', () => {
    expect(rateLimitIpKey('unknown')).toBe(`?${sha256Hex('unknown')}`);
    expect(rateLimitIpKey('')).toBe(`?${sha256Hex('')}`);
    expect(rateLimitIpKey('junk-a')).not.toBe(rateLimitIpKey('junk-b'));
    expect(rateLimitIpKey(undefined as never)).toBe(`?${sha256Hex('undefined')}`);
  });
});

describe('resolveIpv6Prefix', () => {
  it('defaults to 64 when left out', () => {
    expect(resolveIpv6Prefix(undefined)).toBe(DEFAULT_IPV6_PREFIX);
    expect(resolveIpv6Prefix(null)).toBe(DEFAULT_IPV6_PREFIX);
  });

  it('takes every whole number from 32 to 128', () => {
    expect([MIN_IPV6_PREFIX, MAX_IPV6_PREFIX]).toEqual([32, 128]);

    for (const bits of [32, 33, 48, 56, 64, 127, 128]) expect(resolveIpv6Prefix(bits)).toBe(bits);
  });

  it.each([31, 129, 0, -64, 64.5, Number.NaN, Number.POSITIVE_INFINITY, '64', true])(
    'refuses %j at boot',
    (bits) => {
      expect(() => resolveIpv6Prefix(bits as never)).toThrow(AuthConfigError);

      expect(() => resolveIpv6Prefix(bits as never)).toThrow(
        'throttle.ipv6Prefix must be a whole number of bits from 32 to 128',
      );
    },
  );
});
