import { describe, expect, it } from 'vitest';

import { clientIp, resolveClientIpHeader, resolveTrustedHops } from '../../src/http/ip';
import { AuthConfigError } from '../../src/shared/errors';

const EDGE = ['10.0.0.0/8'] as const;

describe('resolveTrustedHops messages', () => {
  it('names what a non-number, non-list value should be', () => {
    expect(() => resolveTrustedHops('loopback' as never, 4)).toThrow(
      'trustedHops must be a number of proxies or a list of proxy addresses and ranges',
    );

    expect(() => resolveTrustedHops(9, 4)).toThrow(
      'trustedHops must be a whole number of proxies from 0 to 4, or a list of proxy addresses',
    );
  });
});

describe('resolveClientIpHeader', () => {
  it('trims and lowercases the name', () => {
    expect(resolveClientIpHeader('  CF-Connecting-IP ', EDGE)).toBe('cf-connecting-ip');
    expect(resolveClientIpHeader('X-Real-IP', EDGE)).toBe('x-real-ip');
  });

  it('names the offending header in the invalid-name error', () => {
    expect(() => resolveClientIpHeader('bad header', EDGE)).toThrow(
      'Invalid client IP header name: bad header',
    );

    expect(() => resolveClientIpHeader('bad header', EDGE)).toThrow(AuthConfigError);
  });

  it('explains why X-Forwarded-For is refused', () => {
    expect(() => resolveClientIpHeader('X-Forwarded-For', EDGE)).toThrow(
      'clientIpHeader names a single-address header set by your edge, such as cf-connecting-ip; X-Forwarded-For is read through trustedHops',
    );
  });
});

describe('clientIp, forwarded entries', () => {
  const hops = (forwardedFor: string) =>
    clientIp({ remoteAddress: '10.0.0.2', forwardedFor, trustedHops: 1 });

  it('reads a bracketed IPv6 entry with and without a port', () => {
    expect(hops('[2001:db8::1]:443')).toBe('2001:db8::1');
    expect(hops('[2001:db8::1]')).toBe('2001:db8::1');
  });

  it('refuses a bracket without a close, junk after it, or a bare IPv4 in brackets', () => {
    expect(hops('[2001:db8::1')).toBe('10.0.0.2');
    expect(hops('[2001:db8::1]x')).toBe('10.0.0.2');
    expect(hops('[203.0.113.9]')).toBe('10.0.0.2');
  });

  it('accepts a port only as digits that make up a whole number from 1 to 65535', () => {
    expect(hops('203.0.113.9:65535')).toBe('203.0.113.9');
    expect(hops('203.0.113.9:1e3')).toBe('10.0.0.2');
    expect(hops('203.0.113.9:65536')).toBe('10.0.0.2');
    expect(hops('203.0.113.9:0')).toBe('10.0.0.2');
  });
});

describe('clientIp, proxy list with a missing or untrusted socket', () => {
  it('has no answer without a socket address, whatever the header says', () => {
    expect(
      clientIp({ remoteAddress: undefined, forwardedFor: '198.51.100.9', trustedHops: EDGE }),
    ).toBeUndefined();

    expect(
      clientIp({ remoteAddress: '', forwardedFor: '198.51.100.9', trustedHops: EDGE }),
    ).toBeUndefined();
  });

  it('ignores the header when the socket is outside the list', () => {
    expect(
      clientIp({ remoteAddress: '192.0.2.50', forwardedFor: '198.51.100.9', trustedHops: EDGE }),
    ).toBe('192.0.2.50');
  });

  it('ignores a trusted header when the socket is outside the list', () => {
    expect(
      clientIp({
        remoteAddress: '192.0.2.50',
        trustedHeader: '198.51.100.9',
        trustedHops: EDGE,
      }),
    ).toBe('192.0.2.50');
  });

  it('refuses a trusted header given as several values', () => {
    expect(
      clientIp({
        remoteAddress: '10.0.0.2',
        trustedHeader: ['198.51.100.9', '198.51.100.10'],
        forwardedFor: '203.0.113.5',
        trustedHops: EDGE,
      }),
    ).toBe('203.0.113.5');
  });
});
