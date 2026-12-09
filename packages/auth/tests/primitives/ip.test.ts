import { describe, expect, it } from 'vitest';

import { AuthConfigError } from '../../src/shared/errors';
import { clientIp, maskIp, parseTrustProxy } from '../../src/http/ip';

describe('parseTrustProxy', () => {
  it('turns an all-digit value into a hop count', () => expect(parseTrustProxy(' 1 ')).toBe(1));

  it('passes presets and address lists through', () =>
    expect(parseTrustProxy('loopback')).toBe('loopback'));

  it('treats empty and false as no proxy', () => {
    expect(parseTrustProxy(undefined)).toBe(false);
    expect(parseTrustProxy('')).toBe(false);
    expect(parseTrustProxy('false')).toBe(false);
  });

  it('refuses true, which lets clients pick their IP', () =>
    expect(() => parseTrustProxy('true')).toThrow(AuthConfigError));
});

describe('clientIp', () => {
  it('ignores X-Forwarded-For with no trusted hops', () => {
    expect(
      clientIp({ remoteAddress: '10.0.0.2', forwardedFor: '192.0.2.34', trustedHops: 0 }),
    ).toBe('10.0.0.2');
  });

  it('takes the address one hop to the left of the trusted proxies', () => {
    // A client spoofs 198.51.100.66; the real client 192.0.2.34 is what the one proxy appended.
    expect(
      clientIp({
        remoteAddress: '10.0.0.2',
        forwardedFor: '198.51.100.66, 192.0.2.34',
        trustedHops: 1,
      }),
    ).toBe('192.0.2.34');

    expect(
      clientIp({
        remoteAddress: '10.0.0.3',
        forwardedFor: ['198.51.100.66, 192.0.2.34', '10.0.0.2'],
        trustedHops: 2,
      }),
    ).toBe('192.0.2.34');
  });

  it('clamps when there are fewer hops than configured', () => {
    expect(clientIp({ remoteAddress: '10.0.0.2', forwardedFor: undefined, trustedHops: 3 })).toBe(
      '10.0.0.2',
    );
  });

  it('pins the overshooting hop-count behaviour: picks header[Math.max(0, length - hops)]', () => {
    // When trustedHops exceeds the header length, clientIp clamps to the leftmost
    // entry (index 0), with or without a socket address, rather than falling back
    // to remoteAddress.
    for (const remoteAddress of ['10.0.0.2', undefined]) {
      expect(
        clientIp({
          remoteAddress,
          forwardedFor: '198.51.100.66',
          trustedHops: 3,
        }),
      ).toBe('198.51.100.66');

      expect(
        clientIp({
          remoteAddress,
          forwardedFor: '198.51.100.66, 203.0.113.9',
          trustedHops: 3,
        }),
      ).toBe('198.51.100.66');
    }

    // When trustedHops is larger than the real proxy count and the client pads
    // the header, header[length - hops] lands on a client-supplied entry.
    expect(
      clientIp({
        remoteAddress: '10.0.0.2',
        forwardedFor: '198.51.100.11, 198.51.100.22, 203.0.113.9',
        trustedHops: 2,
      }),
    ).toBe('198.51.100.22');
  });
});

describe('maskIp', () => {
  it('coarsens IPv4 to /24 and IPv6 to /48', () => {
    expect(maskIp('203.0.113.77')).toBe('203.0.113.0');
    expect(maskIp('::ffff:203.0.113.77')).toBe('203.0.113.0');
    expect(maskIp('2001:db8:abcd:12::1')).toBe('2001:db8:abcd::');
    expect(maskIp('garbage')).toBe('unknown');
  });

  it('pads a compressed IPv6 address with fewer than three leading groups', () => {
    expect(maskIp('2001:db8::1')).toBe('2001:db8:0::');
    expect(maskIp('::1')).toBe('0:0:0::');
  });
});

describe('clientIp edges', () => {
  it('has no answer when there is neither a header nor a socket address', () => {
    expect(clientIp({ remoteAddress: undefined, trustedHops: 1 })).toBeUndefined();

    expect(
      clientIp({ remoteAddress: undefined, forwardedFor: ' , ', trustedHops: 1 }),
    ).toBeUndefined();
  });

  it('reads a repeated header the same as one joined header', () => {
    const joined = clientIp({
      remoteAddress: '10.0.0.1',
      forwardedFor: '198.51.100.1, 203.0.113.2',
      trustedHops: 1,
    });

    const repeated = clientIp({
      remoteAddress: '10.0.0.1',
      forwardedFor: ['198.51.100.1', '203.0.113.2'],
      trustedHops: 1,
    });

    expect(joined).toBe('203.0.113.2');
    expect(repeated).toBe(joined);
  });
});

describe('clientIp and maskIp boundaries', () => {
  it('picks the same entry with or without a socket address', () => {
    for (const remoteAddress of [undefined, '', '10.0.0.9'])
      expect(
        clientIp({ remoteAddress, forwardedFor: '198.51.100.1, 10.0.0.1', trustedHops: 1 }),
      ).toBe('10.0.0.1');

    // The client wrote 6.6.6.6; the one proxy appended 203.0.113.9.
    for (const remoteAddress of [undefined, '10.0.0.9'])
      expect(
        clientIp({ remoteAddress, forwardedFor: '6.6.6.6, 203.0.113.9', trustedHops: 1 }),
      ).toBe('203.0.113.9');

    expect(
      clientIp({
        remoteAddress: undefined,
        forwardedFor: '6.6.6.6, 203.0.113.9, 10.0.0.1',
        trustedHops: 2,
      }),
    ).toBe('203.0.113.9');
  });

  it('says why it refuses trust proxy "true"', () =>
    expect(() => parseTrustProxy('true')).toThrow(
      'trust proxy "true" lets any client choose its own IP; set the number of proxy hops',
    ));

  it('masks only a whole dotted quad as IPv4', () => {
    expect(maskIp('198.51.100.4')).toBe('198.51.100.0');
    expect(maskIp('x192.0.2.4')).toBe('unknown');
    expect(maskIp('192.0.2.4.5')).toBe('unknown');
    expect(maskIp('192.0.2::ffff:.4')).toBe('192.0.2:0:0::');
  });
});

describe('clientIp reads the picked X-Forwarded-For entry as an address', () => {
  const list = ['10.0.0.0/8'];

  const pick = (entry: string, remoteAddress: string | undefined = '10.0.0.2') => ({
    hops: clientIp({ remoteAddress, forwardedFor: `198.51.100.66, ${entry}`, trustedHops: 1 }),
    list: clientIp({ remoteAddress, forwardedFor: `198.51.100.66, ${entry}`, trustedHops: list }),
  });

  it.each([
    ['203.0.113.9:51234', '203.0.113.9'],
    ['[2001:db8::1]:443', '2001:db8::1'],
    ['[2001:db8::1]', '2001:db8::1'],
    ['  203.0.113.9:80  ', '203.0.113.9'],
    ['fe80::1%eth0', 'fe80::1'],
    ['[fe80::1%25eth0]:8080', 'fe80::1'],
    ['::ffff:203.0.113.9', '::ffff:203.0.113.9'],
    ['[::ffff:203.0.113.9]:443', '::ffff:203.0.113.9'],
    ['2001:db8::1:443', '2001:db8::1:443'],
  ])('reads %j as %j in both branches', (entry, expected) => {
    expect(pick(entry)).toEqual({ hops: expected, list: expected });
  });

  it.each([
    'not-an-ip',
    'unknown',
    '203.0.113.9:',
    '203.0.113.9:123456',
    '203.0.113.9:port',
    '[203.0.113.9]:443',
    '[2001:db8::1',
    '[2001:db8::1]443',
    '[2001:db8::1]:443:1',
    '[2001:db8::1]:65536',
    '203.0.113.9:65536',
    '203.0.113.9:0',
    '203.0.113.9:080',
    '[2001:db8::1]:0',
    '::ffff:203.0.113.9:443',
    '203.0.113.9%eth0',
    '203.0.113.256',
    '_hidden',
    '"203.0.113.9"',
  ])('falls back to the socket address for %j in both branches', (entry) => {
    expect(pick(entry)).toEqual({ hops: '10.0.0.2', list: '10.0.0.2' });
  });

  it('has no answer for a junk entry when there is no socket address either', () => {
    expect(
      clientIp({ remoteAddress: undefined, forwardedFor: '10.0.0.1, junk', trustedHops: 1 }),
    ).toBeUndefined();
  });

  it('strips a port from a trusted hop before matching it against the list', () => {
    expect(
      clientIp({
        remoteAddress: '10.0.0.2',
        forwardedFor: '198.51.100.66, 203.0.113.9:51234, 10.0.0.7:443',
        trustedHops: list,
      }),
    ).toBe('203.0.113.9');
  });

  it('never walks past an entry that is not an address', () => {
    expect(
      clientIp({
        remoteAddress: '10.0.0.2',
        forwardedFor: '198.51.100.66, junk, 10.0.0.7',
        trustedHops: list,
      }),
    ).toBe('10.0.0.2');
  });
});

describe('clientIp treats an empty socket address as missing', () => {
  const list = ['10.0.0.0/8'];

  it.each([
    ['0 hops', { trustedHops: 0 }],
    ['a hop count with no header', { trustedHops: 1 }],
    ['a hop count with a junk entry', { trustedHops: 1, forwardedFor: 'junk' }],
    ['a proxy list', { trustedHops: list, forwardedFor: '203.0.113.9' }],
    ['an empty proxy list', { trustedHops: [] }],
    [
      'a proxy list with a trusted header',
      { trustedHops: list, trustedHeader: '203.0.113.9', forwardedFor: '203.0.113.9' },
    ],
  ] as const)('with %s', (_name, input) => {
    expect(clientIp({ remoteAddress: '', ...input })).toBeUndefined();
  });

  it('still reads the header through a hop count', () => {
    expect(clientIp({ remoteAddress: '', forwardedFor: '203.0.113.9', trustedHops: 1 })).toBe(
      '203.0.113.9',
    );
  });
});
