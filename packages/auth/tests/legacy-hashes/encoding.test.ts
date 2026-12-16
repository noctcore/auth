// The strict decoders under every verifier: one spelling per byte string.
import { describe, expect, it } from 'vitest';

import {
  ADAPTED_BASE64,
  BASE64,
  BCRYPT_BASE64,
  boundedInteger,
  decodeLowerHex,
  decodePaddedBase64,
  decodeRadix64,
  encodeRadix64,
} from '../../src/legacy-hashes/encoding';

const bytes = (...values: number[]) => new Uint8Array(values);

describe('radix-64 encodings', () => {
  it('round-trips every length in each alphabet, as standard base64 spells it', () => {
    for (const alphabet of [BASE64, ADAPTED_BASE64, BCRYPT_BASE64]) {
      for (let length = 0; length <= 7; length++) {
        const value = Uint8Array.from({ length }, (_, i) => (i * 97 + 13) & 0xff);
        const text = encodeRadix64(value, alphabet);

        expect(decodeRadix64(text, alphabet)).toEqual(value);
      }
    }
  });

  it('spells standard base64 as Buffer does, without the padding', () => {
    for (let length = 0; length <= 7; length++) {
      const value = Uint8Array.from({ length }, (_, i) => (i * 97 + 13) & 0xff);

      expect(encodeRadix64(value, BASE64)).toBe(
        Buffer.from(value).toString('base64').replace(/=+$/u, ''),
      );
    }
  });

  it.each([
    ['one leftover character', 'AAAAA'],
    ['set bits after the last byte', 'AB'],
    ['a character outside the alphabet', 'AA-A'],
    ['padding', 'AA=='],
  ])('refuses %s', (_, text) => {
    expect(decodeRadix64(text, BASE64)).toBeUndefined();
  });

  it('reads padded base64 only with exactly its padding', () => {
    expect(decodePaddedBase64('AA==')).toEqual(bytes(0));
    expect(decodePaddedBase64('AAA=')).toEqual(bytes(0, 0));
    expect(decodePaddedBase64('AAAA')).toEqual(bytes(0, 0, 0));

    for (const text of ['AA', 'AA=', 'AA===', 'A===', 'A=A=', '=AAA', 'AB=='])
      expect(decodePaddedBase64(text)).toBeUndefined();
  });
});

describe('hex and integers', () => {
  it('reads lowercase hex of whole bytes only', () => {
    expect(decodeLowerHex('00ff7a')).toEqual(bytes(0, 255, 122));

    for (const text of ['', '0', '0F', 'zz', '00 ff']) expect(decodeLowerHex(text)).toBeUndefined();
  });

  it('reads a bounded decimal without a sign or leading zero', () => {
    expect(boundedInteger('1000', 1, 1000)).toBe(1000);

    for (const text of ['0', '01', '-1', '1001', '1e3', ' 1', '12345678901'])
      expect(boundedInteger(text, 1, 1000)).toBeUndefined();
  });
});
