// The shipped AES-GCM SecretCipher: its fixed format, its key input rules and
// rotation. The attacks on it (moved, tampered, truncated, downgraded or
// orphaned ciphertexts, IV reuse, key leaks) are A205.
import { createDecipheriv } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { aesGcmCipher, SecretCipherError } from '../../src/cipher/aes-gcm';
import { AuthConfigError } from '../../src/shared/errors';

/** The key of the known-answer vectors: byte i is (37 i + 11) mod 256. */
const KEY_TEXT = 'CzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYY=';
const KEY = new Uint8Array(Buffer.from(KEY_TEXT, 'base64'));

// Written once with node:crypto (createCipheriv, aes-256-gcm) from a fixed IV,
// and pinned here so a change to the format, the associated data or the
// encoding fails this test instead of orphaning every stored secret.
const TOTP_VECTOR = {
  ciphertext: 'v1.k1.AAECAwQFBgcICQoLnkftMDRKjNEf1OMF0eBdNah9F-wu9fVfqRHgwP_JJzxUklgz',
  context: { userId: 'alice' },
  plaintext: '12345678901234567890',
};

const TOKEN_VECTOR = {
  ciphertext: 'v1.k1.8OHSw7Sllod4aVpLMyA1HoK1h3Nh4WEMppcibyuui9m0zsFnUw',
  context: {
    userId: 'alice',
    purpose: 'oauth-token',
    provider: 'github',
    subject: '42',
    field: 'refresh',
  },
  plaintext: 'gho_token',
};

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const bytesOf = (value: string) => new TextEncoder().encode(value);

describe('aesGcmCipher: the format', () => {
  it('decrypts the pinned known-answer vectors', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY_TEXT }, current: 'k1' });

    for (const vector of [TOTP_VECTOR, TOKEN_VECTOR])
      expect(text(await cipher.decrypt(vector.ciphertext, vector.context))).toBe(vector.plaintext);
  });

  it('writes v1.<key id>.<base64url of IV, body and tag> that a plain AES-256-GCM opens', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });
    const sealed = await cipher.encrypt(bytesOf('hello'), TOKEN_VECTOR.context);

    expect(sealed).toMatch(/^v1\.k1\.[A-Za-z0-9_-]+$/u);

    const payload = Buffer.from(sealed.split('.')[2] ?? '', 'base64url');

    expect(payload.length).toBe(12 + 5 + 16);

    // The associated data: the label, the version, the key id, then the
    // context's fields sorted by name, as JSON.
    const decipher = createDecipheriv('aes-256-gcm', KEY, payload.subarray(0, 12));

    decipher.setAAD(
      Buffer.from(
        JSON.stringify([
          '@noctcore/auth secret cipher',
          'v1',
          'k1',
          [
            ['field', 'refresh'],
            ['provider', 'github'],
            ['purpose', 'oauth-token'],
            ['subject', '42'],
            ['userId', 'alice'],
          ],
        ]),
      ),
    );

    decipher.setAuthTag(payload.subarray(-16));

    expect(
      Buffer.concat([decipher.update(payload.subarray(12, -16)), decipher.final()]).toString(),
    ).toBe('hello');
  });

  it('ignores a field set to undefined, as if it were absent', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });

    const sealed = await cipher.encrypt(bytesOf('x'), {
      userId: 'alice',
      provider: undefined,
    } as never);

    expect(text(await cipher.decrypt(sealed, { userId: 'alice' }))).toBe('x');
  });

  it('round-trips an empty secret and a large one', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });

    for (const secret of [new Uint8Array(0), new Uint8Array(8_000).fill(9)])
      expect(
        await cipher.decrypt(await cipher.encrypt(secret, { userId: 'u' }), { userId: 'u' }),
      ).toEqual(secret);
  });
});

describe('aesGcmCipher: keys', () => {
  it('takes a Uint8Array, standard base64 with padding, or base64url without', async () => {
    const sealed = await aesGcmCipher({ keys: { k1: KEY }, current: 'k1' }).encrypt(bytesOf('s'), {
      userId: 'u',
    });

    for (const key of [KEY, KEY_TEXT, Buffer.from(KEY).toString('base64url'), Buffer.from(KEY)])
      expect(
        text(
          await aesGcmCipher({ keys: { k1: key }, current: 'k1' }).decrypt(sealed, { userId: 'u' }),
        ),
      ).toBe('s');
  });

  it('takes the keys as a Map too', async () => {
    const cipher = aesGcmCipher({ keys: new Map([['k1', KEY_TEXT]]), current: 'k1' });

    expect(text(await cipher.decrypt(TOTP_VECTOR.ciphertext, TOTP_VECTOR.context))).toBe(
      TOTP_VECTOR.plaintext,
    );
  });

  it.each([
    ['a short key', { k1: KEY.slice(0, 31) }, 'k1', /exactly 32 bytes \(it has 31\)/u],
    ['a long key', { k1: new Uint8Array([...KEY, 0]) }, 'k1', /exactly 32 bytes \(it has 33\)/u],
    [
      'a 16-byte AES-128 key as text',
      { k1: Buffer.from(KEY.slice(0, 16)).toString('base64') },
      'k1',
      /32 bytes/u,
    ],
    ['hex text', { k1: Buffer.from(KEY).toString('hex') }, 'k1', /32 bytes/u],
    ['text with a line break', { k1: `${KEY_TEXT}\n` }, 'k1', /base64/u],
    ['text with spaces', { k1: ` ${KEY_TEXT}` }, 'k1', /base64/u],
    ['padding left off standard base64', { k1: KEY_TEXT.replace('=', '') }, 'k1', /base64/u],
    ['an empty string', { k1: '' }, 'k1', /base64/u],
    ['all zeros', { k1: new Uint8Array(32) }, 'k1', /not random/u],
    ['a repeating pattern', { k1: new Uint8Array(32).map((_, i) => i % 8) }, 'k1', /not random/u],
    [
      'a passphrase as bytes',
      { k1: bytesOf('The quick brown fox jumps over!!') },
      'k1',
      /printable/u,
    ],
    ['the same key under two ids', { k1: KEY, k2: KEY_TEXT }, 'k1', /repeats/u],
    ['a key id with a dot', { 'k.1': KEY }, 'k.1', /key id/u],
    ['a key id too long', { ['k'.repeat(33)]: KEY }, 'k'.repeat(33), /key id/u],
    ['no keys', {}, 'k1', /at least one/u],
    ['a current key that is not listed', { k1: KEY }, 'k2', /current/u],
    ['a number as a key', { k1: 42 as unknown as string }, 'k1', /Uint8Array or base64/u],
  ] as const)('refuses %s at construction', (_, keys, current, message) => {
    expect(() => aesGcmCipher({ keys, current })).toThrow(AuthConfigError);
    expect(() => aesGcmCipher({ keys, current })).toThrow(message);
  });

  it('rotates: new rows use the current key, old rows still open with the listed old key', async () => {
    const k2 = new Uint8Array(32).map((_, i) => (i * 101 + 7) % 256);
    const rotated = aesGcmCipher({ keys: { k1: KEY_TEXT, k2 }, current: 'k2' });

    expect(text(await rotated.decrypt(TOTP_VECTOR.ciphertext, TOTP_VECTOR.context))).toBe(
      TOTP_VECTOR.plaintext,
    );

    expect(await rotated.encrypt(bytesOf('s'), { userId: 'u' })).toMatch(/^v1\.k2\./u);
  });
});

describe('aesGcmCipher: refusals', () => {
  it('rejects a malformed context as a programming error, not as a refused ciphertext', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });

    for (const context of [
      {},
      { provider: 'github' },
      { userId: 1 },
      { userId: 'u', field: null },
    ] as never[]) {
      await expect(cipher.encrypt(bytesOf('s'), context)).rejects.toThrow(AuthConfigError);

      await expect(cipher.decrypt(TOTP_VECTOR.ciphertext, context)).rejects.toThrow(
        AuthConfigError,
      );

      await expect(cipher.decrypt('junk', context)).rejects.toThrow(AuthConfigError);
    }

    await expect(cipher.encrypt('s' as never, { userId: 'u' })).rejects.toThrow(AuthConfigError);
  });

  it('rejects a ciphertext that is not a string with the constant error', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });

    for (const value of [null, 42, bytesOf('v1.k1.AAAA')] as never[])
      await expect(cipher.decrypt(value, { userId: 'u' })).rejects.toThrow(SecretCipherError);
  });
});
