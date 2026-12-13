// The shipped AES-GCM SecretCipher: its fixed format, its key input rules and
// rotation. The attacks on it (moved, tampered, truncated, downgraded or
// orphaned ciphertexts, IV reuse, key leaks) are A205.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';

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

/** The longest ciphertext `decrypt` reads, in characters. */
const MAX_CIPHERTEXT = 64 * 1024;

/**
 * A ciphertext written by plain node:crypto in the shipped format, under any
 * key id and with any plaintext length: what an older or a forged writer could
 * have stored.
 */
function sealWithNode(key: Uint8Array, keyId: string, userId: string, plaintext: Uint8Array) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);

  cipher.setAAD(
    Buffer.from(
      JSON.stringify(['@noctcore/auth secret cipher', 'v1', keyId, [['userId', userId]]]),
    ),
  );

  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);

  return `v1.${keyId}.${Buffer.concat([iv, body, cipher.getAuthTag()]).toString('base64url')}`;
}

/** The length of the shipped ciphertext of an `n`-byte secret under key id `k1`. */
const sealedLength = (n: number) => 'v1.k1.'.length + Math.ceil(((12 + n + 16) * 4) / 3);

describe('aesGcmCipher: key text in either encoding', () => {
  it('accepts hundreds of random keys as base64 and as base64url, with or without - and _', async () => {
    let plain = 0;

    for (let i = 0; i < 600; i++) {
      const key = new Uint8Array(randomBytes(32));

      const sealed = await aesGcmCipher({ keys: { k1: key }, current: 'k1' }).encrypt(
        bytesOf('s'),
        { userId: 'u' },
      );

      for (const encoded of [
        Buffer.from(key).toString('base64'),
        Buffer.from(key).toString('base64url'),
      ]) {
        if (!/[-_+/]/u.test(encoded)) plain++;

        const cipher = aesGcmCipher({ keys: { k1: encoded }, current: 'k1' });

        expect(text(await cipher.decrypt(sealed, { userId: 'u' }))).toBe('s');
      }
    }

    // About a quarter of base64url keys have neither - nor _, the case that
    // was once sent to the strict base64 decoder and refused.
    expect(plain).toBeGreaterThan(50);
  });

  it('still refuses base64url text with padding and base64 text missing its padding', () => {
    // Keys whose two spellings differ: base64url has a - or _, base64 a + or /.
    const keys = Array.from({ length: 200 }, () => new Uint8Array(randomBytes(32))).filter((k) =>
      /[-_]/u.test(Buffer.from(k).toString('base64url')),
    );

    expect(keys.length).toBeGreaterThan(50);

    for (const key of keys) {
      const padded = `${Buffer.from(key).toString('base64url')}=`;
      const unpadded = Buffer.from(key).toString('base64').replace(/=+$/u, '');

      expect(() => aesGcmCipher({ keys: { k1: padded }, current: 'k1' })).toThrow(/base64/u);
      expect(() => aesGcmCipher({ keys: { k1: unpadded }, current: 'k1' })).toThrow(/base64/u);
    }
  });
});

describe('aesGcmCipher: size limits', () => {
  it('refuses at encrypt a secret whose ciphertext decrypt would refuse, and opens the largest it accepts', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });
    let largest = 0;

    while (sealedLength(largest + 1) <= MAX_CIPHERTEXT) largest++;

    const sealed = await cipher.encrypt(new Uint8Array(largest).fill(3), { userId: 'u' });

    expect(sealed.length).toBeLessThanOrEqual(MAX_CIPHERTEXT);
    expect(await cipher.decrypt(sealed, { userId: 'u' })).toEqual(new Uint8Array(largest).fill(3));

    await expect(cipher.encrypt(new Uint8Array(largest + 1), { userId: 'u' })).rejects.toThrow(
      AuthConfigError,
    );
  });

  it('refuses a well-formed ciphertext longer than the cap, which would otherwise open', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });
    let n = 0;

    while (sealedLength(n) <= MAX_CIPHERTEXT) n++;

    const atCap = sealWithNode(KEY, 'k1', 'u', new Uint8Array(n - 1));
    const overCap = sealWithNode(KEY, 'k1', 'u', new Uint8Array(n));

    expect(atCap.length).toBeLessThanOrEqual(MAX_CIPHERTEXT);
    expect(overCap.length).toBeGreaterThan(MAX_CIPHERTEXT);
    expect(await cipher.decrypt(atCap, { userId: 'u' })).toHaveLength(n - 1);
    await expect(cipher.decrypt(overCap, { userId: 'u' })).rejects.toThrow(SecretCipherError);
  });
});

describe('aesGcmCipher: key handling', () => {
  it('imports each key as a non-extractable AES-GCM CryptoKey, once, and wipes its copy of the bytes', async () => {
    const importKey = vi.spyOn(globalThis.crypto.subtle, 'importKey');

    try {
      const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });

      await cipher.decrypt(await cipher.encrypt(bytesOf('s'), { userId: 'u' }), { userId: 'u' });
      await cipher.encrypt(bytesOf('s'), { userId: 'u' });

      expect(importKey).toHaveBeenCalledTimes(1);

      const [format, bytes, algorithm, extractable, usages] = importKey.mock.calls[0] ?? [];
      const key = await (importKey.mock.results[0]?.value as Promise<CryptoKey>);

      expect(format).toBe('raw');
      expect(algorithm).toEqual({ name: 'AES-GCM' });
      expect(extractable).toBe(false);
      expect(key.extractable).toBe(false);
      expect(usages).toEqual(['encrypt', 'decrypt']);
      // The bytes handed to WebCrypto were the cipher's own copy, now zeroed.
      expect(bytes).not.toBe(KEY);
      expect([...(bytes as Uint8Array)].every((b) => b === 0)).toBe(true);
      expect([...KEY].some((b) => b !== 0)).toBe(true);
    } finally {
      importKey.mockRestore();
    }
  });

  it('never falls back to the current key for an unknown key id', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });
    // Sealed under k1's material but labelled k9: only a fallback to the current key opens it.
    const relabelled = sealWithNode(KEY, 'k9', 'u', bytesOf('secret'));

    expect(
      text(await cipher.decrypt(sealWithNode(KEY, 'k1', 'u', bytesOf('secret')), { userId: 'u' })),
    ).toBe('secret');

    await expect(cipher.decrypt(relabelled, { userId: 'u' })).rejects.toThrow(SecretCipherError);
  });

  it('refuses a context that is not an object, at encrypt and at decrypt', async () => {
    const cipher = aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });

    for (const context of [null, undefined, 'alice', 7] as never[]) {
      await expect(cipher.encrypt(bytesOf('s'), context)).rejects.toThrow(/must be an object/u);

      await expect(cipher.decrypt(TOTP_VECTOR.ciphertext, context)).rejects.toThrow(
        /must be an object/u,
      );
    }
  });
});
