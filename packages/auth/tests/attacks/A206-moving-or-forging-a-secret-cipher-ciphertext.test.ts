// A206: moving, forging or replaying a ciphertext of the shipped AES-GCM
// `SecretCipher` (`aesGcmCipher` from `@noctcore/auth/cipher`), or reading its
// key out of an error or a log.
//
// Whoever can write to the database (a SQL injection, a leaked backup put
// back, a support tool) can copy one user's encrypted TOTP secret onto their
// own row, swap an access token for a refresh token, flip bits in a
// ciphertext and watch how the app fails, cut it short, rewrite its version
// to an older format, or keep a ciphertext made under a key that was since
// retired. None of that may yield a secret, a different secret, or an error
// that tells one failure from another. Encrypting twice must never reuse an
// IV (GCM with a repeated IV under one key leaks the XOR of the plaintexts
// and the authentication key), and the key must never appear in an error, a
// log line or the cipher object itself.
//
// Stopped by: cipher/aes-gcm.ts (AES-256-GCM through WebCrypto; every
//   field of the context, the version and the key id bound as associated
//   data; a fresh 96-bit IV from the CSPRNG per encryption; a strict
//   `v1.<key id>.<payload>` parser; every decrypt failure rejected with the
//   same `SecretCipherError` and message; keys checked at construction and
//   held only as non-extractable `CryptoKey`s once used).
// Learn: Second factors (/auth/learn/second-factors/)
import { describe, expect, it, vi } from 'vitest';

import { aesGcmCipher, SecretCipherError } from '../../src/cipher/aes-gcm';
import type { SecretCipherContext } from '../../src/ports/two-factor';

const K1 = new Uint8Array(32).map((_, i) => (i * 37 + 11) % 256);
const K2 = new Uint8Array(32).map((_, i) => (i * 101 + 7) % 256);
const K1_TEXT = Buffer.from(K1).toString('base64');
const K2_TEXT = Buffer.from(K2).toString('base64');

const SECRET = new Uint8Array(20).map((_, i) => i + 1);
const ALICE: SecretCipherContext = { userId: 'alice' };
const BOB: SecretCipherContext = { userId: 'bob' };

const TOKEN = {
  userId: 'alice',
  purpose: 'oauth-token',
  provider: 'github',
  subject: '42',
  field: 'access',
} as const satisfies SecretCipherContext;

const both = () => aesGcmCipher({ keys: { k1: K1_TEXT, k2: K2_TEXT }, current: 'k2' });

/** Decrypts, and returns the error it rejects with (or fails the test when it opens). */
async function refusal(
  cipher: ReturnType<typeof aesGcmCipher>,
  ciphertext: string,
  context: SecretCipherContext,
): Promise<Error> {
  const outcome = await cipher.decrypt(ciphertext, context).then(
    () => null,
    (error: unknown) => error,
  );

  if (!(outcome instanceof Error)) throw new Error('the ciphertext opened');

  return outcome;
}

/** The one shape every refusal has: same class, same name, same message, no cause. */
function expectConstant(error: Error): void {
  expect(error).toBeInstanceOf(SecretCipherError);
  expect(error.name).toBe('SecretCipherError');
  expect(error.message).toBe('The ciphertext could not be decrypted');
  expect(error.cause).toBeUndefined();
}

const b64url = {
  decode: (text: string) => new Uint8Array(Buffer.from(text, 'base64url')),
  encode: (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url'),
};

/** Rewrites the payload bytes of a `v1.<key id>.<payload>` ciphertext. */
function rewritePayload(ciphertext: string, edit: (bytes: Uint8Array) => Uint8Array): string {
  const [version = '', keyId = '', payload = ''] = ciphertext.split('.');

  return `${version}.${keyId}.${b64url.encode(edit(b64url.decode(payload)))}`;
}

describe('A206: a ciphertext moved to another context does not open', () => {
  it('refuses a TOTP secret copied onto another user', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, ALICE);

    expect(await cipher.decrypt(sealed, ALICE)).toEqual(SECRET);
    expectConstant(await refusal(cipher, sealed, BOB));
  });

  it('refuses a provider token moved to another field, provider, subject, purpose or user', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, TOKEN);

    expect(await cipher.decrypt(sealed, TOKEN)).toEqual(SECRET);

    for (const moved of [
      { ...TOKEN, field: 'refresh' },
      { ...TOKEN, provider: 'google' },
      { ...TOKEN, subject: '43' },
      { ...TOKEN, purpose: 'other' },
      { ...TOKEN, userId: 'bob' },
    ])
      expectConstant(await refusal(cipher, sealed, moved));
  });

  it('refuses a TOTP secret read as a provider token, and the reverse', async () => {
    const cipher = both();

    expectConstant(await refusal(cipher, await cipher.encrypt(SECRET, ALICE), TOKEN));
    expectConstant(await refusal(cipher, await cipher.encrypt(SECRET, TOKEN), ALICE));
  });

  it('tells an absent field from an empty one, and does not let fields run together', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, { userId: 'a', provider: 'bc' });

    for (const moved of [
      { userId: 'a', provider: 'bc', subject: '' },
      { userId: 'ab', provider: 'c' },
      { userId: 'a', subject: 'bc' },
    ])
      expectConstant(await refusal(cipher, sealed, moved));
  });

  it('binds the key id: a ciphertext relabelled with another listed key does not open', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, ALICE);

    expect(sealed.startsWith('v1.k2.')).toBe(true);
    expectConstant(await refusal(cipher, sealed.replace('v1.k2.', 'v1.k1.'), ALICE));
  });
});

describe('A206: a tampered or truncated ciphertext does not open', () => {
  it('refuses a flipped bit in the IV, the body or the tag, at every position', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, ALICE);
    const length = b64url.decode(sealed.split('.')[2] ?? '').length;

    expect(length).toBe(12 + SECRET.length + 16);

    for (let i = 0; i < length; i++) {
      const flipped = rewritePayload(sealed, (bytes) => {
        const copy = bytes.slice();

        copy[i] = (copy[i] ?? 0) ^ 0x01;

        return copy;
      });

      expectConstant(await refusal(cipher, flipped, ALICE));
    }
  });

  it('refuses every truncation, an appended byte, and a payload that is only an IV and a tag', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, ALICE);
    const length = b64url.decode(sealed.split('.')[2] ?? '').length;

    for (let keep = 0; keep < length; keep++)
      expectConstant(
        await refusal(
          cipher,
          rewritePayload(sealed, (b) => b.slice(0, keep)),
          ALICE,
        ),
      );

    for (let keep = 1; keep < sealed.length; keep++)
      expectConstant(await refusal(cipher, sealed.slice(0, keep), ALICE));

    expectConstant(
      await refusal(
        cipher,
        rewritePayload(sealed, (b) => new Uint8Array([...b, 0])),
        ALICE,
      ),
    );
  });

  it('refuses a payload in another spelling (padding, standard base64, stray characters)', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, ALICE);
    const [version, keyId, payload = ''] = sealed.split('.');
    const bytes = b64url.decode(payload);

    for (const spelled of [
      `${payload}=`,
      `${payload}==`,
      Buffer.from(bytes).toString('base64'),
      ` ${payload}`,
      `${payload}\n`,
      `${payload}.`,
    ]) {
      if (spelled === payload) continue;

      expectConstant(await refusal(cipher, `${version}.${keyId}.${spelled}`, ALICE));
    }
  });

  it('refuses a payload whose unused trailing bits are set (it decodes to the same bytes)', async () => {
    const cipher = both();
    // 12 + 21 + 16 = 49 bytes: the last base64url character carries 4 unused bits.
    const sealed = await cipher.encrypt(new Uint8Array(21).fill(7), ALICE);
    const [version, keyId, payload = ''] = sealed.split('.');
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const bytes = Buffer.from(payload, 'base64url');

    const twins = [...alphabet]
      .map((c) => `${payload.slice(0, -1)}${c}`)
      .filter((t) => t !== payload && Buffer.from(t, 'base64url').equals(bytes));

    expect(twins.length).toBeGreaterThan(0);

    for (const twin of twins)
      expectConstant(await refusal(cipher, `${version}.${keyId}.${twin}`, ALICE));
  });

  it('refuses junk of every shape with the same error', async () => {
    const cipher = both();

    for (const junk of ['', '.', '..', 'v1', 'v1.k2', 'v1.k2.', 'v1..AAAA', 'x'.repeat(100_000)])
      expectConstant(await refusal(cipher, junk, ALICE));
  });
});

describe('A206: a downgraded or unknown version does not open', () => {
  it('refuses any version but v1, including the unversioned format the examples used', async () => {
    const cipher = both();
    const sealed = await cipher.encrypt(SECRET, ALICE);
    const rest = sealed.slice('v1.'.length);

    for (const version of ['v0', 'v2', 'V1', '1', 'v01', ''])
      expectConstant(await refusal(cipher, `${version}.${rest}`, ALICE));

    // The examples' hand-written cipher wrote `<key id>.<iv>.<body>.<tag>`.
    const [keyId = '', payload = ''] = rest.split('.');
    const bytes = b64url.decode(payload);

    const legacy = [
      keyId,
      b64url.encode(bytes.slice(0, 12)),
      b64url.encode(bytes.slice(12, -16)),
      b64url.encode(bytes.slice(-16)),
    ].join('.');

    expectConstant(await refusal(cipher, legacy, ALICE));
  });

  it('binds the version: a v1 payload under another version label would not open either', async () => {
    // There is only v1 today, so this pins the associated data instead: the
    // version is part of it, so a later format cannot accept a v1 payload by
    // relabelling. Checked by recomputing the AAD without the version.
    const { webcrypto } = await import('node:crypto');
    const cipher = aesGcmCipher({ keys: { k1: K1 }, current: 'k1' });
    const sealed = await cipher.encrypt(SECRET, ALICE);
    const bytes = b64url.decode(sealed.split('.')[2] ?? '');
    const key = await webcrypto.subtle.importKey('raw', K1, 'AES-GCM', false, ['decrypt']);

    const withoutVersion = new TextEncoder().encode(
      JSON.stringify(['@noctcore/auth secret cipher', 'k1', [['userId', 'alice']]]),
    );

    await expect(
      webcrypto.subtle.decrypt(
        { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: withoutVersion },
        key,
        bytes.slice(12),
      ),
    ).rejects.toThrow();
  });
});

describe('A206: a ciphertext under a removed key does not open', () => {
  it('opens old rows while the old key is listed, and refuses them once it is removed', async () => {
    const before = aesGcmCipher({ keys: { k1: K1_TEXT }, current: 'k1' });
    const sealed = await before.encrypt(SECRET, ALICE);

    const rotating = both();

    expect(await rotating.decrypt(sealed, ALICE)).toEqual(SECRET);
    expect((await rotating.encrypt(SECRET, ALICE)).startsWith('v1.k2.')).toBe(true);

    const after = aesGcmCipher({ keys: { k2: K2_TEXT }, current: 'k2' });

    expectConstant(await refusal(after, sealed, ALICE));
  });

  it('refuses a ciphertext whose key id is listed but holds other key material', async () => {
    const sealed = await aesGcmCipher({ keys: { k1: K1 }, current: 'k1' }).encrypt(SECRET, ALICE);
    const swapped = aesGcmCipher({ keys: { k1: K2 }, current: 'k1' });

    expectConstant(await refusal(swapped, sealed, ALICE));
  });
});

describe('A206: no IV is reused', () => {
  it('draws a fresh IV for every encryption of the same secret in the same context', async () => {
    const cipher = both();
    const ivs = new Set<string>();
    const outputs = new Set<string>();

    for (let i = 0; i < 2_000; i++) {
      const sealed = await cipher.encrypt(SECRET, ALICE);

      outputs.add(sealed);
      ivs.add(b64url.encode(b64url.decode(sealed.split('.')[2] ?? '').slice(0, 12)));
    }

    expect(outputs.size).toBe(2_000);
    expect(ivs.size).toBe(2_000);
  });

  it('takes each IV from the CSPRNG, not from a counter or a clock', async () => {
    const spy = vi.spyOn(globalThis.crypto, 'getRandomValues');

    try {
      await both().encrypt(SECRET, ALICE);

      expect(spy).toHaveBeenCalledTimes(1);
      expect((spy.mock.calls[0]?.[0] as Uint8Array).length).toBe(12);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('A206: the key never shows in an error, a log or the cipher', () => {
  const spellings = (key: Uint8Array) => [
    Buffer.from(key).toString('base64'),
    Buffer.from(key).toString('base64url'),
    Buffer.from(key).toString('hex'),
    Buffer.from(key).toString('latin1'),
    Array.from(key).join(','),
  ];

  const leaks = (text: string, key: Uint8Array) =>
    spellings(key).some((spelling) => text.includes(spelling));

  it('logs nothing while constructing, encrypting, decrypting and refusing', async () => {
    const methods = ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const;
    const spies = methods.map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));

    try {
      const cipher = both();
      const sealed = await cipher.encrypt(SECRET, ALICE);

      await cipher.decrypt(sealed, ALICE);
      await refusal(cipher, sealed, BOB);
      await refusal(cipher, 'v1.k9.AAAA', ALICE);
      expect(() => aesGcmCipher({ keys: { k1: K1_TEXT.slice(4) }, current: 'k1' })).toThrow();

      for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });

  it('keeps the key out of every construction error, whatever is wrong with it', () => {
    const short = K1.slice(0, 31);
    const long = new Uint8Array([...K1, 1]);

    for (const [keys, material] of [
      [{ k1: Buffer.from(short).toString('base64') }, short],
      [{ k1: Buffer.from(long).toString('base64') }, long],
      [{ k1: Buffer.from(short).toString('hex') }, short],
      [{ k1: `${K1_TEXT} ` }, K1],
      [{ k1: K1, k2: K1 }, K1],
      [{ 'k 1': K1 }, K1],
    ] as const) {
      let message = '';

      try {
        aesGcmCipher({ keys, current: Object.keys(keys)[0] ?? '' });
      } catch (error) {
        message = `${String(error)} ${JSON.stringify(error)} ${(error as Error).stack ?? ''}`;
      }

      expect(message).not.toBe('');
      expect(leaks(message, material)).toBe(false);
      expect(message).not.toContain(K1_TEXT.trim());
    }
  });

  it('keeps the key out of decrypt and encrypt errors', async () => {
    const cipher = both();

    const errors = [
      await refusal(cipher, 'v1.k1.AAAA', ALICE),
      await refusal(cipher, await cipher.encrypt(SECRET, ALICE), BOB),
      await cipher.encrypt(SECRET, { userId: 7 as unknown as string }).then(
        () => new Error('encrypted'),
        (error: unknown) => error as Error,
      ),
    ];

    for (const error of errors) {
      const text = `${String(error)} ${JSON.stringify(error)} ${error.stack ?? ''}`;

      expect(leaks(text, K1) || leaks(text, K2)).toBe(false);
    }
  });

  it('holds no key material on the cipher object, before or after use', async () => {
    const { inspect } = await import('node:util');
    const cipher = both();

    const look = () =>
      `${JSON.stringify(cipher)} ${inspect(cipher, { depth: 10, showHidden: true })} ${Object.keys(cipher).join(',')}`;

    expect(leaks(look(), K1) || leaks(look(), K2)).toBe(false);

    await cipher.decrypt(await cipher.encrypt(SECRET, ALICE), ALICE);

    expect(leaks(look(), K1) || leaks(look(), K2)).toBe(false);
  });

  it('copies the key it is given: changing the caller array afterwards changes nothing', async () => {
    const mutable = K1.slice();
    const cipher = aesGcmCipher({ keys: { k1: mutable }, current: 'k1' });

    mutable.fill(0);

    const sealed = await cipher.encrypt(SECRET, ALICE);
    const reference = aesGcmCipher({ keys: { k1: K1 }, current: 'k1' });

    expect(await reference.decrypt(sealed, ALICE)).toEqual(SECRET);
  });
});
