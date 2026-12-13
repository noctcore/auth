/**
 * A tested `SecretCipher` for the two-factor plugin's TOTP secrets and the
 * OAuth plugin's provider tokens: AES-256-GCM through WebCrypto, so it runs
 * on Node 22 and later, Bun, Deno and edge runtimes with no dependency.
 *
 * - Every encryption draws a fresh 96-bit IV from the platform CSPRNG.
 * - Every field of the context the plugin passes (the user id, and for a
 *   provider token the purpose, provider, subject and field), the format
 *   version and the key id are bound as associated data, so a ciphertext
 *   copied onto another row, user or field does not decrypt.
 * - The output names its version and its key: `v1.<key id>.<payload>`, the
 *   payload being base64url (no padding) of IV, ciphertext and the 16-byte
 *   tag. New rows use the current key; any listed key decrypts, so a key can
 *   be rotated in without re-encrypting the old rows.
 * - Keys are checked when the cipher is built: exactly 32 bytes, given as a
 *   `Uint8Array` or as base64 or base64url text, and not an obvious
 *   non-random value. No error message ever carries key material.
 * - Every decrypt failure (a wrong context, a tampered or truncated payload,
 *   an unknown version or key) rejects with the same `SecretCipherError`: the
 *   same type, the same message and no cause. A malformed ciphertext is
 *   refused before the AES pass, so it answers sooner than a tampered one.
 *
 * Bring your own `SecretCipher` instead when the key lives in a KMS or an
 * HSM that encrypts for you: the port is two async functions.
 *
 * Guide: Build, "Two-factor".
 */
import {
  decodeBase64,
  decodeBase64urlIgnorePadding,
  encodeBase64,
  encodeBase64urlNoPadding,
} from '@oslojs/encoding';

import type { SecretCipher, SecretCipherContext } from '../ports/two-factor';
import { AuthConfigError } from '../shared/errors';

/** A 32-byte AES-256 key: the bytes, or their base64 or base64url text (`openssl rand -base64 32`). */
export type AesGcmKey = Uint8Array | string;

export interface AesGcmCipherOptions {
  /**
   * Every key that may decrypt, by key id. A key id is 1 to 32 letters,
   * digits, `_` or `-`; it is written into each ciphertext. Keep the keys
   * with your other secrets, never in the database the ciphertexts live in.
   */
  readonly keys: Readonly<Record<string, AesGcmKey>> | ReadonlyMap<string, AesGcmKey>;
  /** The id of the key new ciphertexts are encrypted with. It must be in `keys`. */
  readonly current: string;
}

/**
 * The one error every refused decrypt rejects with. Its message is the same
 * whatever went wrong, and it carries no cause.
 */
export class SecretCipherError extends Error {
  override readonly name = 'SecretCipherError';

  constructor() {
    super('The ciphertext could not be decrypted');
  }
}

const VERSION = 'v1';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_ID = /^[A-Za-z0-9_-]{1,32}$/u;
const BASE64URL = /^[A-Za-z0-9_-]+$/u;
/** The longest ciphertext read: far above any TOTP secret or provider token, well below a memory problem. */
const MAX_CIPHERTEXT = 64 * 1024;

/** The length of the ciphertext of an `n`-byte secret under `keyId`. */
const sealedLength = (keyId: string, n: number): number =>
  `${VERSION}..`.length + keyId.length + Math.ceil(((IV_BYTES + n + TAG_BYTES) * 4) / 3);

/**
 * Fewer distinct byte values than this in 32 random bytes has odds of about
 * 2^-54.8; 32 random bytes that are all printable ASCII, about 2^-45.8. Either
 * refusal of a real CSPRNG key is that unlikely.
 */
const MIN_DISTINCT_BYTES = 16;
const AAD_LABEL = '@noctcore/auth secret cipher';

const utf8 = new TextEncoder();

/** Bytes on a plain ArrayBuffer, as WebCrypto takes them. */
type Bytes = Uint8Array<ArrayBuffer>;

function invalidKey(id: string, problem: string): AuthConfigError {
  // The id only: the key itself never goes into a message.
  return new AuthConfigError(`aesGcmCipher: key "${id}" ${problem}`);
}

/** The decoded bytes when they re-encode to exactly `text`, else null. */
function attempt(
  text: string,
  decode: (text: string) => Uint8Array,
  encode: (bytes: Uint8Array) => string,
): Uint8Array | null {
  try {
    const bytes = decode(text);

    return encode(bytes) === text ? bytes : null;
  } catch {
    return null;
  }
}

/** Decodes key text without guessing: it must be canonical base64 or base64url of exactly 32 bytes. */
function decodeKeyText(id: string, text: string): Uint8Array {
  // Either spelling may match a text with neither +, /, - nor _, so each is
  // tried, and the result must re-encode to the exact text in that spelling.
  const decoded = [
    attempt(text, decodeBase64, encodeBase64),
    attempt(text, decodeBase64urlIgnorePadding, encodeBase64urlNoPadding),
  ];

  const bytes = text === '' ? null : (decoded.find((candidate) => candidate !== null) ?? null);

  if (bytes === null) {
    throw invalidKey(
      id,
      'is not base64 or base64url text (no spaces or line breaks): generate one with `openssl rand -base64 32`',
    );
  }

  return bytes;
}

/** A private copy of the key, checked for length and for values no CSPRNG would produce. */
function readKey(id: string, key: unknown): Bytes {
  if (!KEY_ID.test(id))
    throw new AuthConfigError('aesGcmCipher: a key id must be 1 to 32 letters, digits, _ or -');

  let bytes: Bytes;

  // Always a private copy: a caller zeroing or reusing its array changes nothing here.
  if (typeof key === 'string') bytes = new Uint8Array(decodeKeyText(id, key));
  else if (key instanceof Uint8Array) bytes = new Uint8Array(key);
  else throw invalidKey(id, 'must be a Uint8Array or base64 text');

  if (bytes.length !== KEY_BYTES)
    throw invalidKey(id, `must be exactly ${KEY_BYTES} bytes (it has ${bytes.length})`);

  if (new Set(bytes).size < MIN_DISTINCT_BYTES)
    throw invalidKey(
      id,
      'is not random (too few distinct bytes): generate one with `openssl rand -base64 32`',
    );

  if (bytes.every((b) => b >= 0x20 && b <= 0x7e))
    throw invalidKey(
      id,
      'is printable text, not random bytes (a passphrase or an encoded key passed as bytes?)',
    );

  return bytes;
}

function readKeys(options: AesGcmCipherOptions): Map<string, Bytes> {
  const entries =
    options.keys instanceof Map
      ? [...(options.keys as ReadonlyMap<string, AesGcmKey>)]
      : Object.entries(options.keys as Readonly<Record<string, AesGcmKey>>);

  const keys = new Map<string, Bytes>();
  const seen: Uint8Array[] = [];

  for (const [id, key] of entries) {
    const bytes = readKey(id, key);

    if (seen.some((other) => other.every((b, i) => b === bytes[i])))
      throw invalidKey(id, 'repeats the material of another listed key');

    seen.push(bytes);
    keys.set(id, bytes);
  }

  if (keys.size === 0) throw new AuthConfigError('aesGcmCipher: keys must list at least one key');

  if (!keys.has(options.current))
    throw new AuthConfigError('aesGcmCipher: current must be the id of a listed key');

  return keys;
}

/**
 * The associated data: the label, the version, the key id and every field of
 * the context, sorted by name, as JSON. JSON keeps the boundaries, so
 * `{ userId: 'a', provider: 'bc' }` and `{ userId: 'ab', provider: 'c' }`
 * differ, and an absent field differs from an empty one.
 */
function associatedData(keyId: string, context: SecretCipherContext): Bytes {
  if (typeof context !== 'object' || context === null)
    throw new AuthConfigError('aesGcmCipher: the context must be an object');

  const fields: [string, string][] = [];

  for (const name of Object.keys(context).sort()) {
    const value: unknown = (context as unknown as Record<string, unknown>)[name];

    if (value === undefined) continue;

    if (typeof value !== 'string')
      throw new AuthConfigError(`aesGcmCipher: context field "${name}" must be a string`);

    fields.push([name, value]);
  }

  if (!fields.some(([name]) => name === 'userId'))
    throw new AuthConfigError('aesGcmCipher: the context must name a userId');

  return utf8.encode(JSON.stringify([AAD_LABEL, VERSION, keyId, fields]));
}

/** The payload bytes of a well-formed ciphertext, or null for anything else. */
function parse(ciphertext: unknown): { keyId: string; payload: Uint8Array } | null {
  if (typeof ciphertext !== 'string' || ciphertext.length > MAX_CIPHERTEXT) return null;

  const parts = ciphertext.split('.');

  if (parts.length !== 3) return null;

  const [version = '', keyId = '', text = ''] = parts;

  if (version !== VERSION || !KEY_ID.test(keyId) || !BASE64URL.test(text)) return null;

  // One spelling per payload: no padding, no trailing bits that decode the same.
  const payload = attempt(text, decodeBase64urlIgnorePadding, encodeBase64urlNoPadding);

  if (payload === null || payload.length < IV_BYTES + TAG_BYTES) return null;

  return { keyId, payload };
}

/**
 * Builds an AES-256-GCM `SecretCipher`. Throws `AuthConfigError` at once for
 * a missing, short, long, malformed, repeated or obviously non-random key, or
 * a `current` that is not listed.
 *
 * @example
 * ```ts
 * import { aesGcmCipher } from '@noctcore/auth/cipher';
 *
 * const cipher = aesGcmCipher({
 *   // `openssl rand -base64 32`, from your secret store
 *   keys: { k1: process.env.TOTP_KEY_K1 ?? '' },
 *   current: 'k1',
 * });
 * ```
 */
export function aesGcmCipher(options: AesGcmCipherOptions): SecretCipher {
  const raw = readKeys(options);
  const current = options.current;
  // Each key is imported once, on first use, as a non-extractable CryptoKey;
  // the private copy of its bytes is wiped as soon as it is imported.
  const imported = new Map<string, Promise<CryptoKey>>();

  const cryptoKey = (id: string): Promise<CryptoKey> | null => {
    const cached = imported.get(id);

    if (cached) return cached;

    const bytes = raw.get(id);

    if (!bytes) return null;

    const pending = globalThis.crypto.subtle
      .importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
      .then((key) => {
        bytes.fill(0);
        raw.delete(id);

        return key;
      });

    imported.set(id, pending);

    return pending;
  };

  return {
    async encrypt(secret, context) {
      if (!(secret instanceof Uint8Array))
        throw new AuthConfigError('aesGcmCipher: the secret must be a Uint8Array');

      const additionalData = associatedData(current, context);

      // decrypt refuses anything longer, so it is refused here, before it is stored.
      if (sealedLength(current, secret.length) > MAX_CIPHERTEXT)
        throw new AuthConfigError('aesGcmCipher: the secret is too long to encrypt');

      const key = await (cryptoKey(current) as Promise<CryptoKey>);
      const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));

      const sealed = new Uint8Array(
        await globalThis.crypto.subtle.encrypt(
          { name: 'AES-GCM', iv, additionalData, tagLength: TAG_BYTES * 8 },
          key,
          new Uint8Array(secret),
        ),
      );

      const payload = new Uint8Array(IV_BYTES + sealed.length);

      payload.set(iv);
      payload.set(sealed, IV_BYTES);

      return `${VERSION}.${current}.${encodeBase64urlNoPadding(payload)}`;
    },

    async decrypt(ciphertext, context) {
      // A malformed context is the caller's bug, not the ciphertext's: it
      // throws its own error before anything is read.
      const parsed = parse(ciphertext);

      if (!parsed) {
        associatedData(current, context);

        throw new SecretCipherError();
      }

      const additionalData = associatedData(parsed.keyId, context);
      const pending = cryptoKey(parsed.keyId);

      if (!pending) throw new SecretCipherError();

      try {
        const opened = await globalThis.crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: new Uint8Array(parsed.payload.subarray(0, IV_BYTES)),
            additionalData,
            tagLength: TAG_BYTES * 8,
          },
          await pending,
          new Uint8Array(parsed.payload.subarray(IV_BYTES)),
        );

        return new Uint8Array(opened);
      } catch {
        throw new SecretCipherError();
      }
    },
  };
}
