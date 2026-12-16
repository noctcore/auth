/**
 * Verifying hashes an old app peppered with HMAC: it stored
 * `inner(encode(HMAC(pepper, password)))`, so the database alone was not
 * enough to test a guess. Verify only.
 */
import { hmac } from '@oslojs/crypto/hmac';
import { SHA256, SHA512 } from '@oslojs/crypto/sha2';
import { BASE64, encodeLowerHex, encodeRadix64, utf8 } from './encoding';
import type { BoundWork, LegacyHashVerifier } from './verifier';
import { isBytes } from '../shared/bytes';
import { assertOneOf, assertString } from '../shared/config-checks';
import { AuthConfigError } from '../shared/errors';

export interface HmacPepperVerifierOptions {
  /** The pepper the old app keyed the HMAC with: bytes, or text taken as UTF-8. */
  readonly key: Uint8Array | string;
  readonly hash: 'SHA-256' | 'SHA-512';
  /** How the old app turned the HMAC into the inner password: lowercase hex or padded standard base64. */
  readonly encoding: 'hex' | 'base64';
  /** The verifier of the stored format, such as `bcryptVerifier()`. */
  readonly inner: LegacyHashVerifier;
  /**
   * A marker every peppered value starts with in the store (removed before
   * `inner` reads it). Without one, every value `inner` recognises is taken
   * as peppered, so use it whenever peppered and plain hashes of the same
   * format share the column.
   */
  readonly prefix?: string;
}

const HASHES = { 'SHA-256': SHA256, 'SHA-512': SHA512 } as const;
const DIGEST_BYTES = { 'SHA-256': 32, 'SHA-512': 64 } as const;

const encodedLength = (bytes: number, encoding: 'hex' | 'base64') =>
  encoding === 'hex' ? bytes * 2 : Math.ceil(bytes / 3) * 4;

/**
 * A verifier for hashes made over an HMAC of the password: the stored value
 * is read by `inner`, and the password it is checked against is
 * `encoding(HMAC-<hash>(key, password))`.
 *
 * Refused at startup: a key that is empty or not bytes or text, and an inner
 * format that cannot take the encoded HMAC whole (bcrypt reads 72 bytes, so
 * SHA-512 in hex, 128 characters, or base64, 88, would be cut short: use
 * SHA-256 in hex, 64).
 *
 * Guide: Build, "Migrating an existing app".
 */
export function hmacPepperVerifier(options: HmacPepperVerifierOptions): LegacyHashVerifier {
  if (typeof options !== 'object' || options === null)
    throw new AuthConfigError('hmacPepperVerifier: options are required');

  const { hash, encoding, inner, prefix = '' } = options;
  const rawKey: unknown = options.key;

  assertOneOf('hmacPepperVerifier: hash', hash, ['SHA-256', 'SHA-512']);
  assertOneOf('hmacPepperVerifier: encoding', encoding, ['hex', 'base64']);
  assertString('hmacPepperVerifier: prefix', options.prefix);

  if (hash === undefined || encoding === undefined)
    throw new AuthConfigError('hmacPepperVerifier: hash and encoding are required');

  const key =
    typeof rawKey === 'string'
      ? utf8(rawKey)
      : isBytes(rawKey)
        ? Uint8Array.from(rawKey)
        : undefined;

  if (!key || key.length === 0)
    throw new AuthConfigError('hmacPepperVerifier: key must be non-empty bytes or text');

  if (
    typeof inner !== 'object' ||
    inner === null ||
    typeof inner.recognises !== 'function' ||
    typeof inner.verify !== 'function'
  )
    throw new AuthConfigError(
      'hmacPepperVerifier: inner must be a verifier, such as bcryptVerifier()',
    );

  const length = encodedLength(DIGEST_BYTES[hash], encoding);

  if (inner.maxPasswordBytes !== undefined && length > inner.maxPasswordBytes) {
    throw new AuthConfigError(
      `hmacPepperVerifier: ${hash} in ${encoding} is ${length} bytes, more than ${inner.name} reads (${inner.maxPasswordBytes})`,
    );
  }

  const strip = (stored: unknown): string | undefined =>
    typeof stored === 'string' && stored.startsWith(prefix)
      ? stored.slice(prefix.length)
      : undefined;

  const peppered = (password: string): string => {
    const mac = hmac(HASHES[hash], key, utf8(password));

    return encoding === 'hex'
      ? encodeLowerHex(mac)
      : encodeRadix64(mac, BASE64).padEnd(length, '=');
  };

  return {
    name: `hmac-${hash.toLowerCase()}+${inner.name}`,
    recognises(stored) {
      const rest = strip(stored);

      try {
        return rest !== undefined && inner.recognises(rest) === true;
      } catch {
        return false;
      }
    },
    useLogger(logger) {
      // The inner verifier's refusals (a PBKDF2 count) reach the same log.
      inner.useLogger?.(logger);
    },
    runsOnJavaScript(stored) {
      const rest = strip(stored);

      // The HMAC is a few microseconds; the inner format's cost decides.
      return rest === undefined || inner.runsOnJavaScript?.(rest) !== false;
    },
    async verify(stored, password, bound?: BoundWork) {
      const rest = strip(stored);

      if (rest === undefined || typeof password !== 'string') return false;

      try {
        return (await inner.verify(rest, peppered(password), bound)) === true;
      } catch {
        return false;
      }
    },
  };
}
