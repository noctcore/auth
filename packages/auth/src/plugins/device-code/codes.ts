/**
 * The two codes of a device login.
 *
 * The device code is the CLI's bearer secret: 32 random bytes as hex (256
 * bits), stored only as a SHA-256 of the client id and the code, so it works
 * only for the client that started the login and a database read gives no
 * code to poll with.
 *
 * The user code is what a person types: 9 characters from the 31 letters and
 * digits that are not 0, O, 1, I or L (44 bits), shown as `XXX-XXX-XXX` and
 * read without regard to case, spaces or dashes. Short enough to guess at
 * scale, so it is stored only as an HMAC under the server secret (a leaked
 * table cannot be searched offline) and every lookup is throttled before it
 * is compared.
 */
import { sha256Hex } from '../../crypto/hash';
import { generateToken, isTokenShape, type RandomSource } from '../../crypto/random';
import { KEYED_HASH_PURPOSE } from '../../crypto/purposes';

/** Digits 2 to 9 and the letters without I, L and O. */
export const USER_CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';

export const USER_CODE_LENGTH = 9;

/** The keyed-hash purpose of user codes: no other secret is hashed under it. */
export const USER_CODE_PURPOSE = KEYED_HASH_PURPOSE.deviceUserCode;

/** The largest multiple of the alphabet size below 256: bytes above it are drawn again. */
const UNBIASED = 256 - (256 % USER_CODE_ALPHABET.length);

const NORMALIZED = new RegExp(`^[${USER_CODE_ALPHABET}]{${USER_CODE_LENGTH}}$`, 'u');

/** A new user code, unformatted (`normalizeUserCode` form). */
export function newUserCode(random: RandomSource): string {
  let code = '';
  const bytes = new Uint8Array(32);

  while (code.length < USER_CODE_LENGTH) {
    random(bytes);

    for (const byte of bytes) {
      if (byte >= UNBIASED) continue;

      code += USER_CODE_ALPHABET[byte % USER_CODE_ALPHABET.length];

      if (code.length === USER_CODE_LENGTH) break;
    }
  }

  return code;
}

/** `ABC-DEF-GHJ`: groups of three, for reading out and typing. */
export function formatUserCode(code: string): string {
  return code.replace(/(.{3})(?=.)/gu, '$1-');
}

/**
 * The code as typed, in its stored form: upper case, without spaces and
 * dashes. Null for anything that cannot be a user code (a wrong length, a
 * character outside the alphabet, not a string).
 */
export function normalizeUserCode(input: unknown): string | null {
  if (typeof input !== 'string' || input.length > 32) return null;

  const code = input.replace(/[\s-]/gu, '').toUpperCase();

  return NORMALIZED.test(code) ? code : null;
}

/** A new device code. */
export function newDeviceCode(random: RandomSource): string {
  return generateToken(random);
}

/** Whether a polled value could be a device code. */
export function isDeviceCode(value: unknown): value is string {
  return isTokenShape(value);
}

/**
 * The token of a login's API key grant, derived from the device code: never
 * stored, so only the CLI holding the device code can redeem the grant.
 */
export function grantToken(clientId: string, deviceCode: string): string {
  return sha256Hex(`device-grant:${clientId}:${deviceCode}`);
}

/** The store key of a device code: bound to the client that started the login. */
export function deviceHash(clientId: string, deviceCode: string): string {
  return sha256Hex(`device-code:${clientId}:${deviceCode}`);
}
