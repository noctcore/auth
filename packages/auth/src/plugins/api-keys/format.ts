/**
 * The key format: `<prefix>_<key id>_<secret>`.
 *
 * - `prefix` is the app's name for its keys, so a key pasted into a public
 *   repository or a log is recognisable to a secret scanner by its shape.
 * - The key id is 12 random bytes as lowercase hex (24 characters): public,
 *   the store's lookup key and the throttle's per-key subject.
 * - The secret is 32 random bytes from the CSPRNG as lowercase hex (64
 *   characters, 256 bits). Only its SHA-256 is stored: 256 bits need no slow
 *   hash, nobody can search that space from a leaked table.
 *
 * Hex keeps the whole key one "word" (double-click selects it) and gives
 * scanners a simple pattern: `\b<prefix>_[0-9a-f]{24}_[0-9a-f]{64}\b`.
 */
import { generateToken, randomBytes, type RandomSource } from '../../crypto/random';
import { encodeHexLowerCase } from '@oslojs/encoding';

/** Random bytes in a key id. */
export const KEY_ID_BYTES = 12;

export function newKeyId(random: RandomSource): string {
  return encodeHexLowerCase(randomBytes(KEY_ID_BYTES, random));
}

/** A 256-bit secret, as lowercase hex. */
export function newSecret(random: RandomSource): string {
  return generateToken(random);
}

export function formatKey(prefix: string, id: string, secret: string): string {
  return `${prefix}_${id}_${secret}`;
}

/** The pattern of a key with this prefix, anchored, for parsing a presented key. */
export function keyPattern(prefix: string): RegExp {
  // Stryker disable next-line StringLiteral: equivalent, the pattern is ASCII only so the u flag changes nothing.
  return new RegExp(`^${prefix}_([0-9a-f]{24})_([0-9a-f]{64})$`, 'u');
}

/** The id and secret of a well-formed key, or null. */
export function parseKey(
  pattern: RegExp,
  value: string,
): { readonly id: string; readonly secret: string } | null {
  const match = pattern.exec(value);

  return match ? { id: match[1] as string, secret: match[2] as string } : null;
}
