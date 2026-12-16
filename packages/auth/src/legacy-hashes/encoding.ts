/**
 * Strict decoders for the encodings imported hashes use. Every decoder accepts
 * one spelling per byte string only: a value with unused bits set, the wrong
 * padding or a character outside its alphabet is refused (undefined), never
 * read leniently, so two different stored strings can never decode to the
 * same bytes.
 */

/** Standard base64 (RFC 4648 section 4). */
export const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
/** passlib's adapted base64: the standard alphabet with `.` in place of `+`. */
export const ADAPTED_BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./';
/** bcrypt's own base64 alphabet, in its own order. */
export const BCRYPT_BASE64 = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

const encoder = new TextEncoder();

export const utf8 = (text: string): Uint8Array => encoder.encode(text);

/** Encodes bytes in a 64-character alphabet, most significant bits first, without padding. */
export function encodeRadix64(bytes: Uint8Array, alphabet: string): string {
  let out = '';
  let buffer = 0;
  let bits = 0;

  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;

    while (bits >= 6) {
      bits -= 6;
      out += alphabet.charAt((buffer >>> bits) & 63);
    }

    buffer &= (1 << bits) - 1;
  }

  if (bits > 0) out += alphabet.charAt((buffer << (6 - bits)) & 63);

  return out;
}

/**
 * Decodes unpadded text in a 64-character alphabet. Refuses a character
 * outside the alphabet, a length no byte string encodes to (one leftover
 * character) and set bits after the last byte.
 */
export function decodeRadix64(text: string, alphabet: string): Uint8Array | undefined {
  if (text.length % 4 === 1) return undefined;

  const out = new Uint8Array(Math.floor((text.length * 6) / 8));
  let buffer = 0;
  let bits = 0;
  let at = 0;

  for (const char of text) {
    const value = alphabet.indexOf(char);

    if (value < 0) return undefined;

    buffer = (buffer << 6) | value;
    bits += 6;

    if (bits >= 8) {
      bits -= 8;
      out[at++] = (buffer >>> bits) & 0xff;
    }

    buffer &= (1 << bits) - 1;
  }

  // The bits left over must be zero: otherwise another string decodes the same.
  return buffer === 0 ? out : undefined;
}

/** Standard base64 with its `=` padding, exactly as RFC 4648 writes it. */
export function decodePaddedBase64(text: string): Uint8Array | undefined {
  if (text.length % 4 !== 0) return undefined;

  // With the length a multiple of four, one or two `=` are exactly the padding
  // the body needs; a stray `=` elsewhere is outside the alphabet.
  return decodeRadix64(text.replace(/={1,2}$/u, ''), BASE64);
}

const HEX = /^(?:[0-9a-f]{2})+$/u;

/** Lowercase hex only, an even number of digits. */
export function decodeLowerHex(text: string): Uint8Array | undefined {
  if (!HEX.test(text)) return undefined;

  const out = new Uint8Array(text.length / 2);

  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);

  return out;
}

export function encodeLowerHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** A decimal without a sign or leading zero, within [min, max]; undefined otherwise. */
export function boundedInteger(text: string, min: number, max: number): number | undefined {
  if (!/^[1-9]\d{0,9}$/u.test(text)) return undefined;

  const value = Number(text);

  return value >= min && value <= max ? value : undefined;
}
