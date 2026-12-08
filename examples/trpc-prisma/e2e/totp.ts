// What an authenticator app does with the key the account page shows: the
// RFC 6238 code (HMAC-SHA-1, 30-second steps, 6 digits). The tests stand in
// for the phone with it.
import { createHmac } from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32(text: string): Buffer {
  const clean = text.replace(/[\s=]/gu, '').toUpperCase();
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;

  for (const char of clean) {
    const index = ALPHABET.indexOf(char);

    if (index === -1) throw new Error('Not a base32 key');

    value = (value << 5) | index;
    bits += 5;

    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }

  return Buffer.from(bytes);
}

/** The code for the 30-second step `atMs` falls in, plus `offset` steps. */
export function totp(secret: string, atMs: number, offset = 0): string {
  const step = Math.floor(atMs / 30_000) + offset;
  const counter = Buffer.alloc(8);

  counter.writeBigUInt64BE(BigInt(step));

  const digest = createHmac('sha1', base32(secret)).update(counter).digest();
  const at = (digest[digest.length - 1] ?? 0) & 0x0f;
  const code = (digest.readUInt32BE(at) & 0x7fffffff) % 1_000_000;

  return String(code).padStart(6, '0');
}
