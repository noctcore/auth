/**
 * PBKDF2 (RFC 8018) with HMAC-SHA-256 or HMAC-SHA-512.
 *
 * Web Crypto does the work, natively. A runtime whose Web Crypto refuses an
 * input (Cloudflare's deployed Workers refuse more than 100,000 iterations)
 * gets an error, not a JavaScript loop: the loop blocks the event loop, and
 * 100,000 iterations take 0.2 to 0.9 s with SHA-256 and 15 to 45 s with
 * SHA-512 (Bun and Deno, measured). scrypt uses the loop, `pbkdf2Sync`, for
 * its single iteration only.
 */
import { hmac } from '@oslojs/crypto/hmac';
import { SHA256, SHA512 } from '@oslojs/crypto/sha2';

export type Pbkdf2Digest = 'SHA-256' | 'SHA-512';

const HASHES = { 'SHA-256': SHA256, 'SHA-512': SHA512 } as const;
const BLOCK = { 'SHA-256': 32, 'SHA-512': 64 } as const;

/** PBKDF2 on `@oslojs/crypto`'s HMAC, for any password (an empty one included) and any count. */
export function pbkdf2Sync(
  digest: Pbkdf2Digest,
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number,
): Uint8Array {
  const hash = HASHES[digest];
  const size = BLOCK[digest];
  const out = new Uint8Array(length);
  const first = new Uint8Array(salt.length + 4);

  first.set(salt);

  for (let block = 1, at = 0; at < length; block++, at += size) {
    first.set(
      [block >>> 24, (block >>> 16) & 0xff, (block >>> 8) & 0xff, block & 0xff],
      salt.length,
    );

    let u = hmac(hash, password, first);
    const t = Uint8Array.from(u);

    for (let i = 1; i < iterations; i++) {
      u = hmac(hash, password, u);

      for (let j = 0; j < t.length; j++) t[j] = (t[j] as number) ^ (u[j] as number);
    }

    out.set(t.subarray(0, Math.min(size, length - at)), at);
  }

  return out;
}

/** PBKDF2 through Web Crypto; rejects where the runtime's Web Crypto refuses the input. */
export async function pbkdf2(
  digest: Pbkdf2Digest,
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number,
): Promise<Uint8Array> {
  // Copies on an ArrayBuffer of their own, which is what Web Crypto takes.
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    Uint8Array.from(password),
    'PBKDF2',
    false,
    ['deriveBits'],
  );

  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: digest, salt: Uint8Array.from(salt), iterations },
    key,
    length * 8,
  );

  return new Uint8Array(bits);
}
