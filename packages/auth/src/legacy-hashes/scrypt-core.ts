/**
 * scrypt (RFC 7914): the runtime's native `crypto.scrypt` where it has one,
 * and otherwise this module's plain JavaScript (Salsa20/8, BlockMix and ROMix
 * over PBKDF2-HMAC-SHA-256 with one iteration), which runs on every runtime
 * the core runs on with no native module. The JavaScript runs in slices with
 * a macrotask between them, as bcrypt does, so a verify never holds the event
 * loop for more than a few milliseconds at a time.
 */
import { pbkdf2Sync } from './pbkdf2-core';
import { yieldToEventLoop } from './yield';

export interface ScryptParameters {
  /** CPU and memory cost, a power of two above 1. */
  readonly cost: number;
  readonly blockSize: number;
  readonly parallelism: number;
}

/** The bytes ROMix holds for these parameters: 128 * r * N. */
export const scryptMemory = ({ cost, blockSize }: ScryptParameters): number =>
  128 * blockSize * cost;

/**
 * Salsa20/8 calls per slice of ROMix. One BlockMix makes 2r of them, so a
 * slice is 1,024 BlockMix at r = 16 and 2,048 at r = 8: about 3 ms of the
 * event loop on Bun (measured).
 */
export const SALSA_PER_SLICE = 32_768;

const rotl = (x: number, n: number): number => (x << n) | (x >>> (32 - n));

/** Salsa20/8 core on the 16 words of `b`, in place. */
function salsa208(b: Uint32Array): void {
  let x0 = b[0] as number;
  let x1 = b[1] as number;
  let x2 = b[2] as number;
  let x3 = b[3] as number;
  let x4 = b[4] as number;
  let x5 = b[5] as number;
  let x6 = b[6] as number;
  let x7 = b[7] as number;
  let x8 = b[8] as number;
  let x9 = b[9] as number;
  let x10 = b[10] as number;
  let x11 = b[11] as number;
  let x12 = b[12] as number;
  let x13 = b[13] as number;
  let x14 = b[14] as number;
  let x15 = b[15] as number;

  for (let i = 0; i < 8; i += 2) {
    x4 ^= rotl(x0 + x12, 7);
    x8 ^= rotl(x4 + x0, 9);
    x12 ^= rotl(x8 + x4, 13);
    x0 ^= rotl(x12 + x8, 18);
    x9 ^= rotl(x5 + x1, 7);
    x13 ^= rotl(x9 + x5, 9);
    x1 ^= rotl(x13 + x9, 13);
    x5 ^= rotl(x1 + x13, 18);
    x14 ^= rotl(x10 + x6, 7);
    x2 ^= rotl(x14 + x10, 9);
    x6 ^= rotl(x2 + x14, 13);
    x10 ^= rotl(x6 + x2, 18);
    x3 ^= rotl(x15 + x11, 7);
    x7 ^= rotl(x3 + x15, 9);
    x11 ^= rotl(x7 + x3, 13);
    x15 ^= rotl(x11 + x7, 18);
    x1 ^= rotl(x0 + x3, 7);
    x2 ^= rotl(x1 + x0, 9);
    x3 ^= rotl(x2 + x1, 13);
    x0 ^= rotl(x3 + x2, 18);
    x6 ^= rotl(x5 + x4, 7);
    x7 ^= rotl(x6 + x5, 9);
    x4 ^= rotl(x7 + x6, 13);
    x5 ^= rotl(x4 + x7, 18);
    x11 ^= rotl(x10 + x9, 7);
    x8 ^= rotl(x11 + x10, 9);
    x9 ^= rotl(x8 + x11, 13);
    x10 ^= rotl(x9 + x8, 18);
    x12 ^= rotl(x15 + x14, 7);
    x13 ^= rotl(x12 + x15, 9);
    x14 ^= rotl(x13 + x12, 13);
    x15 ^= rotl(x14 + x13, 18);
  }

  b[0] = ((b[0] as number) + x0) >>> 0;
  b[1] = ((b[1] as number) + x1) >>> 0;
  b[2] = ((b[2] as number) + x2) >>> 0;
  b[3] = ((b[3] as number) + x3) >>> 0;
  b[4] = ((b[4] as number) + x4) >>> 0;
  b[5] = ((b[5] as number) + x5) >>> 0;
  b[6] = ((b[6] as number) + x6) >>> 0;
  b[7] = ((b[7] as number) + x7) >>> 0;
  b[8] = ((b[8] as number) + x8) >>> 0;
  b[9] = ((b[9] as number) + x9) >>> 0;
  b[10] = ((b[10] as number) + x10) >>> 0;
  b[11] = ((b[11] as number) + x11) >>> 0;
  b[12] = ((b[12] as number) + x12) >>> 0;
  b[13] = ((b[13] as number) + x13) >>> 0;
  b[14] = ((b[14] as number) + x14) >>> 0;
  b[15] = ((b[15] as number) + x15) >>> 0;
}

/** BlockMix: `b` (2r blocks of 16 words) into `y`, then shuffled back into `b`. */
function blockMix(b: Uint32Array, y: Uint32Array, r: number, x: Uint32Array): void {
  x.set(b.subarray((2 * r - 1) * 16, 2 * r * 16));

  for (let i = 0; i < 2 * r; i++) {
    for (let j = 0; j < 16; j++) x[j] = (x[j] as number) ^ (b[i * 16 + j] as number);

    salsa208(x);
    // Even blocks to the first half, odd blocks to the second.
    y.set(x, ((i >> 1) + (i & 1) * r) * 16);
  }

  b.set(y);
}

async function romix(block: Uint32Array, n: number, r: number): Promise<void> {
  const words = 32 * r;
  const v = new Uint32Array(words * n);
  const y = new Uint32Array(words);
  const x = new Uint32Array(16);
  // At least one BlockMix per slice, however large r is.
  const perSlice = Math.max(1, Math.floor(SALSA_PER_SLICE / (2 * r)));

  for (let i = 0; i < n; i++) {
    if (i > 0 && i % perSlice === 0) await yieldToEventLoop();

    v.set(block, i * words);
    blockMix(block, y, r, x);
  }

  for (let i = 0; i < n; i++) {
    if (i % perSlice === 0) await yieldToEventLoop();

    // Integerify: the first word of the last 64-byte block, modulo N (a power of two).
    const j = (block[(2 * r - 1) * 16] as number) & (n - 1);

    for (let k = 0; k < words; k++) block[k] = (block[k] as number) ^ (v[j * words + k] as number);

    blockMix(block, y, r, x);
  }
}

/**
 * scrypt(password, salt, N, r, p, length) in JavaScript, in slices of
 * `SALSA_PER_SLICE` Salsa20/8 calls with a macrotask between them. Parameters
 * are checked by the caller.
 */
export async function scrypt(
  password: Uint8Array,
  salt: Uint8Array,
  { cost, blockSize, parallelism }: ScryptParameters,
  length: number,
): Promise<Uint8Array> {
  const chunk = 128 * blockSize;
  const b = pbkdf2Sync('SHA-256', password, salt, 1, chunk * parallelism);
  const words = new Uint32Array(chunk / 4);
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength);

  for (let i = 0; i < parallelism; i++) {
    for (let k = 0; k < words.length; k++) words[k] = view.getUint32(i * chunk + k * 4, true);

    await romix(words, cost, blockSize);

    for (let k = 0; k < words.length; k++)
      view.setUint32(i * chunk + k * 4, words[k] as number, true);
  }

  return pbkdf2Sync('SHA-256', password, b, 1, length);
}

/** Node's callback `crypto.scrypt`, as Node, Bun, Deno and workerd (with `nodejs_compat`) have it. */
export type NativeScrypt = (
  password: Uint8Array,
  salt: Uint8Array,
  length: number,
  options: { readonly N: number; readonly r: number; readonly p: number; readonly maxmem: number },
  done: (error: Error | null, key: Uint8Array) => void,
) => void;

type BuiltinHost = {
  readonly process?: { readonly getBuiltinModule?: (id: string) => unknown };
};

/**
 * Node's `crypto.scrypt` where the runtime has it, otherwise undefined. Found
 * through `process.getBuiltinModule` rather than an import, so a bundler for
 * a browser never sees `node:crypto` (the same lookup as `crypto/hash.ts`).
 * It runs off the event loop and natively, so a sign-in on an old hash does
 * not hold the server for the length of a JavaScript scrypt.
 */
export function findNativeScrypt(host: unknown = globalThis): NativeScrypt | undefined {
  try {
    const crypto = (host as BuiltinHost).process?.getBuiltinModule?.('node:crypto') as
      { readonly scrypt?: unknown } | undefined;

    const native = crypto?.scrypt;

    return typeof native === 'function' ? (native as NativeScrypt) : undefined;
  } catch {
    return undefined;
  }
}

/** Node's maxmem for `parameters`, as `scryptWith` passes it: room for ROMix's array and the block beside it. */
const nativeMaxmem = (parameters: ScryptParameters): number =>
  2 * scryptMemory(parameters) + 1024 * 1024;

/**
 * Whether OpenSSL's scrypt runs `parameters` under the `maxmem` `scryptWith`
 * gives it: N below 2^(16r) and at most 2^32 - 1, 128 * r * p at most 2^31 - 1
 * (OpenSSL's block length, which also keeps r * p below 2^30), a key of at most
 * 64 bytes (Deno before 2.8 refuses longer ones), and 128 * r * (N + 2 + p)
 * bytes within maxmem. A row outside these makes the native call throw
 * whatever the runtime's memory (Bun's BoringSSL is looser on a few rows with a tiny N and a large r), so it says nothing about the native scrypt
 * and is computed in JavaScript from the start.
 */
export function nativeAcceptsScrypt(parameters: ScryptParameters, keyLength: number): boolean {
  const { cost, blockSize, parallelism } = parameters;

  return (
    16 * blockSize > Math.log2(cost) &&
    // Deno before 2.8 (a Rust scrypt crate) refuses keys above 64 bytes.
    keyLength <= 64 &&
    cost <= 2 ** 32 - 1 &&
    128 * blockSize * parallelism <= 2 ** 31 - 1 &&
    128 * blockSize * (cost + 2 + parallelism) <= nativeMaxmem(parameters)
  );
}

/**
 * scrypt through `native` when given, and in JavaScript when there is none or
 * it fails (a runtime that caps its memory lower than the verifier's bound).
 * The JavaScript runs through `bound` when one is given, so a fallback that
 * only happens at run time still takes a place under the caller's bound.
 * `onNativeFailure` is called with the error when `native` fails, before the JavaScript runs.
 */
export async function scryptWith(
  native: NativeScrypt | undefined,
  password: Uint8Array,
  salt: Uint8Array,
  parameters: ScryptParameters,
  length: number,
  bound: <T>(work: () => Promise<T>) => Promise<T> = (work) => work(),
  onNativeFailure?: (error: unknown) => void,
): Promise<Uint8Array> {
  if (native) {
    try {
      return await new Promise<Uint8Array>((resolve, reject) => {
        native(
          password,
          salt,
          length,
          {
            N: parameters.cost,
            r: parameters.blockSize,
            p: parameters.parallelism,
            // Room for ROMix's array and the block the native code keeps beside it.
            maxmem: nativeMaxmem(parameters),
          },
          (error, key) => (error ? reject(error) : resolve(new Uint8Array(key))),
        );
      });
    } catch (error) {
      // Computed below instead, to the same bytes.
      onNativeFailure?.(error);
    }
  }

  return bound(() => scrypt(password, salt, parameters, length));
}
