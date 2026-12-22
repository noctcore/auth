/**
 * Verifying imported scrypt hashes. Verify only: the package never writes
 * scrypt.
 */
import {
  BASE64,
  boundedInteger,
  decodeLowerHex,
  decodePaddedBase64,
  decodeRadix64,
  utf8,
} from './encoding';
import {
  findNativeScrypt,
  type NativeScrypt,
  nativeAcceptsScrypt,
  nativeWorks,
  scryptMemory,
  scryptWith,
  type ScryptParameters,
} from './scrypt-core';
import type { BoundWork, HasherLogger, LegacyHashVerifier } from './verifier';
import { bytesEqual } from '../crypto/hash';
import { assertBoolean, assertCount } from '../shared/config-checks';
import { errorClassName } from '../shared/describe-error';
import { AuthConfigError } from '../shared/errors';
import { guardedCall } from '../shared/guarded-call';

/**
 * `<salt>:<key>` in lowercase hex, with the parameters fixed by the app
 * rather than stored in the string. Better Auth (`@better-auth/utils`,
 * checked at 0.5.3) writes this with N 16384, r 16, p 1, a 64-byte key, the
 * salt's hex text itself as the salt, and the password in NFKC.
 */
export interface ScryptColonHexFormat {
  /** N, a power of two. */
  readonly cost: number;
  /** r. */
  readonly blockSize: number;
  /** p. */
  readonly parallelism: number;
  /** The key length in bytes. */
  readonly keyLength: number;
  /** The salt as stored: `'text'` hashes the hex characters themselves, `'bytes'` the bytes they spell. */
  readonly salt: 'text' | 'bytes';
  /** NFKC-normalise the password first, as Better Auth does. Default false. */
  readonly nfkc?: boolean;
}

export interface ScryptVerifierOptions {
  /** Also read `<salt hex>:<key hex>` with these parameters. Off by default: the string names no format. */
  readonly colonHex?: ScryptColonHexFormat;
  /**
   * The most memory (128 * r * N bytes) a stored hash may ask for. A hash
   * above it is not recognised, so a row with absurd parameters cannot stall
   * a sign-in. Default 64 MiB.
   */
  readonly maxMemoryBytes?: number;
  /** The highest p a stored hash may carry. Default 16. */
  readonly maxParallelism?: number;
}

const native = findNativeScrypt();

/**
 * Set when the native scrypt fails and then fails the canary too
 * (`nativeWorks`): it is broken, not just refusing one row's parameters. It
 * holds in this module instance (a bundle that holds two copies of the package
 * has two), for every verifier made from it. From then on the JavaScript is
 * what runs, so `runsOnJavaScript` says so and a sign-in takes a refusable
 * place before its attempt is counted.
 */
let nativeFailed = false;

/**
 * Rows (N, r, p, key length) the native scrypt refused while the canary still
 * ran: they go to JavaScript with a place, every other row stays native. Bounded:
 * once it holds this many, further rows are not remembered.
 */
const refusedRows = new Set<string>();
const MAX_REFUSED_ROWS = 64;

const rowKey = (p: ScryptParameters, keyLength: number) =>
  `${p.cost}:${p.blockSize}:${p.parallelism}:${keyLength}`;

/** Warnings not yet logged: at most one for a broken native scrypt and one per remembered row. */
const pendingWarnings: Array<{ message: string; fields: Record<string, unknown> }> = [];

/** The logger most recently given to any verifier of this module instance, for a failure a verifier without one meets. */
let latestLogger: HasherLogger | undefined;

/** Logs what is pending, once a logger exists (it may come after the failure). */
function flushWarnings(logger: HasherLogger | undefined): void {
  if (!logger) return;

  for (const { message, fields } of pendingWarnings.splice(0)) {
    // A logger that fails never turns a verify into a thrown one.
    guardedCall(
      () => logger.warn(message, fields),
      () => undefined,
    );
  }
}

/**
 * What a native failure means: a canary that still passes means the row's
 * parameters are what native refused (remembered, that row alone moves to
 * JavaScript); a canary that fails means native is broken (everything moves).
 */
async function noteNativeFailure(
  native: NativeScrypt,
  parsed: Parsed,
  error: unknown,
  logger: HasherLogger | undefined,
): Promise<void> {
  const fields = {
    cost: parsed.cost,
    blockSize: parsed.blockSize,
    parallelism: parsed.parallelism,
    error: errorClassName(error),
  };

  if (nativeFailed) return;

  const works = await nativeWorks(native);

  // Another failure may have found native broken while this canary ran.
  if (nativeFailed) return;

  if (works) {
    const key = rowKey(parsed, parsed.key.length);

    if (refusedRows.has(key)) return;

    if (refusedRows.size >= MAX_REFUSED_ROWS) {
      // Too many rows refused to keep track of: every row takes a place from now on.
      nativeFailed = true;

      pendingWarnings.push({
        message: `scrypt hash: native scrypt refused more than ${MAX_REFUSED_ROWS} different parameter sets, so all scrypt sign-ins now compute in JavaScript in this process until it restarts, and may be refused with rate_limited under load.`,
        fields: { ...fields, keyLength: parsed.key.length },
      });
    } else {
      refusedRows.add(key);

      pendingWarnings.push({
        message:
          'scrypt hash: native scrypt refused these parameters, so hashes with them now compute in JavaScript and take a place under the bound on legacy verifies, and may be refused with rate_limited under load.',
        fields: { ...fields, keyLength: parsed.key.length },
      });
    }
  } else {
    nativeFailed = true;

    pendingWarnings.push({
      message:
        "scrypt hash: this runtime's native scrypt failed, so scrypt sign-ins now compute in JavaScript in this process until it restarts, and may be refused with rate_limited under load.",
      fields,
    });
  }

  flushWarnings(logger ?? latestLogger);
}

/** Whether the native scrypt is what computes `parsed`: it exists, is not broken, and is not known to refuse these parameters. */
const computesNatively = (parsed: Parsed): boolean =>
  native !== undefined &&
  !nativeFailed &&
  nativeAcceptsScrypt(parsed, parsed.key.length) &&
  !refusedRows.has(rowKey(parsed, parsed.key.length));

const DEFAULT_MAX_MEMORY = 64 * 1024 * 1024;
const DEFAULT_MAX_PARALLELISM = 16;
const MIN_KEY = 16;
const MAX_KEY = 128;
const MIN_SALT = 8;
const MAX_SALT = 128;

interface Parsed extends ScryptParameters {
  readonly salt: Uint8Array;
  readonly key: Uint8Array;
  readonly nfkc: boolean;
}

interface Limits {
  readonly maxMemoryBytes: number;
  readonly maxParallelism: number;
}

/** A safe-integer check: `&` would read only the low 32 bits of a larger N. */
const isPowerOfTwo = (n: number) =>
  Number.isSafeInteger(n) && n > 1 && 2 ** Math.round(Math.log2(n)) === n;

function withinLimits(p: ScryptParameters, limits: Limits): boolean {
  return (
    isPowerOfTwo(p.cost) &&
    p.blockSize >= 1 &&
    p.parallelism >= 1 &&
    p.parallelism <= limits.maxParallelism &&
    scryptMemory(p) <= limits.maxMemoryBytes
  );
}

// $scrypt$ln=<log2 N>,r=<r>,p=<p>$<salt>$<key>, as passlib writes it: the
// salt and key in standard base64 without padding.
const PHC =
  /^\$scrypt\$ln=([1-9]\d?),r=([1-9]\d{0,3}),p=([1-9]\d{0,3})\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/u;

function parsePhc(stored: string): Parsed | undefined {
  const match = PHC.exec(stored);

  if (!match) return undefined;

  const [, ln, r, p, saltText, keyText] = match as unknown as [
    string,
    string,
    string,
    string,
    string,
    string,
  ];

  const log = boundedInteger(ln, 1, 30);
  const salt = decodeRadix64(saltText, BASE64);
  const key = decodeRadix64(keyText, BASE64);

  if (log === undefined || !salt || !key) return undefined;

  return { cost: 2 ** log, blockSize: Number(r), parallelism: Number(p), salt, key, nfkc: false };
}

// Django's ScryptPasswordHasher: scrypt$<N>$<salt>$<r>$<p>$<key, base64 padded>,
// the salt's text itself as the salt, a 64-byte key.
const DJANGO =
  /^scrypt\$([1-9]\d{0,9})\$([A-Za-z0-9]{1,128})\$([1-9]\d{0,3})\$([1-9]\d{0,3})\$([A-Za-z0-9+/]{86}==)$/u;

function parseDjango(stored: string): Parsed | undefined {
  const match = DJANGO.exec(stored);

  if (!match) return undefined;

  const [, n, saltText, r, p, keyText] = match as unknown as [
    string,
    string,
    string,
    string,
    string,
    string,
  ];

  const key = decodePaddedBase64(keyText);

  if (!key) return undefined;

  return {
    cost: Number(n),
    blockSize: Number(r),
    parallelism: Number(p),
    salt: utf8(saltText),
    key,
    nfkc: false,
  };
}

function colonHexParser(format: ScryptColonHexFormat) {
  return (stored: string): Parsed | undefined => {
    const parts = stored.split(':');

    if (parts.length !== 2) return undefined;

    const [saltText, keyText] = parts as [string, string];
    const salt = decodeLowerHex(saltText);
    const key = decodeLowerHex(keyText);

    if (!salt || !key || key.length !== format.keyLength) return undefined;

    return {
      cost: format.cost,
      blockSize: format.blockSize,
      parallelism: format.parallelism,
      salt: format.salt === 'text' ? utf8(saltText) : salt,
      key,
      nfkc: format.nfkc === true,
    };
  };
}

function assertColonHex(format: ScryptColonHexFormat, limits: Limits): void {
  if (typeof format !== 'object' || format === null)
    throw new AuthConfigError('scryptVerifier: colonHex must be an object');

  for (const field of ['cost', 'blockSize', 'parallelism', 'keyLength'] as const) {
    if (format[field] === undefined)
      throw new AuthConfigError(`scryptVerifier: colonHex.${field} is required`);

    assertCount(`scryptVerifier: colonHex.${field}`, format[field]);
  }

  assertBoolean('scryptVerifier: colonHex.nfkc', format.nfkc);

  if (format.salt !== 'text' && format.salt !== 'bytes')
    throw new AuthConfigError(`scryptVerifier: colonHex.salt must be 'text' or 'bytes'`);

  if (!withinLimits(format, limits))
    throw new AuthConfigError(
      'scryptVerifier: colonHex needs cost a power of two and memory within maxMemoryBytes',
    );

  if (format.keyLength < MIN_KEY || format.keyLength > MAX_KEY)
    throw new AuthConfigError(
      `scryptVerifier: colonHex.keyLength must be ${MIN_KEY} to ${MAX_KEY}`,
    );
}

/**
 * A verifier for scrypt hashes in these encodings:
 *
 * - `$scrypt$ln=<log2 N>,r=<r>,p=<p>$<salt>$<key>`, the PHC string form that
 *   passlib writes (standard base64 without padding);
 * - `scrypt$<N>$<salt>$<r>$<p>$<key>`, Django's `ScryptPasswordHasher`;
 * - with `colonHex`, `<salt hex>:<key hex>` with parameters the app fixes
 *   (Better Auth's form).
 *
 * Parameters must be in bounds (N a power of two, memory within
 * `maxMemoryBytes`, p within `maxParallelism`, a salt of 8 to 128 bytes and a
 * key of 16 to 128 bytes), or the value is not recognised. Firebase's
 * modified scrypt is a different algorithm and is not read.
 *
 * It uses the runtime's native `crypto.scrypt` where there is one (Node,
 * Bun, Deno, workerd with `nodejs_compat`), and plain JavaScript elsewhere,
 * so it runs on every runtime the core runs on. A row the native scrypt is
 * known to refuse (OpenSSL needs N below 2^(16r), Deno before 2.8 refuses keys
 * above 64 bytes, workerd refuses N * r * p above 2^20) is computed in
 * JavaScript from the start. If the native scrypt fails on another row, one
 * tiny canonical native call tells why: if it passes, that row alone goes to
 * JavaScript from then on; if it fails too, the native scrypt is broken and
 * every verifier of this module instance computes in JavaScript. One warning
 * is logged either way (the parameters and error class only). The JavaScript
 * runs in slices that hand the event loop back between them, as bcrypt does:
 * the CPU is the same (N = 2^16, r = 8: about 0.2 s on Bun), but other requests
 * go on while it runs.
 *
 * Guide: Build, "Migrating an existing app".
 */
export function scryptVerifier(options?: ScryptVerifierOptions | null): LegacyHashVerifier {
  options ??= {};
  assertCount('scryptVerifier: maxMemoryBytes', options.maxMemoryBytes);
  assertCount('scryptVerifier: maxParallelism', options.maxParallelism);

  const limits: Limits = {
    maxMemoryBytes: options.maxMemoryBytes ?? DEFAULT_MAX_MEMORY,
    maxParallelism: options.maxParallelism ?? DEFAULT_MAX_PARALLELISM,
  };

  const parsers = [parsePhc, parseDjango];
  let logger: HasherLogger | undefined;

  if (options.colonHex !== undefined && options.colonHex !== null) {
    assertColonHex(options.colonHex, limits);
    parsers.push(colonHexParser({ ...options.colonHex }));
  }

  const parse = (stored: unknown): Parsed | undefined => {
    if (typeof stored !== 'string') return undefined;

    for (const parser of parsers) {
      const parsed = parser(stored);

      if (parsed)
        return withinLimits(parsed, limits) &&
          parsed.salt.length >= MIN_SALT &&
          parsed.salt.length <= MAX_SALT &&
          parsed.key.length >= MIN_KEY &&
          parsed.key.length <= MAX_KEY
          ? parsed
          : undefined;
    }

    return undefined;
  };

  return {
    name: 'scrypt',
    recognises: (stored) => parse(stored) !== undefined,
    // The native scrypt computes off the JavaScript thread. Where there is none, the
    // JavaScript runs and takes a place, and so does a row the native one refuses for its
    // parameters. A sign-in admitted before the first native failure on a row it should
    // accept was admitted as native, and its JavaScript fallback may wait without limit;
    // after the failure the native one is no longer tried and this says true, so later
    // sign-ins are admitted and may be refused.
    runsOnJavaScript(stored) {
      if (native === undefined || nativeFailed) return true;

      const parsed = parse(stored);

      return parsed !== undefined && !computesNatively(parsed);
    },
    useLogger(next) {
      logger = next;
      latestLogger = next;
      flushWarnings(next);
    },
    async verify(stored, password, bound?: BoundWork) {
      const parsed = parse(stored);

      if (!parsed || typeof password !== 'string') return false;

      const input = utf8(parsed.nfkc ? password.normalize('NFKC') : password);

      const key = await scryptWith(
        computesNatively(parsed) ? native : undefined,
        input,
        parsed.salt,
        parsed,
        parsed.key.length,
        bound,
        (error, failed) => noteNativeFailure(failed, parsed, error, logger),
      );

      return bytesEqual(key, parsed.key);
    },
  };
}
