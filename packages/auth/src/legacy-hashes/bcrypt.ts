/**
 * Verifying imported bcrypt hashes (`$2a$`, `$2b$`, `$2y$`). Verify only: the
 * package never writes bcrypt.
 *
 * bcrypt reads at most 72 bytes of a password and many implementations stop
 * at the first NUL byte, so a password of 72 bytes or more, or one with a
 * NUL, would verify for anyone who knows only its start. This verifier
 * refuses both instead: it still runs the full key schedule (so the refusal
 * takes as long as a real check) and then answers false whatever the result.
 *
 * Pure JavaScript (Blowfish's expensive key schedule, Provos and Mazieres,
 * 1999), so it runs on every runtime the core runs on, workers included. The
 * schedule runs in slices with a macrotask between them, so a verify never
 * holds the event loop for more than a few milliseconds at a time.
 */
import { PI_HEX } from './blowfish-pi';
import { BCRYPT_BASE64, decodeRadix64, encodeRadix64, utf8 } from './encoding';
import type { LegacyHashVerifier } from './verifier';
import { bytesEqual } from '../crypto/hash';
import { assertCount } from '../shared/config-checks';
import { AuthConfigError } from '../shared/errors';

export interface BcryptVerifierOptions {
  /**
   * The highest cost (log2 of the rounds) a stored hash may carry. A hash
   * above it is not recognised, and is refused after the work of an unknown
   * address instead. Default 12, the highest default of the common bcrypt
   * writers (Laravel, Django, Devise, PHP 8.4); each step doubles the CPU a
   * sign-in costs. At most 31.
   */
  readonly maxCost?: number;
}

/**
 * The longest password bcrypt tells apart from others, in UTF-8 bytes: it
 * keys Blowfish with 72 bytes, the last of them the closing NUL for a
 * 71-byte password, so a password of 72 bytes or more is refused.
 */
export const BCRYPT_MAX_PASSWORD_BYTES = 71;

/** The bytes bcrypt keys Blowfish with. */
const KEY_BYTES = 72;
const DEFAULT_MAX_COST = 12;
/**
 * Expensive rounds per slice of the key schedule. One round is two key
 * expansions (about 0.08 ms in a JIT), so a slice holds the event loop for
 * about 2.5 ms.
 */
const ROUNDS_PER_SLICE = 32;
const MIN_COST = 4;
const FORMAT = /^\$2[aby]\$(\d{2})\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$/u;

/** "OrpheanBeholderScryDoubt" as six big-endian words. */
const MAGIC = [0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274];

interface Parsed {
  readonly cost: number;
  readonly salt: Uint8Array;
  readonly digest: string;
}

function parse(stored: string, maxCost: number): Parsed | undefined {
  const match = FORMAT.exec(stored);

  if (!match) return undefined;

  const [, costText, saltText, digest] = match as unknown as [string, string, string, string];
  const cost = Number(costText);

  if (cost < MIN_COST || cost > maxCost) return undefined;

  const salt = decodeRadix64(saltText, BCRYPT_BASE64);

  // Both parts must be the one canonical spelling of their bytes.
  if (!salt || salt.length !== 16 || decodeRadix64(digest, BCRYPT_BASE64)?.length !== 23)
    return undefined;

  return { cost, salt, digest };
}

let initial: Uint32Array | undefined;

/** P (18 words) followed by S0 to S3 (256 words each), from pi. */
function initialState(): Uint32Array {
  if (!initial) {
    initial = new Uint32Array(PI_HEX.length / 8);

    for (let i = 0; i < initial.length; i++)
      initial[i] = Number.parseInt(PI_HEX.slice(i * 8, i * 8 + 8), 16);
  }

  return initial;
}

const P_WORDS = 18;
const S = P_WORDS;

class Blowfish {
  readonly state = Uint32Array.from(initialState());
  private readonly block = new Uint32Array(2);

  /** Enciphers `block` (L, R) in place. */
  private encipher(): void {
    const s = this.state;
    let left = this.block[0] as number;
    let right = this.block[1] as number;

    left ^= s[0] as number;

    for (let i = 1; i <= 16; i += 2) {
      right ^= this.f(left) ^ (s[i] as number);
      left ^= this.f(right) ^ (s[i + 1] as number);
    }

    this.block[0] = right ^ (s[17] as number);
    this.block[1] = left;
  }

  private f(x: number): number {
    const s = this.state;
    const a = s[S + (x >>> 24)] as number;
    const b = s[S + 256 + ((x >>> 16) & 0xff)] as number;
    const c = s[S + 512 + ((x >>> 8) & 0xff)] as number;
    const d = s[S + 768 + (x & 0xff)] as number;

    return (((a + b) ^ c) + d) >>> 0;
  }

  /**
   * Blowfish's key expansion: XOR the key into P, then replace P and every S
   * box with successive encryptions, mixing `salt` in when one is given.
   */
  expand(key: Cycle, salt: Cycle | null): void {
    const s = this.state;

    for (let i = 0; i < P_WORDS; i++) s[i] = ((s[i] as number) ^ key.next()) >>> 0;

    this.block[0] = 0;
    this.block[1] = 0;

    for (let i = 0; i < s.length; i += 2) {
      if (salt) {
        this.block[0] ^= salt.next();
        this.block[1] ^= salt.next();
      }

      this.encipher();
      s[i] = this.block[0];
      s[i + 1] = this.block[1];
    }
  }

  /** Enciphers the six magic words 64 times, as bcrypt's output step does. */
  magic(): Uint8Array {
    const words = Uint32Array.from(MAGIC);

    for (let round = 0; round < 64; round++) {
      for (let i = 0; i < words.length; i += 2) {
        this.block[0] = words[i] as number;
        this.block[1] = words[i + 1] as number;
        this.encipher();
        words[i] = this.block[0];
        words[i + 1] = this.block[1];
      }
    }

    const out = new Uint8Array(words.length * 4);

    words.forEach((word, i) => {
      out[i * 4] = word >>> 24;
      out[i * 4 + 1] = (word >>> 16) & 0xff;
      out[i * 4 + 2] = (word >>> 8) & 0xff;
      out[i * 4 + 3] = word & 0xff;
    });

    return out;
  }
}

/** Big-endian words read from `bytes` in a cycle, the way Blowfish reads a key. */
class Cycle {
  private at = 0;

  constructor(private readonly bytes: Uint8Array) {}

  next(): number {
    let word = 0;

    for (let i = 0; i < 4; i++) {
      word = (word << 8) | (this.bytes[this.at] as number);
      this.at = (this.at + 1) % this.bytes.length;
    }

    return word >>> 0;
  }

  reset(): this {
    this.at = 0;

    return this;
  }
}

/**
 * Hands the event loop back with a macrotask: other requests and timers run
 * before the next slice. `setImmediate` where it runs after pending I/O and
 * timers (Node, Bun, workerd with `nodejs_compat`), else `setTimeout(0)`.
 * Deno has `setImmediate` but runs it ahead of its timers (a 0 ms interval
 * waited 125 ms during a cost 12 verify, measured), so Deno takes `setTimeout`.
 */
function yieldToEventLoop(): Promise<void> {
  const host = globalThis as { Deno?: unknown; setImmediate?: (callback: () => void) => unknown };

  return new Promise((resolve) => {
    if (typeof host.setImmediate === 'function' && host.Deno === undefined)
      host.setImmediate(resolve);
    else setTimeout(resolve, 0);
  });
}

/** The 31-character digest bcrypt stores for `key` (with its NUL), `salt` and `cost`. */
async function digestOf(key: Uint8Array, salt: Uint8Array, cost: number): Promise<string> {
  const keyCycle = new Cycle(key);
  const saltCycle = new Cycle(salt);
  const blowfish = new Blowfish();
  const rounds = 2 ** cost;

  blowfish.expand(keyCycle, saltCycle);

  for (let round = 0; round < rounds; round++) {
    if (round > 0 && round % ROUNDS_PER_SLICE === 0) await yieldToEventLoop();

    blowfish.expand(keyCycle.reset(), null);
    blowfish.expand(saltCycle.reset(), null);
  }

  // 23 of the 24 bytes, as every bcrypt writes them.
  return encodeRadix64(blowfish.magic().subarray(0, 23), BCRYPT_BASE64);
}

/**
 * The key bcrypt hashes: the UTF-8 bytes and a closing NUL, cut at 72 bytes.
 * `refused` is set for a password bcrypt cannot tell apart from another: 72
 * bytes or more (the NUL, or more, is cut, so every password with the same
 * first 72 bytes has the same key) or one with a NUL (C bcrypt stops there).
 */
function keyFor(password: string): { key: Uint8Array; refused: boolean } {
  const bytes = utf8(password);
  const refused = bytes.length > BCRYPT_MAX_PASSWORD_BYTES || bytes.includes(0);
  const key = new Uint8Array(Math.min(bytes.length, KEY_BYTES) + 1);

  key.set(bytes.subarray(0, KEY_BYTES));

  return { key: key.subarray(0, KEY_BYTES), refused };
}

async function check(stored: unknown, password: unknown, maxCost: number): Promise<boolean> {
  const parsed = typeof stored === 'string' ? parse(stored, maxCost) : undefined;

  if (!parsed || typeof password !== 'string') return false;

  const { key, refused } = keyFor(password);
  // The full work even for a refused password, so a refusal takes as long as a check.
  const digest = await digestOf(key, parsed.salt, parsed.cost);

  return bytesEqual(utf8(digest), utf8(parsed.digest)) && !refused;
}

/**
 * A verifier for bcrypt hashes in the `$2a$`, `$2b$` and `$2y$` forms (the
 * three hash the same for any password this verifier accepts). Anything else
 * (`$2x$`, `$2$`, a salt or digest that is not the one canonical spelling, a
 * cost outside 4 to `maxCost`) is not recognised.
 *
 * A password of 72 bytes or more in UTF-8, or one that holds a NUL, never
 * verifies: bcrypt cannot tell it from every other password with the same
 * first 72 bytes (or the same bytes before the NUL). Users whose old
 * password was that long reset it.
 *
 * Each verify runs 2^cost rounds of Blowfish's key schedule in JavaScript
 * (cost 12: about 0.3 s of CPU, measured on Bun and Deno), in slices that
 * yield to the event loop, so other requests go on while it runs.
 *
 * Guide: Build, "Migrating an existing app".
 */
export function bcryptVerifier(options?: BcryptVerifierOptions | null): LegacyHashVerifier {
  options ??= {};
  assertCount('bcryptVerifier: maxCost', options.maxCost);

  const maxCost = options.maxCost ?? DEFAULT_MAX_COST;

  if (maxCost < MIN_COST || maxCost > 31)
    throw new AuthConfigError(`bcryptVerifier: maxCost must be from ${MIN_COST} to 31`);

  return {
    name: 'bcrypt',
    maxPasswordBytes: BCRYPT_MAX_PASSWORD_BYTES,
    recognises: (stored) => typeof stored === 'string' && parse(stored, maxCost) !== undefined,
    verify: (stored, password) => check(stored, password, maxCost),
  };
}
