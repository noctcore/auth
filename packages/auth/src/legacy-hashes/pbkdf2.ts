/**
 * Verifying imported PBKDF2 hashes with SHA-256 or SHA-512. Verify only: the
 * package never writes PBKDF2.
 */
import {
  ADAPTED_BASE64,
  BASE64,
  boundedInteger,
  decodePaddedBase64,
  decodeRadix64,
  utf8,
} from './encoding';
import { pbkdf2, type Pbkdf2Digest } from './pbkdf2-core';
import type { HasherLogger, LegacyHashVerifier } from './verifier';
import { bytesEqual } from '../crypto/hash';
import { assertCount } from '../shared/config-checks';
import { errorClassName } from '../shared/describe-error';
import { guardedCall } from '../shared/guarded-call';

export interface Pbkdf2VerifierOptions {
  /**
   * The highest iteration count a stored hash may carry. A hash above it is
   * not recognised, and is refused after the work of an unknown address
   * instead. Default 5,000,000 (Django 6.1 writes 1,500,000). On Cloudflare's
   * deployed Workers, whose Web Crypto refuses more than 100,000, set it to
   * 100,000 so the rows above it are counted as unreadable up front.
   */
  readonly maxIterations?: number;
}

const DEFAULT_MAX_ITERATIONS = 5_000_000;
const MIN_SALT = 8;
const MAX_SALT = 128;
const MIN_KEY = 16;
const MAX_KEY = 128;

interface Parsed {
  readonly digest: Pbkdf2Digest;
  readonly iterations: number;
  readonly salt: Uint8Array;
  readonly key: Uint8Array;
}

/**
 * Set once a Web Crypto refusal is logged: one line per copy of this module
 * (a bundle that carries two copies logs twice), not one per sign-in. A
 * verifier without a logger does not spend it.
 */
let refusalLogged = false;

/**
 * Logs the first Web Crypto refusal of this module instance, so the operator learns
 * why those sign-ins fail as a wrong password. The line names the digest, the
 * count and the error's class: never the password, the hash or a user id.
 */
function logRefusal(logger: HasherLogger | undefined, parsed: Parsed, error: unknown): void {
  if (refusalLogged || !logger) return;

  refusalLogged = true;

  const warn = () =>
    logger.warn(
      "PBKDF2 hash refused: this runtime's Web Crypto will not run its iteration count, so the sign-in failed as a wrong password. Set pbkdf2Verifier({ maxIterations }) to the runtime's limit and send these users a password reset.",
      { digest: parsed.digest, iterations: parsed.iterations, error: errorClassName(error) },
    );

  // A logger that fails never turns a refusal into a thrown verify.
  guardedCall(warn, () => undefined);
}

const DIGESTS: Readonly<Record<string, Pbkdf2Digest>> = { sha256: 'SHA-256', sha512: 'SHA-512' };
const DIGEST_BYTES = { 'SHA-256': 32, 'SHA-512': 64 } as const;

// $pbkdf2-<digest>$<rounds>$<salt>$<key>, passlib's form, in its adapted
// base64 (`.` for `+`), or $pbkdf2-<digest>$i=<rounds>$<salt>$<key>, the PHC
// string form (`@phc/pbkdf2`), in standard base64. Neither is padded.
const MODULAR =
  /^\$pbkdf2-(sha256|sha512)\$(i=)?(\d{1,10})\$([A-Za-z0-9./+]+)\$([A-Za-z0-9./+]+)$/u;

function parseModular(stored: string, maxIterations: number): Parsed | undefined {
  const match = MODULAR.exec(stored);

  if (!match) return undefined;

  const [, name, phc, rounds, saltText, keyText] = match as unknown as [
    string,
    string,
    string | undefined,
    string,
    string,
    string,
  ];

  const alphabet = phc ? BASE64 : ADAPTED_BASE64;
  const digest = DIGESTS[name];
  const iterations = boundedInteger(rounds, 1, maxIterations);
  const salt = decodeRadix64(saltText, alphabet);
  const key = decodeRadix64(keyText, alphabet);

  if (!digest || iterations === undefined || !salt || !key) return undefined;

  return { digest, iterations, salt, key };
}

// Django's PBKDF2PasswordHasher: pbkdf2_<digest>$<iterations>$<salt>$<key>,
// the salt's text itself as the salt, the key as long as the digest, in
// padded standard base64.
const DJANGO = /^pbkdf2_(sha256|sha512)\$(\d{1,10})\$([A-Za-z0-9]{1,128})\$([A-Za-z0-9+/=]+)$/u;

function parseDjango(stored: string, maxIterations: number): Parsed | undefined {
  const match = DJANGO.exec(stored);

  if (!match) return undefined;

  const [, name, rounds, saltText, keyText] = match as unknown as [
    string,
    string,
    string,
    string,
    string,
  ];

  const digest = DIGESTS[name];
  const iterations = boundedInteger(rounds, 1, maxIterations);
  const key = decodePaddedBase64(keyText);

  if (!digest || iterations === undefined || key?.length !== DIGEST_BYTES[digest]) return undefined;

  return { digest, iterations, salt: utf8(saltText), key };
}

/**
 * A verifier for PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512 in these encodings:
 *
 * - `$pbkdf2-sha256$<rounds>$<salt>$<key>` (and `-sha512`), passlib's form,
 *   in its adapted base64;
 * - `$pbkdf2-sha256$i=<rounds>$<salt>$<key>` (and `-sha512`), the PHC string
 *   form, in standard base64;
 * - `pbkdf2_sha256$<iterations>$<salt>$<key>` (and `pbkdf2_sha512`), Django's.
 *
 * The iteration count must be 1 to `maxIterations`, the salt 8 to 128 bytes
 * (Django's: 1 to 128 letters and digits) and the key 16 to 128 bytes (Django's:
 * the digest's length), each part the one canonical spelling of its bytes, or
 * the value is not recognised. SHA-1 hashes are not read.
 *
 * Runs on the runtime's native Web Crypto (Django's 1,500,000 SHA-256
 * iterations: 0.1 to 0.3 s of CPU in native code, 0.3 to 0.4 s with SHA-512).
 * Where Web Crypto refuses the count (Cloudflare's deployed Workers refuse
 * more than 100,000) the hash is refused, never computed in JavaScript, so
 * those users reset. The first refusal in this module instance is logged through the
 * app's logger (`createAuth`'s `logger`, passed on by `migratingHasher`;
 * with no `logger` given, nothing is logged and nothing is spent), with the
 * digest and the count only.
 *
 * Guide: Build, "Migrating an existing app".
 */
export function pbkdf2Verifier(options?: Pbkdf2VerifierOptions | null): LegacyHashVerifier {
  options ??= {};
  assertCount('pbkdf2Verifier: maxIterations', options.maxIterations);

  const maxIterations = options.maxIterations ?? DEFAULT_MAX_ITERATIONS;
  let logger: HasherLogger | undefined;

  const parse = (stored: unknown): Parsed | undefined => {
    if (typeof stored !== 'string') return undefined;

    const parsed = parseModular(stored, maxIterations) ?? parseDjango(stored, maxIterations);

    if (!parsed) return undefined;

    const django = !stored.startsWith('$');
    const saltOk = django || (parsed.salt.length >= MIN_SALT && parsed.salt.length <= MAX_SALT);
    const keyOk = parsed.key.length >= MIN_KEY && parsed.key.length <= MAX_KEY;

    return saltOk && keyOk ? parsed : undefined;
  };

  return {
    name: 'pbkdf2',
    // Web Crypto computes off the JavaScript thread, so the bound on verifies skips it.
    runsOnJavaScript: () => false,
    recognises: (stored) => parse(stored) !== undefined,
    useLogger(next) {
      logger = next;
    },
    async verify(stored, password) {
      const parsed = parse(stored);

      if (!parsed || typeof password !== 'string') return false;

      try {
        const derived = await pbkdf2(
          parsed.digest,
          utf8(password),
          parsed.salt,
          parsed.iterations,
          parsed.key.length,
        );

        return bytesEqual(derived, parsed.key);
      } catch (error) {
        // This runtime's Web Crypto refuses the count: a refusal, not seconds of JavaScript.
        logRefusal(logger, parsed, error);

        return false;
      }
    },
  };
}
