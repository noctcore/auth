/**
 * OIDC ID token verification on the platform's WebCrypto, with no JOSE
 * library: `arctic` only decodes an ID token, it never checks one.
 *
 * - The signature: only the algorithms the app allows (default RS256), never
 *   `none` or a shared-secret HMAC, so a token cannot pick a weaker check;
 *   the key comes from the provider's key set by `kid`, must be of the
 *   algorithm's key type (and curve), marked for signing if marked at all,
 *   and of the same algorithm if it names one. A token without `kid` needs
 *   exactly one such key. A token with `crit` is refused.
 * - The claims: `iss` exactly the configured issuer (a named provider
 *   built in may also pass, internally, the other exact spellings it
 *   documents for itself); `aud` the client id
 *   (with several audiences, `azp` must be the client id too); `exp` in the
 *   future; `iat` and `nbf` at most a minute ahead of this clock; `nonce`
 *   equal, in constant time, to the one sent with the request; `sub` a
 *   non-empty string of at most 255 characters.
 *
 * Every refusal throws an `OAuthError` with a fixed reason.
 */
import { decodeBase64urlIgnorePadding } from '@oslojs/encoding';
import { OAuthError } from './errors';
import { secretsEqual } from '../../crypto/hash';

/** The signature algorithms an ID token may use. */
export type IdTokenAlgorithm =
  'RS256' | 'RS384' | 'RS512' | 'PS256' | 'PS384' | 'PS512' | 'ES256' | 'ES384' | 'EdDSA';

/** A public key from a provider's key set (RFC 7517), the fields the check reads. */
export interface Jwk {
  readonly kty?: unknown;
  readonly kid?: unknown;
  readonly use?: unknown;
  readonly alg?: unknown;
  readonly crv?: unknown;
  readonly n?: unknown;
  readonly e?: unknown;
  readonly x?: unknown;
  readonly y?: unknown;
}

interface AlgorithmSpec {
  readonly kty: string;
  readonly crv?: string;
  /** What a key's own `alg` may say, when not the algorithm's name. */
  readonly keyAlgs?: readonly string[];
  readonly importAs: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams;
  readonly verifyAs: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
}

const rsa = (hash: string): AlgorithmSpec => ({
  kty: 'RSA',
  importAs: { name: 'RSASSA-PKCS1-v1_5', hash },
  verifyAs: { name: 'RSASSA-PKCS1-v1_5' },
});

const pss = (hash: string, saltLength: number): AlgorithmSpec => ({
  kty: 'RSA',
  importAs: { name: 'RSA-PSS', hash },
  verifyAs: { name: 'RSA-PSS', saltLength },
});

const ec = (crv: string, hash: string): AlgorithmSpec => ({
  kty: 'EC',
  crv,
  importAs: { name: 'ECDSA', namedCurve: crv },
  verifyAs: { name: 'ECDSA', hash },
});

const ALGORITHMS: Readonly<Record<IdTokenAlgorithm, AlgorithmSpec>> = {
  RS256: rsa('SHA-256'),
  RS384: rsa('SHA-384'),
  RS512: rsa('SHA-512'),
  PS256: pss('SHA-256', 32),
  PS384: pss('SHA-384', 48),
  PS512: pss('SHA-512', 64),
  ES256: ec('P-256', 'SHA-256'),
  ES384: ec('P-384', 'SHA-384'),
  EdDSA: {
    kty: 'OKP',
    crv: 'Ed25519',
    // The fully specified name (RFC 9864), which WebCrypto writes when it exports the key.
    keyAlgs: ['EdDSA', 'Ed25519'],
    importAs: { name: 'Ed25519' },
    verifyAs: { name: 'Ed25519' },
  },
};

export const ID_TOKEN_ALGORITHMS = Object.keys(ALGORITHMS) as readonly IdTokenAlgorithm[];

/** How far ahead of this clock `iat` and `nbf` may be: the same minute the device tokens allow. */
const CLOCK_SKEW_SECONDS = 60;

const MAX_SUBJECT_LENGTH = 255;

export interface VerifyIdTokenInput {
  readonly token: string;
  /** The provider's keys; `refresh` asks for a fresh copy once, for a `kid` it does not know. */
  readonly keys: (refresh: boolean) => Promise<readonly Jwk[]>;
  readonly issuer: string;
  readonly clientId: string;
  readonly nonce: string;
  readonly algorithms: readonly IdTokenAlgorithm[];
  /** ms since the epoch. */
  readonly now: number;
}

/** The claims of a verified ID token. */
export interface IdTokenClaims {
  readonly sub: string;
  readonly [claim: string]: unknown;
}

function decodeJson(part: string, reason: string): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(decodeBase64urlIgnorePadding(part)));

    if (typeof value === 'object' && value !== null && !Array.isArray(value))
      return value as Record<string, unknown>;
  } catch {
    // Falls through to the refusal.
  }

  throw new OAuthError(reason);
}

function decodeSignature(part: string): Uint8Array {
  try {
    return decodeBase64urlIgnorePadding(part);
  } catch {
    throw new OAuthError('id_token_malformed');
  }
}

/** The keys that may have signed a token with this header. */
function candidates(keys: readonly Jwk[], alg: IdTokenAlgorithm, kid: unknown): Jwk[] {
  const spec = ALGORITHMS[alg];

  return keys.filter(
    (key) =>
      key.kty === spec.kty &&
      (spec.crv === undefined || key.crv === spec.crv) &&
      (key.use === undefined || key.use === 'sig') &&
      (key.alg === undefined || (spec.keyAlgs ?? [alg]).includes(key.alg as string)) &&
      (kid === undefined || key.kid === kid),
  );
}

async function findKey(
  input: VerifyIdTokenInput,
  alg: IdTokenAlgorithm,
  kid: unknown,
): Promise<Jwk> {
  let found = candidates(await input.keys(false), alg, kid);

  // A key the cached set does not hold yet: the provider may have rotated.
  if (found.length === 0) found = candidates(await input.keys(true), alg, kid);

  // Without a `kid`, more than one key could be meant: refused rather than tried in turn.
  if (found.length !== 1)
    throw new OAuthError(found.length === 0 ? 'id_token_key_unknown' : 'id_token_key_ambiguous');

  return found[0] as Jwk;
}

/** The public members only, so a private member in a published set can never be imported. */
function publicJwk(key: Jwk): JsonWebKey {
  const pick = (name: 'kty' | 'crv' | 'n' | 'e' | 'x' | 'y') =>
    typeof key[name] === 'string' ? { [name]: key[name] } : {};

  return { ...pick('kty'), ...pick('crv'), ...pick('n'), ...pick('e'), ...pick('x'), ...pick('y') };
}

async function signatureValid(
  key: Jwk,
  spec: AlgorithmSpec,
  signature: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  try {
    const imported = await globalThis.crypto.subtle.importKey(
      'jwk',
      publicJwk(key),
      spec.importAs,
      // Stryker disable next-line BooleanLiteral: whether the imported public key is extractable is never read
      false,
      ['verify'],
    );

    return await globalThis.crypto.subtle.verify(
      spec.verifyAs,
      imported,
      Uint8Array.from(signature),
      Uint8Array.from(data),
    );
  } catch {
    return false;
  }
}

function audienceOk(claims: Record<string, unknown>, clientId: string): boolean {
  const { aud, azp } = claims;
  const audiences = Array.isArray(aud) ? aud : [aud];

  if (!audiences.includes(clientId)) return false;
  // Several audiences, or an `azp` at all: the token must have been issued to this client.
  if (audiences.length > 1 || azp !== undefined) return azp === clientId;

  return true;
}

function checkClaims(
  claims: Record<string, unknown>,
  input: VerifyIdTokenInput,
  issuerAliases: readonly string[],
): IdTokenClaims {
  const now = input.now / 1000;
  const { iss, exp, iat, nbf, nonce, sub } = claims;

  if (
    iss !== input.issuer &&
    !(
      // Stryker disable next-line ConditionalExpression: aliases are strings, so includes() is false for a non-string iss anyway
      typeof iss === 'string' && issuerAliases.includes(iss)
    )
  )
    throw new OAuthError('id_token_issuer');
  if (!audienceOk(claims, input.clientId)) throw new OAuthError('id_token_audience');
  if (typeof exp !== 'number' || !(exp > now)) throw new OAuthError('id_token_expired');
  if (typeof iat !== 'number' || iat > now + CLOCK_SKEW_SECONDS)
    throw new OAuthError('id_token_issued_at');
  if (nbf !== undefined && (typeof nbf !== 'number' || nbf > now + CLOCK_SKEW_SECONDS))
    throw new OAuthError('id_token_not_yet_valid');
  if (
    // Stryker disable next-line ConditionalExpression: a non-string is read as its text, which is never the hex nonce
    typeof nonce !== 'string' ||
    !secretsEqual(nonce, input.nonce)
  )
    throw new OAuthError('id_token_nonce');

  if (typeof sub !== 'string' || sub.length === 0 || sub.length > MAX_SUBJECT_LENGTH)
    throw new OAuthError('id_token_subject');

  return claims as IdTokenClaims;
}

/** Verifies an OIDC ID token: signature first, then every claim. Throws `OAuthError`. */
export function verifyIdToken(input: VerifyIdTokenInput): Promise<IdTokenClaims> {
  return verifyIdTokenWithAliases(input, []);
}

/**
 * `verifyIdToken`, also accepting the other exact spellings of the issuer a
 * built-in named provider documents (Google's `accounts.google.com`). Not
 * exported from the package.
 */
export async function verifyIdTokenWithAliases(
  input: VerifyIdTokenInput,
  issuerAliases: readonly string[],
): Promise<IdTokenClaims> {
  const parts = input.token.split('.');

  if (parts.length !== 3) throw new OAuthError('id_token_malformed');

  // Stryker disable next-line StringLiteral: three parts are checked just above; the defaults only satisfy noUncheckedIndexedAccess
  const [headerPart = '', payloadPart = '', signaturePart = ''] = parts;
  const header = decodeJson(headerPart, 'id_token_malformed');
  const { alg, kid } = header;

  if (
    // Stryker disable next-line ConditionalExpression: hasOwn turns a non-string into its text, which names no algorithm
    typeof alg !== 'string' ||
    !Object.hasOwn(ALGORITHMS, alg) ||
    !input.algorithms.includes(alg as IdTokenAlgorithm)
  )
    throw new OAuthError('id_token_algorithm');

  if (header['crit'] !== undefined) throw new OAuthError('id_token_crit');

  const algorithm = alg as IdTokenAlgorithm;
  const key = await findKey(input, algorithm, kid);
  const data = new TextEncoder().encode(`${headerPart}.${payloadPart}`);

  if (!(await signatureValid(key, ALGORITHMS[algorithm], decodeSignature(signaturePart), data)))
    throw new OAuthError('id_token_signature');

  return checkClaims(decodeJson(payloadPart, 'id_token_malformed'), input, issuerAliases);
}
