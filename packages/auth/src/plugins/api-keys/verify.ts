/**
 * Checking a key on a request, and the scope check after it.
 *
 * - Transport: the key is read from the `Authorization` header (`Bearer`
 *   scheme) and nowhere else. A key found anywhere in the URL (its path or
 *   its query string) or in a cookie refuses the request, valid header or
 *   not: it is already in access logs, browser history or a cookie jar. That
 *   refusal comes before the failure windows and counts nothing there, so a
 *   page that makes a browser fetch a key-shaped URL cannot fill its
 *   address's window. Its log line and audit row are capped by a window of
 *   their own, and name a key as exposed only when the whole key matches. The
 *   header sent twice is refused: pass Node's `req.headersDistinct`, since
 *   `req.headers` keeps only the first `Authorization`. Session cookies are never
 *   read, so a session never authenticates a key route, and a key never
 *   reaches `validateRequest` (its shape is not a session token's). CSRF
 *   does not apply: a browser never attaches an `Authorization` header on
 *   its own.
 * - Throttle: failed checks only, per client IP and per key id (known or
 *   not), each window read before the check and hit after a failure. A full IP
 *   window refuses even the right secret. The key window is read before the
 *   compare too, but only answers a mismatch: the key id is public, so a
 *   full key window must not lock the owner's right secret out. A counter
 *   store that fails throws, so nothing is let through unchecked. A request
 *   with no key at all is not an attempt and counts nothing. Concurrent
 *   requests that all peek before any hit can overshoot a window by the
 *   number in flight: the secret is 256 bits, so the window bounds noise
 *   and store load, not the odds of a guess.
 * - Oracle: an unknown key id and a wrong secret make the same store calls,
 *   hash and compare the same (against a dummy digest when no key was
 *   found), hit the same windows, write the same audit row and get the same
 *   answer (`invalid_token`, reason `invalid_api_key`). The audit row's
 *   `data.cause` alone tells them apart, server-side.
 * - After the secret matched: the expiry, the owner (still found by the user
 *   store, and `isActive`), and only then the throttled last-used write, so
 *   a failed attempt never writes it.
 */
import { parseKey } from './format';
import type { AttemptRule } from './options';
import { allowed, liveScopes, refused, secretMatches, type Runtime } from './runtime';
import type { AuthUser } from '../../ports/stores';
import { fail, ok, type AuthFailure, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

/**
 * Where the request's headers come from: a Fetch `Headers` (or anything with
 * `get`), or a plain record such as Node's `req.headers`.
 */
export type HeaderSource =
  | { get(name: string): string | null | undefined }
  | Readonly<Record<string, string | readonly string[] | undefined>>;

export interface VerifyApiKeyInput {
  /**
   * The request headers. On Node pass `req.headersDistinct`: `req.headers`
   * keeps only the first `Authorization`, so a header sent twice would go
   * unnoticed.
   */
  readonly headers: HeaderSource;
  /**
   * The request URL (absolute, or a path with its query). Pass it: a key in
   * its path or its query string refuses the request.
   */
  readonly url?: string;
  readonly meta: RequestMeta;
}

/** A key `verify` accepted on this request. Frozen; `requireScope` accepts only these. */
export interface VerifiedApiKey {
  /** The owner, read from the user store on this request. */
  readonly user: AuthUser;
  readonly keyId: string;
  readonly name: string;
  /** The granted scopes the allowlist still holds. */
  readonly scopes: readonly string[];
  /** ms since the epoch; null for a key that never expires. */
  readonly expiresAt: number | null;
}

const BEARER = /^bearer +(\S+)$/iu;

/** The id and secret of the key in the `Authorization` header, or why there is none. */
function readKey(
  r: Runtime,
  headers: HeaderSource,
): { readonly id: string; readonly secret: string } | 'missing' | 'malformed' {
  const value = header(headers, 'authorization');

  if (value === undefined) return 'missing';
  if (value === null) return 'malformed';

  const token = BEARER.exec(value.trim())?.[1];
  // Stryker disable next-line ConditionalExpression: equivalent, parseKey on undefined matches nothing, as the null does.
  const parsed = token === undefined ? null : parseKey(r.pattern, token);

  return parsed ?? 'malformed';
}

/**
 * Every value of one header, in every spelling and every array entry. A
 * value that is not a string is kept as null, so it can never pass for a
 * single clean header.
 */
function values(headers: HeaderSource, name: string): readonly (string | null)[] {
  if (typeof headers.get === 'function') {
    const value = (headers as { get(name: string): string | null | undefined }).get(name);

    return value === null || value === undefined ? [] : [value];
  }

  const record = headers as Readonly<Record<string, unknown>>;

  return Object.keys(record)
    .filter((k) => k.toLowerCase() === name)
    .flatMap((k) => {
      const value = record[k];

      return value === undefined ? [] : Array.isArray(value) ? (value as unknown[]) : [value];
    })
    .map((value) => (typeof value === 'string' ? value : null));
}

/**
 * One header's value: undefined when absent, null when it is not one string
 * (sent twice, in two spellings or as two array entries), otherwise the string.
 */
function header(headers: HeaderSource, name: string): string | null | undefined {
  const found = values(headers, name);

  if (found.length === 0) return undefined;

  return found.length === 1 ? (found[0] ?? null) : null;
}

interface StrayKey {
  readonly where: 'query' | 'path' | 'cookie';
  /** The key id as sent: anyone can type a public id, so it proves nothing alone. */
  readonly key: string;
  /** The secret, when a whole key was sent. */
  readonly secret: string | undefined;
}

/** Where a key was found outside the `Authorization` header, and what was sent. */
function strayKey(r: Runtime, input: VerifyApiKeyInput): StrayKey | null {
  // Stryker disable next-line StringLiteral: equivalent, the pattern is ASCII only so the u flag changes nothing.
  const loose = new RegExp(`${r.settings.prefix}_([0-9a-f]{24})_([0-9a-f]{64})?`, 'u');
  // Stryker disable next-line StringLiteral: equivalent, an absent URL or a missing path matches no key whatever its stand-in text.
  const [path = '', ...query] = (input.url ?? '').split('?');

  const places: readonly (readonly ['query' | 'path' | 'cookie', string | null])[] = [
    ['query', safeDecode(query.join('?'))],
    ['path', safeDecode(path)],
    ...values(input.headers, 'cookie').map((cookie) => ['cookie', cookie] as const),
  ];

  for (const [where, text] of places) {
    // Stryker disable next-line ConditionalExpression: equivalent, a null text becomes the string "null", which holds no key.
    const found = text === null ? null : loose.exec(text);

    if (found?.[1] !== undefined) return { where, key: found[1], secret: found[2] };
  }

  return null;
}

/**
 * Logs and audits a key sent outside the header, once the address has room
 * in its own window (`perIp`, apart from the failure window): that window
 * caps the rows and lookups a bot or a web page can cause, and never changes
 * the answer. A key is named as exposed only when the whole key matches the
 * stored one; an id alone is recorded as claimed, since anyone can type one.
 */
async function reportStray(r: Runtime, stray: StrayKey, meta: RequestMeta): Promise<void> {
  if (await full(r, 'stray', meta.ip, r.settings.perIp)) return;

  await countFailure(r, 'stray', meta.ip, r.settings.perIp, meta);

  const exposed =
    // Stryker disable next-line ConditionalExpression: equivalent, a missing secret hashes to a digest no stored key holds, so the compare is false anyway.
    stray.secret !== undefined && secretMatches(stray.secret, await r.store.find(stray.key));

  const data = exposed ? { key: stray.key, verified: true } : { claimedKey: stray.key };

  r.core.logger.warn('API key sent outside the Authorization header; request refused', {
    where: stray.where,
    ...data,
  });

  await r.core.emit({ type: 'api_key.refused', reason: `key_in_${stray.where}`, data }, meta);
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** A peek at a failure window; a `rate_limited` failure when it is full. */
async function full(
  r: Runtime,
  door: 'ip' | 'key' | 'stray',
  subject: string,
  rule: AttemptRule,
): Promise<AuthFailure | null> {
  const peek = await r.core.throttle.peek(`api-key-${door}:${subject}`, rule);

  return peek.allowed
    ? null
    : fail('rate_limited', `rate_limited:api-key-${door}`, {
        retryAfterSeconds: peek.retryAfterSeconds,
      });
}

/** Counts a failed attempt on a window, with one audit row when it fills. */
async function countFailure(
  r: Runtime,
  door: 'ip' | 'key' | 'stray',
  subject: string,
  rule: AttemptRule,
  meta: RequestMeta,
): Promise<void> {
  const hit = await r.core.throttle.hit(`api-key-${door}:${subject}`, rule);

  if (hit.count === rule.limit)
    await r.core.emit({ type: 'rate_limit.exceeded', reason: `api-key-${door}` }, meta);
}

/** Checks the key on a request: the owner, the key id and the granted scopes, or a refusal. */
export async function verifyApiKey(
  r: Runtime,
  input: VerifyApiKeyInput,
): Promise<AuthResult<VerifiedApiKey>> {
  const { meta } = input;
  const { perIp, perKey } = r.settings;
  const stray = strayKey(r, input);
  const presented = readKey(r, input.headers);

  // A key outside the header is refused before the failure windows: the
  // answer never depends on a compare, and counting it would let any web
  // page lock its visitor's address out with key-shaped image URLs.
  if (stray) {
    await reportStray(r, stray, meta);

    return fail('invalid_token', `key_in_${stray.where}`);
  }

  // No key at all is not an attempt: nothing is counted, so a route that
  // also takes sessions can try one, even for an address whose window is full.
  if (presented === 'missing') return fail('invalid_token', 'api_key_missing');

  const ipFull = await full(r, 'ip', meta.ip, perIp);

  if (ipFull) return ipFull;

  if (presented === 'malformed') {
    await countFailure(r, 'ip', meta.ip, perIp, meta);

    return refused(r, 'invalid_token', 'invalid_api_key', null, meta, 'api_key.verify_failed');
  }

  const { id, secret } = presented;
  // Read before the compare, so a counter store that fails throws; it only
  // answers a mismatch, so knowing a key id cannot switch the key off.
  // The key window shapes the answer only: every guess still reaches the
  // compare, so only the address window (perIp) limits guessing.
  const keyFull = await full(r, 'key', id, perKey);
  const stored = await r.store.find(id);
  const matches = secretMatches(secret, stored);

  if (!stored || !matches) {
    await countFailure(r, 'ip', meta.ip, perIp, meta);

    // Stryker disable next-line ConditionalExpression: equivalent, a hit on a full fixed window only raises its count past the limit, which no answer or audit row reads.
    if (!keyFull) await countFailure(r, 'key', id, perKey, meta);

    await r.core.emit(
      {
        type: 'api_key.verify_failed',
        reason: 'invalid_api_key',
        data: { key: id, cause: stored ? 'wrong_secret' : 'unknown_key' },
      },
      meta,
    );

    return keyFull ?? fail('invalid_token', 'invalid_api_key');
  }

  const now = r.core.clock.now();

  if (stored.expiresAt !== null && stored.expiresAt <= now)
    return refused(r, 'invalid_token', 'api_key_expired', stored.userId, meta);

  const user = await r.core.users.findById(stored.userId);

  if (!user) return refused(r, 'invalid_token', 'owner_missing', stored.userId, meta);

  if (!(await allowed(r, 'owner', () => r.settings.isActive(user))))
    return refused(r, 'invalid_token', 'owner_inactive', stored.userId, meta);

  const staleBefore = now - r.settings.lastUsedIntervalMs;

  if (
    // Stryker disable next-line ConditionalExpression: equivalent, a null last use is always older than the stale mark (the clock is far past the interval).
    stored.lastUsedAt === null ||
    stored.lastUsedAt <= staleBefore
  )
    await r.store.touchLastUsed(id, now, staleBefore);

  const verified: VerifiedApiKey = Object.freeze({
    user,
    keyId: id,
    name: stored.name,
    scopes: Object.freeze(liveScopes(r, stored.scopes)),
    expiresAt: stored.expiresAt,
  });

  r.verified.add(verified);

  return ok(verified);
}

/**
 * The scope check the app calls with the scope a route needs: the key must
 * have come from `verify`, be unexpired, hold the scope, the allowlist must
 * still hold it, and the app's `permits` must allow the owner as they stand
 * now. A key never does more than its owner may. A verified key is good for
 * the request it came with: verify again on the next one (a revoke is seen
 * only by `verify`, which reads the store).
 */
export async function requireScope(
  r: Runtime,
  verified: VerifiedApiKey,
  scope: string,
  meta?: RequestMeta,
): Promise<AuthResult<void>> {
  if (!r.verified.has(verified)) return refused(r, 'forbidden', 'api_key_not_verified', null, meta);

  const { user } = verified;

  if (verified.expiresAt !== null && verified.expiresAt <= r.core.clock.now())
    return refused(r, 'invalid_token', 'api_key_expired', user.id, meta);

  if (!r.settings.scopes.has(scope) || !verified.scopes.includes(scope))
    return refused(r, 'forbidden', 'scope_not_granted', user.id, meta);

  if (!(await allowed(r, 'permission', () => r.settings.permits({ user, scope }))))
    return refused(r, 'forbidden', 'scope_not_permitted', user.id, meta);

  return ok();
}
