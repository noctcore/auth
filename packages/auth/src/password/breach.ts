/**
 * Refusing passwords that are already in attackers' wordlists, through Have I
 * Been Pwned's range API with k-anonymity: only the first five hex characters
 * of the password's SHA-1 leave the server, and `Add-Padding` hides the answer
 * size too. The full hash, let alone the password, is never sent.
 *
 * The check FAILS OPEN: when the API cannot answer, the verdict is
 * `unavailable` and the flow accepts the password, logs it and counts it. A
 * breach list being down must not stop anyone from registering.
 *
 * A check called with `{ cached: true }` (only the core's check at login,
 * which runs off the response path) reads and fills a cache of range
 * answers per prefix, kept for `cache.ttlMs` (an hour by default), so a busy
 * sign-in path does not call the API on every request. Every other check,
 * the write path's included, asks the API and never touches the cache: a
 * cached answer is faster, so on a response path its timing would tell that
 * someone's password shared the prefix. The cache is keyed on the
 * five-character prefix alone and holds only the listed suffixes: no user
 * id, no password, no verdict of any one account. An `unavailable` answer is
 * never kept, and a cached answer can be up to `cache.ttlMs` old.
 *
 * `check` returns the verdict with its cause (`BreachOutcome`), and the
 * optional `onResult` hook gets the same outcome for every call, so an
 * operator can tell a timeout from a changed response format. An outcome never
 * carries the password, its hash or the hash prefix, and the hook cannot
 * change the verdict.
 *
 * Guide: Learn, "Passwords".
 */
import { sha1 } from '@oslojs/crypto/sha1';
import { encodeHexUpperCase } from '@oslojs/encoding';

import { systemClock, type Clock } from '../ports/clock';
import type { Logger } from '../ports/logger';
import { silentLogger } from '../ports/logger';
import {
  failureReason,
  reportOutcome,
  type OutcomeHook,
  type UnavailableOutcome,
} from '../ports/provider-outcome';
import { assertCount, assertFunction, assertPositive, assertString } from '../shared/config-checks';
import { AuthConfigError } from '../shared/errors';

export type BreachVerdict = 'clean' | 'breached' | 'unavailable';

/** How a check is asked for. */
export interface BreachCheckOptions {
  /**
   * Answer from, and fill, the checker's cache when it has one. Set only by
   * the check at login, off the response path. Default false.
   */
  readonly cached?: boolean;
}

export type BreachChecker = (
  password: string,
  options?: BreachCheckOptions,
) => Promise<BreachVerdict>;

/**
 * A breach check's verdict with its cause. `unavailable` carries a `reason`
 * (and the HTTP `status` for `http-status`); `provider-error` is never used,
 * the range API has no error answer of its own.
 */
export type BreachOutcome = { readonly verdict: 'clean' | 'breached' } | UnavailableOutcome;

export interface PwnedPasswordsChecker extends BreachChecker {
  /** Checks like the function itself, and says why when it cannot answer. */
  check(password: string, options?: BreachCheckOptions): Promise<BreachOutcome>;
}

export interface PwnedPasswordsOptions {
  /** Default 3000 ms. */
  readonly timeoutMs?: number;
  readonly fetch?: typeof fetch;
  /** Default `noctcore-auth`. */
  readonly userAgent?: string;
  /** Default the public API. */
  readonly baseUrl?: string;
  /**
   * Called with every outcome (clean, breached and unavailable), to log or
   * count it. Not awaited; it cannot change the verdict, and a throw is
   * logged. Its synchronous part still runs on the request path: keep it cheap.
   */
  readonly onResult?: OutcomeHook<BreachOutcome>;
  /** Where a failing `onResult` is reported. Default silent. */
  readonly logger?: Logger;
  /**
   * The cache that checks with `{ cached: true }` (the check at login) read
   * and fill: how long a range answer is kept, per prefix, and how many
   * prefixes at most (the oldest goes first). Other checks never use it. Default `{ ttlMs: 3600000, maxEntries: 256 }`;
   * one entry holds a prefix's listed suffixes, about 32 KB. False keeps none.
   */
  readonly cache?: PwnedPasswordsCacheOptions | false;
  /** What the cache reads the time from. Default the system clock. */
  readonly clock?: Clock;
}

export interface PwnedPasswordsCacheOptions {
  /** Default 3600000 ms (an hour). */
  readonly ttlMs?: number;
  /** Default 256. */
  readonly maxEntries?: number;
}

/** A prefix's listed suffixes (count above zero), each followed by a newline, and when they lapse. */
interface CachedRange {
  readonly listed: string;
  readonly expiresAt: number;
}

const RANGE_LINE = /^([0-9A-F]{35}):(\d+)$/u;

/** The longest range body read as an answer: about 25 times a padded real one. */
const MAX_RANGE_BODY_CHARS = 1_000_000;

/** The options as `pwnedPasswords()` reads them, checked when it is called at startup. */
function assertPwnedPasswordsOptions(options: PwnedPasswordsOptions): void {
  assertPositive('pwnedPasswords: timeoutMs', options.timeoutMs);
  assertFunction('pwnedPasswords: fetch', options.fetch);
  assertString('pwnedPasswords: userAgent', options.userAgent);
  assertString('pwnedPasswords: baseUrl', options.baseUrl);
  assertFunction('pwnedPasswords: onResult', options.onResult);

  const clock: unknown = options.clock;

  if (clock !== undefined && clock !== null && typeof (clock as Clock).now !== 'function')
    throw new AuthConfigError('pwnedPasswords: clock must be a clock with now()');

  const { cache } = options;

  if (cache === undefined || cache === null || cache === false) return;
  if (typeof cache !== 'object')
    throw new AuthConfigError('pwnedPasswords: cache must be an object or false');

  assertPositive('pwnedPasswords: cache.ttlMs', cache.ttlMs);
  assertCount('pwnedPasswords: cache.maxEntries', cache.maxEntries);
}

/** The range answers of one checker, by prefix; a lapsed entry goes when fetched again or pushed out. */
class RangeCache {
  readonly #entries = new Map<string, CachedRange>();
  readonly #ttlMs: number;
  readonly #maxEntries: number;
  readonly #clock: Clock;

  constructor(options: PwnedPasswordsCacheOptions, clock: Clock) {
    this.#clock = clock;
    this.#ttlMs = options.ttlMs ?? 3600000;
    this.#maxEntries = options.maxEntries ?? 256;
  }

  get(prefix: string): string | undefined {
    const entry = this.#entries.get(prefix);

    if (!entry) return undefined;

    // A lapsed entry stays until it is fetched again or pushed out: entries
    // lapse in the order they were stored, so it is always the oldest.
    return entry.expiresAt > this.#clock.now() ? entry.listed : undefined;
  }

  set(prefix: string, listed: string): void {
    // Moved to the newest place, and never counted against the cap twice (two
    // checks of one prefix can both fetch).
    this.#entries.delete(prefix);

    if (this.#entries.size >= this.#maxEntries) {
      const [oldest] = this.#entries.keys();

      this.#entries.delete(oldest as string);
    }

    this.#entries.set(prefix, { listed, expiresAt: this.#clock.now() + this.#ttlMs });
  }
}

/**
 * The listed suffixes of a range body, each followed by a newline, or null
 * when a line is not a range line. A suffix is 35 hex characters with no
 * newline, so one found in the list is always a whole entry, never the end
 * of one entry and the start of the next.
 */
function parseRange(body: string): string | null {
  let listed = '';

  for (const raw of body.split(/\r?\n/u)) {
    // ASCII only: toUpperCase() folds some non-ASCII characters into ASCII
    // ones (the ligature U+FB00 becomes "FF"), which would let a malformed
    // line pass the format check below.
    const line = raw.trim().replace(/[a-z]+/gu, (letters) => letters.toUpperCase());

    if (line === '') continue;

    const match = RANGE_LINE.exec(line);

    // An error page served with 200, a captive portal, a changed format: not
    // an answer about this password.
    if (!match) return null;
    // Count 0 is padding, never a breach.
    if (Number(match[2]) > 0) listed += `${match[1]}\n`;
  }

  return listed;
}

export function pwnedPasswords(options?: PwnedPasswordsOptions | null): PwnedPasswordsChecker {
  // A default parameter replaces only undefined: null gives the defaults too.
  options ??= {};

  assertPwnedPasswordsOptions(options);

  const timeoutMs = options.timeoutMs ?? 3000;
  const doFetch = options.fetch ?? globalThis.fetch;
  const userAgent = options.userAgent ?? 'noctcore-auth';
  const baseUrl = options.baseUrl ?? 'https://api.pwnedpasswords.com/range/';
  const logger = options.logger ?? silentLogger;
  const { onResult } = options;

  const cache =
    options.cache === false
      ? null
      : new RangeCache(options.cache ?? {}, options.clock ?? systemClock);

  /** The prefix's listed suffixes, from the cache or the API; an outcome when the API cannot answer. */
  async function range(
    prefix: string,
    kept: RangeCache | null,
  ): Promise<string | UnavailableOutcome> {
    const cached = kept?.get(prefix);

    if (cached !== undefined) return cached;

    let body: string;

    try {
      const response = await doFetch(`${baseUrl}${prefix}`, {
        headers: { 'Add-Padding': 'true', 'User-Agent': userAgent },
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!response.ok)
        return { verdict: 'unavailable', reason: 'http-status', status: response.status };

      body = await response.text();

      // A real answer is tens of KB; a huge body is not one, and the cache
      // must not keep it.
      if (body.length > MAX_RANGE_BODY_CHARS)
        return { verdict: 'unavailable', reason: 'unparsable-body' };
    } catch (error) {
      return { verdict: 'unavailable', reason: failureReason(error) };
    }

    const listed = parseRange(body);

    if (listed === null) return { verdict: 'unavailable', reason: 'unparsable-body' };

    kept?.set(prefix, listed);

    return listed;
  }

  async function lookup(password: string, useCache: boolean): Promise<BreachOutcome> {
    const digest = encodeHexUpperCase(sha1(new TextEncoder().encode(password)));
    const prefix = digest.slice(0, 5);
    const suffix = digest.slice(5);
    const listed = await range(prefix, useCache ? cache : null);

    if (typeof listed !== 'string') return listed;

    return { verdict: listed.includes(suffix) ? 'breached' : 'clean' };
  }

  async function check(password: string, opts?: BreachCheckOptions): Promise<BreachOutcome> {
    // Frozen, so a hook that writes to it cannot change what the caller reads.
    const outcome = Object.freeze(await lookup(password, opts?.cached === true));

    reportOutcome(onResult, outcome, logger, 'pwned-passwords');

    return outcome;
  }

  return Object.assign(
    async (password: string, opts?: BreachCheckOptions) => (await check(password, opts)).verdict,
    { check },
  );
}
