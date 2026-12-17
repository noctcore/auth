/**
 * Single-use, purpose-bound tokens: email verification and password reset
 * links, short codes a person types, and the ticket a verified code is
 * exchanged for.
 *
 * - Links are 32 random bytes; only their SHA-256 is stored.
 * - Codes (6 to 9 digits) are stored as an HMAC under the server secret, bound
 *   to purpose and user, because a plain hash of a 6-digit code is reversed in
 *   milliseconds from a leaked table. During a secret rotation a code is
 *   checked under the current key and each previous one (all of them, every
 *   time), while a new code is only ever stored under the current key. Each code has an attempt cap enforced by
 *   an atomic increment BEFORE the comparison, so parallel guesses cannot
 *   exceed it. A correct code is exchanged for a short-lived link-style ticket,
 *   so the code itself is never what authorises the password write.
 * - A code and a link may be issued as one token (`issueCodeAndLink`): one
 *   row, filed under the link's SHA-256 with the code's HMAC in its data, so
 *   spending either consumes the row and the other with it, the code's
 *   attempts count on that row, and both share its expiry.
 * - One live token per user and purpose: issuing a new one replaces the old.
 * - Consumption is atomic: of many concurrent redemptions, exactly one wins.
 *
 * Guide: Learn, "Email verification" and "Password reset".
 */
import { isBytes } from '../shared/bytes';
import { hexDigestsEqual, hmacSha256Hex, sha256Hex } from '../crypto/hash';
import {
  generateNumericCode,
  generateToken,
  isTokenShape,
  type RandomSource,
} from '../crypto/random';
import type { Clock } from '../ports/clock';
import { NO_SUCH_USER_ID, type StoredToken, type TokenStore } from '../ports/stores';

/**
 * What a redemption found. Only `valid` carries `userId`; refusals that still
 * know the account carry it as `namedUserId`, so a careless caller cannot act
 * on a dead token's account (it is there for the audit row only).
 */
export type TokenRedemption =
  | {
      readonly status: 'valid';
      readonly userId: string;
      readonly data: Readonly<Record<string, string>>;
      /** When the token stops working, in ms since the epoch. */
      readonly expiresAt: number;
    }
  | {
      readonly status: 'expired' | 'consumed' | 'exhausted' | 'mismatch';
      readonly namedUserId: string;
    }
  | { readonly status: 'unknown' };

const CODE_PATTERN = /^\d{6,9}$/u;

/**
 * The data field of a row issued by `issueCodeAndLink` that holds the code's
 * HMAC. Reserved: no caller may store data under it, and no redemption hands
 * it back.
 */
const PAIRED_CODE = 'paired-code-hmac';

/** The caller's data, refused when it names the reserved field. */
function callerData(data: Record<string, string>): Record<string, string> {
  if (Object.hasOwn(data, PAIRED_CODE))
    throw new Error(`Token data may not use the reserved field ${PAIRED_CODE}`);

  return data;
}

/** The row's data as a redemption hands it back: without the code's HMAC. */
function publicData(data: Readonly<Record<string, string>>): Readonly<Record<string, string>> {
  if (!Object.hasOwn(data, PAIRED_CODE)) return data;

  const { [PAIRED_CODE]: _paired, ...rest } = data;

  return rest;
}

export class OneTimeTokens {
  /** Current first; codes are stored under the first only. */
  private readonly keys: readonly Uint8Array[];

  constructor(
    private readonly store: TokenStore,
    private readonly clock: Clock,
    private readonly random: RandomSource,
    /**
     * Key for code HMACs, or the keys of a secret rotation, current first.
     * Codes are refused when it is absent.
     */
    secret: Uint8Array | readonly Uint8Array[] | undefined,
  ) {
    this.keys = secret === undefined ? [] : isBytes(secret) ? [secret] : [...secret];
  }

  /**
   * The same tokens (clock, randomness, code keys) kept in `store` instead:
   * for a plugin whose rows must not sit in the app's token table.
   */
  over(store: TokenStore): OneTimeTokens {
    return new OneTimeTokens(store, this.clock, this.random, this.keys);
  }

  private codeHash(purpose: string, userId: string, code: string, key = this.keys[0]): string {
    if (!key) throw new Error('A server secret is required for code tokens');

    return hmacSha256Hex(key, `${purpose}:${userId}:${code}`);
  }

  async issueLink(
    purpose: string,
    userId: string,
    ttlMs: number,
    data: Record<string, string> = {},
  ): Promise<{ token: string; expiresAt: number }> {
    const token = generateToken(this.random);
    const expiresAt = this.clock.now() + ttlMs;

    await this.store.put({
      purpose,
      userId,
      hash: sha256Hex(token),
      expiresAt,
      attempts: 0,
      data: callerData(data),
    });

    return { token, expiresAt };
  }

  /**
   * Issues a link and a code as one token: either one redeems it (`redeemLink`
   * with the token, `redeemCode` with the code) and spends the other with it.
   * The row is filed under the link's SHA-256, as a link is, and holds the
   * code's HMAC (as `issueCode` stores it) in its data, so a leaked row gives
   * neither secret away. The code's attempts count on this row: exhausting
   * them removes it, link and all, and nothing the link does adds to them.
   * Issuing again replaces both. The two are drawn independently, so neither
   * says anything about the other.
   */
  async issueCodeAndLink(
    purpose: string,
    userId: string,
    ttlMs: number,
    digits: number,
    data: Record<string, string> = {},
  ): Promise<{ code: string; token: string; expiresAt: number }> {
    const token = generateToken(this.random);
    const code = generateNumericCode(digits, this.random);
    const expiresAt = this.clock.now() + ttlMs;

    await this.store.put({
      purpose,
      userId,
      hash: sha256Hex(token),
      expiresAt,
      attempts: 0,
      data: { ...callerData(data), [PAIRED_CODE]: this.codeHash(purpose, userId, code) },
    });

    return { code, token, expiresAt };
  }

  /**
   * Stores a link whose token this server does not hold: only the token's
   * SHA-256 is given, and `redeemLink` takes the token as for any link. For
   * a token derived from a secret only a client keeps (a device-code login's
   * grant), so no stored row, here or elsewhere, holds a redeemable value.
   *
   * The token must be a high-entropy secret, at least 128 random bits (the
   * 64-hex shape `redeemLink` accepts): it is hashed with plain SHA-256, no
   * slow hash, so anyone who reads the row can test guesses at full speed.
   * Never pass the hash of a password, a short code or anything guessable.
   */
  async issueLinkToHash(
    purpose: string,
    userId: string,
    ttlMs: number,
    hash: string,
    data: Record<string, string> = {},
  ): Promise<{ expiresAt: number }> {
    if (!isTokenShape(hash)) throw new Error('issueLinkToHash: the hash must be a SHA-256 in hex');

    const expiresAt = this.clock.now() + ttlMs;

    await this.store.put({ purpose, userId, hash, expiresAt, attempts: 0, data: callerData(data) });

    return { expiresAt };
  }

  /** Removes a link stored with `issueLinkToHash`, by the hash it was issued to. */
  async voidLinkByHash(purpose: string, hash: string): Promise<void> {
    await this.store.consume(purpose, hash);
  }

  /** Looks a link up without consuming it (cheap checks before expensive work). */
  async peekLink(purpose: string, token: unknown): Promise<TokenRedemption> {
    if (!isTokenShape(token)) return { status: 'unknown' };

    const found = await this.store.find(purpose, sha256Hex(token));

    return this.classify(found, found);
  }

  /** Consumes a link. Expiry is checked after the atomic consume, so an expired link is also gone. */
  async redeemLink(purpose: string, token: unknown): Promise<TokenRedemption> {
    if (!isTokenShape(token)) return { status: 'unknown' };

    const hash = sha256Hex(token);
    const found = await this.store.find(purpose, hash);

    if (!found) return { status: 'unknown' };

    const consumed = await this.store.consume(purpose, hash);

    return this.classify(found, consumed);
  }

  private classify(found: StoredToken | null, consumed: StoredToken | null): TokenRedemption {
    if (!found) return { status: 'unknown' };
    if (!consumed) return { status: 'consumed', namedUserId: found.userId };
    if (consumed.expiresAt <= this.clock.now())
      return { status: 'expired', namedUserId: consumed.userId };

    return {
      status: 'valid',
      userId: consumed.userId,
      data: publicData(consumed.data),
      expiresAt: consumed.expiresAt,
    };
  }

  async issueCode(
    purpose: string,
    userId: string,
    ttlMs: number,
    digits: number,
    data: Record<string, string> = {},
  ): Promise<{ code: string; expiresAt: number }> {
    const code = generateNumericCode(digits, this.random);
    const expiresAt = this.clock.now() + ttlMs;

    await this.store.put({
      purpose,
      userId,
      hash: this.codeHash(purpose, userId, code),
      expiresAt,
      attempts: 0,
      data: callerData(data),
    });

    return { code, expiresAt };
  }

  /**
   * Checks a code for a user. The attempt is counted atomically before the
   * comparison; the code is deleted when it expires, is exhausted, or wins.
   */
  async redeemCode(
    purpose: string,
    userId: string | null,
    code: unknown,
    maxAttempts: number,
  ): Promise<TokenRedemption> {
    // An unknown user pays for the same HMAC and the same store lookup (under
    // an id no user can have), so neither the work nor the round trips depend
    // on whether the account exists.
    const candidate = typeof code === 'string' && CODE_PATTERN.test(code) ? code : '000000';
    const subject = userId ?? NO_SUCH_USER_ID;
    const expected = this.codeHash(purpose, subject, candidate);

    // The previous keys of a rotation, each paid for on every try.
    const previous = this.keys
      .slice(1)
      .map((key) => this.codeHash(purpose, subject, candidate, key));

    const found = await this.store.findByUser(purpose, subject);

    if (userId === null || typeof code !== 'string' || !CODE_PATTERN.test(code))
      return { status: 'unknown' };
    if (!found) return { status: 'unknown' };

    // A refused code is removed by the hash that was read, never by user and
    // purpose: a code resent meanwhile is another row and must survive.
    if (found.expiresAt <= this.clock.now()) {
      await this.store.consume(purpose, found.hash);

      return { status: 'expired', namedUserId: userId };
    }

    const attempt = await this.countAttempt(purpose, userId, found.hash, maxAttempts);

    if (attempt === null) {
      // At the cap (when read, or still there now), the code is removed and
      // exhausted. Gone before it reached the cap: spent by a concurrent
      // winner or replaced by a resend, so the code submitted no longer exists
      // and is never compared.
      const removed = await this.store.consume(purpose, found.hash);
      const exhausted = removed !== null || found.attempts >= maxAttempts;

      return { status: exhausted ? 'exhausted' : 'consumed', namedUserId: userId };
    }

    // A code issued with a link is held in the data; the row's own hash is
    // then the link's. One lookup either way, so the work is the same.
    const stored = found.data[PAIRED_CODE] ?? found.hash;

    // Every candidate is compared, so the time does not say which key matched.
    const matches = [expected, ...previous].map((hash) => hexDigestsEqual(stored, hash));

    if (!matches.includes(true)) {
      if (attempt >= maxAttempts) await this.store.consume(purpose, found.hash);

      return { status: 'mismatch', namedUserId: userId };
    }

    const consumed = await this.store.consume(purpose, found.hash);

    if (!consumed) return { status: 'consumed', namedUserId: userId };

    return {
      status: 'valid',
      userId,
      data: publicData(consumed.data),
      expiresAt: consumed.expiresAt,
    };
  }

  /**
   * Counts an attempt on the code that was read, so a code resent meanwhile is
   * never charged for a guess at this one. A store without the hash-guarded
   * count falls back to user and purpose (see `TokenStore`).
   */
  private countAttempt(
    purpose: string,
    userId: string,
    hash: string,
    maxAttempts: number,
  ): Promise<number | null> {
    return this.store.incrementAttemptsByHash
      ? this.store.incrementAttemptsByHash(purpose, hash, maxAttempts)
      : this.store.incrementAttempts(purpose, userId, maxAttempts);
  }

  /**
   * The data and expiry of the user's unexpired token of that purpose, without
   * consuming it; null when there is none. For tokens whose presence is the
   * point (a live revert link, a block), never to check a secret.
   */
  async findLive(
    purpose: string,
    userId: string,
  ): Promise<{
    readonly data: Readonly<Record<string, string>>;
    readonly expiresAt: number;
  } | null> {
    const found = await this.store.findByUser(purpose, userId);

    if (!found || found.expiresAt <= this.clock.now()) return null;

    return { data: publicData(found.data), expiresAt: found.expiresAt };
  }

  /**
   * Stores a marker under `userId` that is found by `key` instead of by a
   * secret: the row holds the SHA-256 of the key, so a lookup by key needs no
   * user id. A marker of another user under the same key is removed first.
   * Not for secrets: anyone who knows the key can find the marker.
   */
  async putKeyed(
    purpose: string,
    userId: string,
    key: string,
    ttlMs: number,
    data: Record<string, string> = {},
  ): Promise<void> {
    const hash = sha256Hex(key);

    await this.store.consume(purpose, hash);

    await this.store.put({
      purpose,
      userId,
      hash,
      expiresAt: this.clock.now() + ttlMs,
      attempts: 0,
      data: callerData(data),
    });
  }

  /** The owner and data of the unexpired marker filed under `key`, or null. */
  async findKeyed(
    purpose: string,
    key: string,
  ): Promise<{ readonly userId: string; readonly data: Readonly<Record<string, string>> } | null> {
    const found = await this.store.find(purpose, sha256Hex(key));

    if (!found || found.expiresAt <= this.clock.now()) return null;

    return { userId: found.userId, data: publicData(found.data) };
  }

  /**
   * Moves a live link's expiry out to `expiresAt`; never shortens it. Unknown
   * or expired links stay as they are, and so does a link spent or expired
   * between the read and the write: the extend never writes a link back.
   */
  async extendLink(purpose: string, token: unknown, expiresAt: number): Promise<void> {
    if (!isTokenShape(token)) return;

    const hash = sha256Hex(token);
    const found = await this.store.find(purpose, hash);

    if (!found || found.expiresAt <= this.clock.now() || found.expiresAt >= expiresAt) return;

    if (this.store.extendExpiry) {
      await this.store.extendExpiry(purpose, hash, expiresAt, this.clock.now());

      return;
    }

    // A store without extendExpiry: only the caller that takes the link puts
    // it back, so a link spent meanwhile is not taken and stays spent, and one
    // that expired meanwhile is not put back. Two gaps remain, both accepted
    // for such stores (no shipped store takes this path): the put replaces a
    // link of the same user and purpose issued between the consume and the
    // put, and a put that fails after the consume loses the link.
    const taken = await this.store.consume(purpose, hash);

    if (taken && taken.expiresAt > this.clock.now()) await this.store.put({ ...taken, expiresAt });
  }

  revokeAll(userId: string, purposes: readonly string[]): Promise<void> {
    return this.store.deleteByUser(userId, purposes);
  }

  /** Deletes every token filed under the user, of every purpose: what an erased account leaves behind. */
  revokeEvery(userId: string): Promise<void> {
    return this.store.deleteByUser(userId);
  }
}
