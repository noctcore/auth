/**
 * Sessions: opaque tokens, idle and absolute expiry, and revocation that cannot
 * be raced.
 *
 * - The cookie holds 32 random bytes; the store key is their SHA-256, so a
 *   leaked store holds nothing a client could present.
 * - Absolute expiry is the store TTL (plus `expiresAt` as a backstop). Idle
 *   expiry is per session, decided at mint: a session unused for longer than
 *   its idle timeout is refused and reaped.
 * - `lastActiveAt` is rewritten at most once per `touchInterval`, with an
 *   update-only-if-exists write that keeps the TTL, so a session revoked
 *   between the read and the write is never resurrected.
 * - Revoke-all bumps the user's EPOCH first and only then deletes the sessions
 *   it finds. Every session carries the epoch captured before its credential
 *   was read, and validation refuses a mismatch, so a login that read the old
 *   password hash while a password change was committing cannot produce a live
 *   session even though the cleanup walk never saw it. The mint re-reads the
 *   epoch and rolls back on a mismatch.
 * - Sign-out fails closed: when the store cannot delete the session, the
 *   user's epoch is bumped instead, so the token stops validating (with every
 *   other session of the user). Only a row whose epoch already differs from
 *   the user's is left unfenced. Only when the epoch
 *   write fails too does the sign-out throw with the session still live.
 *
 * Guide: Learn, "Sessions and expiry" and "Revocation races and the epoch fence".
 */
import type {
  EndedSession,
  MintInput,
  MintResult,
  SessionOptions,
  SessionRefusal,
  ValidateResult,
} from './session-types';
import { assertIdleOutlastsTouch } from './idle-rule';
import { lookUpSession } from './legacy-sessions';
import { sha256Hex } from '../crypto/hash';
import { generateToken, isTokenShape, type RandomSource } from '../crypto/random';
import type { Clock } from '../ports/clock';
import type { Logger } from '../ports/logger';
import type { SessionStore, StoredSession } from '../ports/stores';
import { configCookieLifetime, configMilliseconds } from '../shared/config-checks';
import { toMilliseconds } from '../shared/duration';
import { AuthConfigError } from '../shared/errors';
import { storableText } from '../shared/text';

export class SessionManager<A> {
  readonly absoluteTtlMs: number;
  readonly rememberMeTtlMs: number;
  readonly touchIntervalMs: number;
  readonly maxPerUser: number | null;
  /** How long the store keeps a user's epoch after its last write; undefined when it never lapses. */
  readonly epochTtlMs: number | undefined;

  constructor(
    private readonly store: SessionStore,
    private readonly options: SessionOptions<A>,
    private readonly clock: Clock,
    private readonly random: RandomSource,
    private readonly logger: Logger,
  ) {
    this.absoluteTtlMs = configCookieLifetime('session.absoluteTtl', options.absoluteTtl, '24h');

    this.rememberMeTtlMs = configCookieLifetime(
      'session.rememberMeTtl',
      options.rememberMeTtl,
      '30d',
    );

    this.touchIntervalMs = configMilliseconds(
      'session.touchInterval',
      options.touchInterval,
      '60s',
    );

    this.maxPerUser = options.maxPerUser === undefined ? 10 : options.maxPerUser;
    this.epochTtlMs = store.epochTtlMs;

    if (this.maxPerUser !== null && (!Number.isInteger(this.maxPerUser) || this.maxPerUser < 1)) {
      throw new AuthConfigError('session.maxPerUser must be a positive integer or null');
    }

    // A fixed idle timeout is checked here, at startup; one chosen per session
    // (a function) is checked against the same rule each time a session is
    // minted (see `idleTimeoutMs`).
    if (typeof options.idleTimeout !== 'function') {
      assertIdleOutlastsTouch(
        configMilliseconds('session.idleTimeout', options.idleTimeout, '30m'),
        this.touchIntervalMs,
      );
    }

    // Read on every session read: a schema without `parse` would throw there.
    if (
      options.attributes !== undefined &&
      options.attributes !== null &&
      typeof options.attributes.parse !== 'function'
    )
      throw new AuthConfigError('session.attributes must be a schema with a parse function');
  }

  private idleTimeoutMs(rememberMe: boolean, attributes: A): number {
    const configured = this.options.idleTimeout;

    if (typeof configured === 'function') {
      const idleMs = toMilliseconds(configured({ rememberMe, attributes }));

      // Thrown before anything is read or written, like a bad fixed value at
      // startup: the login fails loudly instead of issuing a session that
      // dies while it is in use.
      assertIdleOutlastsTouch(idleMs, this.touchIntervalMs);

      return idleMs;
    }

    // Null is left out, as at startup: the default, not a parse error on every sign-in.
    if (configured !== undefined && configured !== null) return toMilliseconds(configured);

    return toMilliseconds(rememberMe ? '7d' : '30m');
  }

  readEpoch(userId: string): Promise<number> {
    return this.store.getEpoch(userId);
  }

  async mint(input: MintInput<A>): Promise<MintResult<A>> {
    const token = generateToken(this.random);
    const idleTimeoutMs = this.idleTimeoutMs(input.rememberMe, input.attributes);

    // The sessions written before this mint began, read before the clock so
    // that a session in it was also stamped before this one on a shared clock.
    const before = new Set(
      this.maxPerUser === null ? [] : (await this.store.listByUser(input.userId)).map((s) => s.id),
    );

    const now = this.clock.now();
    const ttlMs = input.rememberMe ? this.rememberMeTtlMs : this.absoluteTtlMs;
    const epoch = input.epoch ?? (await this.store.getEpoch(input.userId));

    const session: StoredSession<A> = {
      id: sha256Hex(token),
      userId: input.userId,
      createdAt: now,
      authenticatedAt: input.authenticatedAt,
      lastActiveAt: now,
      expiresAt: now + ttlMs,
      idleTimeoutMs,
      epoch,
      rememberMe: input.rememberMe,
      persistentCookie: input.persistentCookie,
      ip: input.meta.ip,
      // As sent, but storable: a NUL or a lone surrogate would make a database write throw.
      userAgent: storableText(typeof input.meta.userAgent === 'string' ? input.meta.userAgent : ''),
      attributes: input.attributes,
    };

    // A store that fences and caps in the same write says which sessions it
    // evicted; the checks below then find nothing left to do.
    const created = await this.store.create(session, ttlMs, { maxPerUser: this.maxPerUser });
    const reported: unknown = created?.evicted;

    const evictedByStore = Array.isArray(reported)
      ? reported.filter((id): id is string => typeof id === 'string')
      : [];

    // The store fenced in its own write: nothing was written, so there is
    // nothing to re-read or delete.
    if (created?.fenced === true) return this.lostFence(input.userId, evictedByStore);

    // Second half of the fence: a revocation that landed after the epoch was
    // captured has already walked (or is walking) the user's sessions and
    // cannot see this one. Re-reading the epoch turns that survivor into a
    // refused login instead of a session that merely dies at its first use.
    const epochNow = await this.store.getEpoch(input.userId);

    if (epochNow !== epoch) {
      await this.store.delete(input.userId, [session.id]);

      // What the store evicted in its write stays deleted, so it is still
      // reported, on the refusal.
      return this.lostFence(input.userId, evictedByStore);
    }

    const evicted = [
      ...evictedByStore,
      ...(await this.evictOverCap(input.userId, session, before)),
    ];

    return { ok: true, token, session, evicted };
  }

  private lostFence(userId: string, evicted: readonly string[]): MintResult<A> {
    this.logger.warn('Session mint lost the epoch fence; a revocation landed mid-login', {
      userId,
    });

    return { ok: false, reason: 'epoch_fence', evicted };
  }

  /** Validates a cookie token. `touch: false` for traffic the client makes on its own (polls, socket handshakes). */
  async validate(token: unknown, options: { touch?: boolean } = {}): Promise<ValidateResult<A>> {
    if (!isTokenShape(token)) return { ok: false, reason: 'malformed' };

    const { session: stored, adopting } = await lookUpSession(
      this.store,
      sha256Hex(token),
      this.touchIntervalMs,
    );

    if (!stored) return { ok: false, reason: adopting ? 'adopting' : 'unknown' };

    const now = this.clock.now();
    const refusal = await this.refusalFor(stored, now);

    if (refusal) {
      await this.reap(stored);

      return { ok: false, reason: refusal };
    }

    const session = this.parse(stored);

    if (!session) {
      await this.reap(stored);

      return { ok: false, reason: 'corrupt' };
    }

    if ((options.touch ?? true) && now - session.lastActiveAt >= this.touchIntervalMs) {
      const touched = { ...session, lastActiveAt: now };

      const stillStored = await this.store.touch(touched);

      if (!stillStored) return { ok: false, reason: 'revoked' };

      return { ok: true, session: touched };
    }

    return { ok: true, session };
  }

  /**
   * Deletes a session validation refused. A refusal stays a refusal when the
   * store cannot delete the row (a sign-out that fell back to the epoch fence
   * while the store fails): the row is reaped on a later try or expires.
   */
  private async reap(stored: StoredSession): Promise<void> {
    try {
      await this.store.delete(stored.userId, [stored.id]);
    } catch (error) {
      this.logger.warn('Could not delete a refused session; it stays refused', {
        userId: stored.userId,
        error: storeErrorLabel(error),
      });
    }
  }

  private async refusalFor(stored: StoredSession, now: number): Promise<SessionRefusal | null> {
    if (stored.expiresAt <= now) return 'expired';
    if (now >= stored.lastActiveAt + stored.idleTimeoutMs) return 'idle';

    // Strict inequality both ways: a session ahead of the counter (a lost or
    // restored counter) is as untrustworthy as one behind it.
    const epoch = await this.store.getEpoch(stored.userId);

    if (stored.epoch !== epoch) return 'epoch';

    return null;
  }

  private parse(stored: StoredSession): StoredSession<A> | null {
    if (!this.options.attributes) return stored as StoredSession<A>;

    try {
      return { ...stored, attributes: this.options.attributes.parse(stored.attributes) };
    } catch {
      // Attribute content stays unlogged: it can carry identity claims.
      this.logger.warn('Session attributes failed validation; treating the session as invalid', {
        userId: stored.userId,
      });

      return null;
    }
  }

  /**
   * The session stored under `id` if it is live: unexpired, not idle, on its
   * user's current epoch, with valid attributes. Null otherwise. Never touches
   * or reaps; a read for a decision, not a validation.
   */
  async findActive(id: string): Promise<StoredSession<A> | null> {
    const stored = await this.store.get(id);

    if (!stored || (await this.refusalFor(stored, this.clock.now()))) return null;

    return this.parse(stored);
  }

  /** The user's live sessions: unexpired, not idle, on the current epoch, valid attributes. Reaps the rest. */
  async listActive(userId: string): Promise<StoredSession<A>[]> {
    const sessions = await this.store.listByUser(userId);
    const epoch = await this.store.getEpoch(userId);
    const now = this.clock.now();
    const active: StoredSession<A>[] = [];
    const stale: string[] = [];

    for (const stored of sessions) {
      const live =
        stored.expiresAt > now &&
        now < stored.lastActiveAt + stored.idleTimeoutMs &&
        stored.epoch === epoch;

      const parsed = live ? this.parse(stored) : null;

      if (parsed) active.push(parsed);
      else stale.push(stored.id);
    }

    // Best effort, like validation's reap: a row the store keeps failing to
    // delete (a fenced sign-out) is stale on every listing, and must not fail
    // the session list or the cap check of every later sign-in.
    if (stale.length > 0) {
      try {
        await this.store.delete(userId, stale);
      } catch (error) {
        this.logger.warn('Could not delete stale sessions; they stay refused', {
          userId,
          error: storeErrorLabel(error),
        });
      }
    }

    return active;
  }

  /**
   * Runs AFTER the new session is written, so concurrent logins converge to
   * the cap instead of all passing a pre-write check. Oldest first, by
   * `createdAt` and then by id (unique, so never equal), so racing logins
   * agree on the order whatever order the store lists in.
   *
   * The session this mint wrote (`self`) is never a candidate. Another session
   * is one when it was stored before this mint began (`before`), whatever its
   * timestamp, so a tie in `createdAt` or an instance whose clock is behind
   * still evicts the older session. A session written while this mint ran is
   * one only when it sorts before `self`: of two logins racing at a cap of
   * one, only the one that sorts first is evicted, by the other.
   *
   * What is left: a racing session that sorts after `self` is not evicted
   * here, even if its own mint has already finished and will not evict
   * `self` (its eviction ran before `self` was written, and its timestamp is
   * newer). The user then holds one session over the cap until the next
   * mint. And when one login was written before the other began but sorts
   * after it (a clock behind, or a tie broken by id), and both evict after
   * both are written, each evicts the other.
   *
   * Returns the ids this call removed, as the store reports them: two logins
   * racing at the cap may pick the same oldest session, and only the one whose
   * delete removed it reports it, so each eviction reaches the hooks once.
   */
  private async evictOverCap(
    userId: string,
    self: StoredSession<A>,
    before: ReadonlySet<string>,
  ): Promise<string[]> {
    if (this.maxPerUser === null) return [];

    const active = await this.listActive(userId);
    const excess = active.length - this.maxPerUser;

    if (excess <= 0) return [];

    const chosen = active
      .filter((s) => s.id !== self.id && (before.has(s.id) || olderFirst(s, self) < 0))
      .sort(olderFirst)
      .slice(0, excess)
      .map((s) => s.id);

    return this.deleteAndReport(userId, chosen);
  }

  /**
   * Deletes the sessions and returns the ids this call removed, so that of an
   * eviction racing a logout or a revocation, only the call that removed a
   * session reports it, under one reason. A store that does not answer with
   * an array (an older store returning nothing, or a count) is taken to have
   * removed every id it was given.
   */
  private async deleteAndReport(userId: string, ids: readonly string[]): Promise<string[]> {
    if (ids.length === 0) return [];

    const removed: unknown = await this.store.delete(userId, ids);

    if (!Array.isArray(removed)) return [...ids];

    const confirmed = new Set<unknown>(removed);

    return ids.filter((id) => confirmed.has(id));
  }

  /** Deletes the named sessions if they belong to the user. Returns the ids this call removed. */
  async revoke(userId: string, ids: readonly string[]): Promise<string[]> {
    const sessions = await this.store.listByUser(userId);
    const owned = new Set(sessions.map((s) => s.id));

    return this.deleteAndReport(
      userId,
      ids.filter((id) => owned.has(id)),
    );
  }

  /**
   * Deletes the session a token names (single-device logout; no epoch bump
   * while the delete works). Returns it only if this call ended it: a session
   * another call ended first (an eviction, a revocation) was already reported
   * there. Fails closed as `endToken` describes: when it fences, the user's
   * other sessions end too, and this answer does not say so. A caller that
   * must tell anyone (hooks, open sockets) uses `endToken`, which lists every
   * session id the call ended.
   */
  async revokeToken(token: unknown): Promise<StoredSession | null> {
    return (await this.endToken(token))?.session ?? null;
  }

  /**
   * Ends the session a token names, failing closed. The session is deleted;
   * when the delete throws (a store outage, a row another table still
   * references), the user's revocation epoch is bumped instead, so the token
   * stops validating at once. That fence ends every other session of the user
   * too: when the store cannot delete one row, signing one device out costs
   * the others rather than leaving this one signed in. The fenced rows are
   * deleted where the store still can, and otherwise reaped when presented.
   *
   * After the failed delete the row is read again and the fresh copy is
   * judged: gone answers null, and a read that throws fences. The only row
   * that is not fenced is one whose epoch differs from the user's current
   * epoch: behind it, the row is dead for good; ahead of it, every instance
   * refuses it now and a bump could not end it anyway (as `revokeAll` keeps
   * sessions at or above the new epoch). So a dead token whose row keeps
   * failing to delete cannot be replayed to sign the owner out again and
   * again. Everything else is fenced, idle, expired and corrupt rows
   * included: idleness moves with a touch, expiry is judged on each
   * instance's clock (one running ahead calls a row expired that a lagging
   * one still accepts), and attribute validity on each instance's schema (a
   * rolling deploy). That costs one bump at most: afterwards the row is
   * behind the epoch, and a replay is a no-op. When the epoch cannot be read
   * for the check, the session is fenced all the same (fail closed).
   *
   * Throws the delete's error only when the epoch bump fails as well; the
   * session then stays valid, and both failures are logged. A store that
   * cannot even read the session throws its error with nothing ended.
   *
   * Null for a token that names no session, or one another call ended first.
   */
  async endToken(token: unknown): Promise<EndedSession | null> {
    if (!isTokenShape(token)) return null;

    const stored = await this.store.get(sha256Hex(token));

    if (!stored) return null;

    let removed: string[];

    try {
      removed = await this.deleteAndReport(stored.userId, [stored.id]);
    } catch (error) {
      let fresh: StoredSession | null;

      try {
        fresh = await this.store.get(stored.id);
      } catch {
        return this.fenceAfterFailedDelete(stored, error);
      }

      if (!fresh) return null;

      const moved = await this.epochMoved(fresh);

      if (moved) {
        this.logger.warn(
          moved === 'behind'
            ? 'Sign-out could not delete a session that had already ended'
            : 'Sign-out could not delete a session ahead of the current epoch; it is refused for now',
          { userId: fresh.userId, error: storeErrorLabel(error) },
        );

        return null;
      }

      // At most one fence per epoch is check-then-bump, not atomic: the store
      // port has no compare-and-set bump, so a burst of simultaneous sign-outs
      // replaying one stuck token can all pass the check and bump N times in
      // that instant. The owner loses at most a session minted in those few
      // milliseconds; once the row is behind the epoch, replays bump nothing.
      return this.fenceAfterFailedDelete(fresh, error);
    }

    return removed.length > 0 ? { session: stored, fenced: false, ended: removed } : null;
  }

  /**
   * Where the stored session's epoch sits against the user's: `behind`, it is
   * dead; `ahead`, it is refused for now and a bump cannot end it. Null when
   * it matches or the epoch cannot be read: then the caller fences.
   */
  private async epochMoved(stored: StoredSession): Promise<'behind' | 'ahead' | null> {
    let current: number;

    try {
      current = await this.store.getEpoch(stored.userId);
    } catch {
      return null;
    }

    if (stored.epoch === current) return null;

    return stored.epoch < current ? 'behind' : 'ahead';
  }

  /** The fallback of `endToken`: the user's epoch moves, ending every session of theirs. */
  private async fenceAfterFailedDelete(
    stored: StoredSession,
    deleteError: unknown,
  ): Promise<EndedSession> {
    const userId = stored.userId;

    // Only the user id and the errors' names and codes: never the token, and
    // never a store message, which can quote the session's store key.
    try {
      await this.store.bumpEpoch(userId);
    } catch (fenceError) {
      this.logger.error(
        'Sign-out could not delete the session or bump the epoch; the session stays valid',
        { userId, error: storeErrorLabel(deleteError), fenceError: storeErrorLabel(fenceError) },
      );

      throw deleteError;
    }

    this.logger.error(
      'Sign-out could not delete the session; bumped the epoch, so every session of the user stopped validating',
      { userId, error: storeErrorLabel(deleteError) },
    );

    return { session: stored, fenced: true, ended: await this.reclaimFenced(stored) };
  }

  /**
   * The ids the fence ended, the signed-out session first, and a best-effort
   * delete of their rows. Only the user's other sessions that were live on the
   * signed-out session's epoch count; when the delete works, only those it
   * removed are reported (one a racing revocation or eviction removed first
   * was reported there). When it fails, the epoch already ended them all, so
   * every listed one is reported and validation reaps the rows later.
   *
   * Accepted when the fence ran because the epoch could not be read: if the
   * signed-out row was already behind the epoch, the rows that share it were
   * reported by the revocation that moved the epoch, and are reported again
   * here under `logout`. A duplicate report is the cost of failing closed.
   */
  private async reclaimFenced(stored: StoredSession): Promise<string[]> {
    let others: string[];

    try {
      const now = this.clock.now();

      others = (await this.store.listByUser(stored.userId))
        .filter(
          (s) =>
            s.id !== stored.id &&
            s.epoch === stored.epoch &&
            s.expiresAt > now &&
            now < s.lastActiveAt + s.idleTimeoutMs,
        )
        .map((s) => s.id);
    } catch {
      return [stored.id];
    }

    try {
      const removed = await this.deleteAndReport(stored.userId, [stored.id, ...others]);

      return [stored.id, ...removed.filter((id) => id !== stored.id)];
    } catch {
      return [stored.id, ...others];
    }
  }

  /**
   * Revokes every session of the user. The epoch bump IS the revocation; the
   * walk only reclaims storage. Call it only after the state change that
   * motivates it (a new password hash) has been written.
   */
  async revokeAll(userId: string): Promise<string[]> {
    const epoch = await this.store.bumpEpoch(userId);

    // A session stamped with the new epoch is a login that started after the
    // revocation; it is legitimate and stays.
    const sessions = await this.store.listByUser(userId);
    const ids = sessions.filter((s) => s.epoch < epoch).map((s) => s.id);

    return this.deleteAndReport(userId, ids);
  }
}

/** The eviction order: oldest `createdAt` first, then by id (unique, so never equal). */
function olderFirst(a: StoredSession, b: StoredSession): number {
  return a.createdAt - b.createdAt || (a.id < b.id ? -1 : 1);
}

/**
 * A store error for a log field: its name, and its code when it has one. Not
 * the message: a driver's message for a refused delete (a foreign key) can
 * quote the bound values, the session's store key among them.
 */
function storeErrorLabel(error: unknown): string {
  if (!(error instanceof Error)) return typeof error;

  const code: unknown = (error as { code?: unknown }).code;

  return typeof code === 'string' || typeof code === 'number'
    ? `${error.name} ${code}`
    : error.name;
}
