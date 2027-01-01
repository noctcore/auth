/**
 * The storage interfaces. The core never talks to a database: it is handed
 * these, and any implementation that passes the conformance suite in
 * `@noctcore/auth/testing` is a valid one. The suite checks the properties the
 * flows rely on, which are listed on each method.
 *
 * Guide: Build, "Writing a store adapter".
 */
import type { NormalizedEmail } from '../shared/email';

/**
 * A user id no store issues (it starts with U+2205, outside any id alphabet).
 * Flows look it up for unknown accounts so they make the same store calls.
 */
export const NO_SUCH_USER_ID = '\u2205no-such-user';

export interface AuthUser {
  readonly id: string;
  readonly email: string;
  readonly emailVerified: boolean;
}

export type WithPasswordHash<U> = U & { readonly passwordHash: string | null };

/**
 * What `UserStore.changeEmail` did: `changed`; `taken` when another user, live
 * or soft-deleted, holds the address (a unique violation is never thrown); or
 * `stale` when the user is missing, soft-deleted or no longer has `from`.
 */
export type EmailChangeResult = 'changed' | 'taken' | 'stale';

/**
 * A closed account, as `UserStore.disableAccount` stores it and
 * `findDisabled` reads it back. Admin data: `reason` and `actor` reach the
 * audit row and `auth.accounts.status`, never a client.
 */
export interface DisabledAccount {
  /** When the account was disabled, in ms since the epoch. */
  readonly disabledAt: number;
  /** The app's own reason code (`banned`, `fraud_hold`, `dormant`). */
  readonly reason: string;
  /** Who disabled it (an admin's id), or null when no one was named. */
  readonly actor: string | null;
  /**
   * The id of the deletion request or erasure that wrote a deletion state
   * (random, base64url): what binds a deletion job, a retry and a
   * compare-and-set to that one request. Absent for every other state, and
   * on a store without the column. A store with `transitionDisabled` stores
   * it and reads it back.
   */
  readonly ref?: string;
}

/**
 * What `UserStore.disableAccount` did: `disabled` when this call wrote the
 * state; `already` when the account was disabled before (nothing written,
 * the first state kept); `missing` when there is no live user.
 */
export type DisableAccountResult = 'disabled' | 'already' | 'missing';

/**
 * What `UserStore.enableAccount` did: `enabled` when this call cleared the
 * state; `already` when the account was not disabled; `missing` when there
 * is no live user.
 */
export type EnableAccountResult = 'enabled' | 'already' | 'missing';

/**
 * What `UserStore.deleteUser` did: `deleted` when this call removed a live
 * user; `missing` when there was none (never created, deleted before, or
 * soft-deleted), and nothing was written.
 */
export type DeleteUserResult = 'deleted' | 'missing';

/** How `UserStore.deleteUser` removes the row. */
export interface DeleteUserOptions {
  /**
   * Keep the row as a tombstone instead of removing it: mark it deleted the
   * way the store soft-deletes (at `deletedAt`, ms since the epoch, from the
   * auth clock), put `email` in the address column in place of the address,
   * clear the password hash, the disabled state and the pending actions, in
   * one statement. `email`
   * is a keyed hash of the user id and the address, never an address itself
   * (it has no `@`) and unique per account, so the address is free for a new
   * sign-up. Every other column of the row stays as it was. A store that
   * cannot soft-delete throws, and says so first in `deleteUserProblem`.
   */
  readonly tombstone?: { readonly email: string; readonly deletedAt: number };
}

/**
 * What `UserStore.transitionDisabled` did: `done` when this call wrote;
 * `stale` when the account was not in the state the call expected (nothing
 * written); `missing` when there is no live user.
 */
export type DisabledTransitionResult = 'done' | 'stale' | 'missing';

/**
 * The disabled state `UserStore.transitionDisabled` expects to find: the
 * reason and the request id as `findDisabled` read them.
 */
export interface DisabledFrom {
  readonly reason: string;
  /** The state's `ref`, or null for a state without one (matches a NULL column). */
  readonly ref: string | null;
}

/** A live user's account state, as `UserStore.findAccountState` reads it. */
export interface AccountState {
  /** The disabled state, or null when the account is open. */
  readonly disabled: DisabledAccount | null;
  /**
   * The account's pending actions, as `findPendingActions` reads them. A
   * store with the pending actions sets it here, so session validation reads
   * both in one call; left out, the core reads `findPendingActions` beside it.
   */
  readonly pendingActions?: readonly string[];
}

/**
 * What `UserStore.addPendingAction` did: `added` when this call wrote the
 * action; `already` when it was pending before (nothing written); `missing`
 * when there is no live user.
 */
export type AddPendingActionResult = 'added' | 'already' | 'missing';

/**
 * What `UserStore.removePendingAction` did: `removed` when this call took the
 * action off; `already` when it was not pending (nothing written); `missing`
 * when there is no live user.
 */
export type RemovePendingActionResult = 'removed' | 'already' | 'missing';

export interface UserStore<U extends AuthUser = AuthUser> {
  /**
   * Live users only: a soft-deleted user is not found. Must match the address
   * exactly, byte for byte: a case- or accent-insensitive lookup (a database
   * collation) would find one row under several spellings. The core also
   * treats a row whose `email` differs from the address asked for as not found.
   */
  findCredentialByEmail(email: NormalizedEmail): Promise<WithPasswordHash<U> | null>;
  findCredentialById(id: string): Promise<WithPasswordHash<U> | null>;
  /**
   * The live user, or null. Read from the primary, never from a lagging
   * replica or a cache: on a store with the disabled state, session
   * validation reads it (when `findAccountState` is absent) and a null
   * revokes the session, so a replica that has not seen a new user yet would
   * sign that user out.
   */
  findById(id: string): Promise<U | null>;
  /**
   * Null when the email is already taken. A unique violation is never thrown.
   * `passwordHash` null creates an account without a password (a sign-up
   * through an identity provider), which `findCredential*` return with
   * `passwordHash: null`.
   */
  create(input: { email: NormalizedEmail; passwordHash: string | null }): Promise<U | null>;
  /**
   * Guarded: false (and nothing written) when the user is missing or
   * soft-deleted. With `expected` it is a compare-and-set: the write happens
   * only if the stored hash still equals `expected` (null for no password), in
   * one statement, so a rehash can never overwrite a password changed meanwhile.
   * With `email`, the stored email must also still equal it, in the same
   * statement: a password reset passes the address its link was mailed to, so
   * an email change or revert that lands between the reset's checks and its
   * write makes the write refuse, even on an account that had no password
   * before or after (where `expected` alone cannot tell). Optional, so stores
   * written before it still compile, but a store that ignores it loses that
   * guard.
   */
  setPasswordHash(
    id: string,
    passwordHash: string,
    options?: { readonly expected?: string | null; readonly email?: NormalizedEmail },
  ): Promise<boolean>;
  /** Guarded on the stored email still equalling `email`, so a stale link cannot verify a changed address. */
  markEmailVerified(id: string, email: NormalizedEmail): Promise<boolean>;
  /**
   * Moves the user to the address `to`, marks it verified and, with
   * `clearPassword`, removes the password hash, in one statement, as a
   * compare-and-set on the stored email still equalling `from`. The address
   * stays unique: of two users changing to one address at once, exactly one
   * gets `changed`. `to` may equal `from`: the revert uses that to remove the
   * password alone when the old address has an account again. Optional, so
   * stores written before it still compile; the email change flows need it
   * and throw `AuthConfigError` without it.
   */
  changeEmail?(
    id: string,
    change: {
      readonly from: NormalizedEmail;
      readonly to: NormalizedEmail;
      readonly clearPassword?: boolean;
    },
  ): Promise<EmailChangeResult>;
  /**
   * The account's disabled state, or null when it is enabled, missing or
   * soft-deleted. Read after every `disableAccount` that resolved, never
   * from a cache or a lagging replica: the flows read it after the
   * revocation epoch, and `auth.accounts.disable` writes it before the epoch
   * moves, so a sign-in that read it before the write is ended at mint by
   * the epoch fence and one that reads it after is refused. The disabled
   * state methods are optional, all three or none: `auth.accounts` needs
   * them and throws `AuthConfigError` without them.
   */
  findDisabled?(id: string): Promise<DisabledAccount | null>;
  /**
   * Writes the disabled state only while the account is enabled, in one
   * statement (a compare-and-set): of concurrent calls exactly one gets
   * `disabled`, the others `already`, and the first state stays. Never on a
   * missing or soft-deleted user. Reads by id or address still find a
   * disabled user: the flows refuse it themselves.
   */
  disableAccount?(id: string, state: DisabledAccount): Promise<DisableAccountResult>;
  /** Clears the disabled state, in one statement. */
  enableAccount?(id: string): Promise<EnableAccountResult>;
  /**
   * Moves the disabled state in one statement, a compare-and-set on the
   * stored reason and request id: the write happens only while the account
   * is in `from` (null: open; otherwise disabled with that reason and that
   * `ref`, null matching no ref, so a state closed again by another request
   * is not moved, whatever its time). A NULL reason column matches reason
   * `''`. `to` is the state to write, its `ref` included, or null to open
   * the account and clear the ref. Of concurrent calls from one state exactly one gets
   * `done`. Never on a missing or soft-deleted user.
   * Account deletion needs it: an erasure takes the state over with a reason
   * of its own, so neither the cancel link nor `accounts.enable` can open an
   * account an erasure is under way on. Optional, with the other disabled
   * state methods; the deletion flows throw `AuthConfigError` without it.
   */
  transitionDisabled?(
    id: string,
    from: DisabledFrom | null,
    to: DisabledAccount | null,
  ): Promise<DisabledTransitionResult>;
  /**
   * The live user's account state in one read, or null when there is no live
   * user (never created, deleted, soft-deleted or a tombstone). Optional:
   * session validation reads it once per request on a store with the
   * disabled state, so a session of a deleted user is refused; without it
   * the core reads `findById` and `findDisabled` side by side instead.
   * Read from the primary, never from a lagging replica or a cache: a null
   * revokes the session that asked, and a stale open state keeps a closed
   * account's session.
   */
  findAccountState?(id: string): Promise<AccountState | null>;
  /**
   * The live user's pending actions (`auth.accounts.requireAction`): the
   * action names, sorted, each once; empty when none is pending; null when
   * there is no live user. Read from the primary, never from a cache or a
   * lagging replica: session validation reads it on every request, so an
   * action written a moment ago confines the session on its next request.
   * The pending actions methods are optional, all three or none:
   * `auth.accounts.requireAction` needs them and throws `AuthConfigError`
   * without them.
   */
  findPendingActions?(id: string): Promise<readonly string[] | null>;
  /**
   * Adds one action to the live user's pending actions, in one atomic step:
   * of concurrent calls for one action exactly one gets `added`, and a call
   * for another action never drops it. Never on a missing or soft-deleted
   * user. The core checks the name first (lowercase letters, digits and
   * single hyphens, at most 64 characters), so it never holds a space.
   */
  addPendingAction?(id: string, action: string): Promise<AddPendingActionResult>;
  /**
   * Takes one action off the live user's pending actions, in one atomic step,
   * leaving every other action as it is: of concurrent calls for one action
   * exactly one gets `removed`.
   */
  removePendingAction?(id: string, action: string): Promise<RemovePendingActionResult>;
  /**
   * Deletes the user: the last step of `auth.accounts.delete`, run only
   * after every session, link, code and plugin row of the account is gone.
   * Removes the row (a hard delete), or with `tombstone` keeps it as a
   * deleted row whose address is replaced. One statement, guarded on the
   * user being live: of concurrent calls exactly one gets `deleted`, and a
   * repeat answers `missing` and writes nothing. After it no read finds the
   * user, `findDisabled` answers null and the address can be registered
   * again. Optional: `auth.accounts.delete` and `requestDeletion` need it,
   * with the disabled state, and throw `AuthConfigError` without them.
   */
  deleteUser?(id: string, options?: DeleteUserOptions): Promise<DeleteUserResult>;
  /**
   * Why this store cannot delete a user the way asked (`tombstone` or a hard
   * delete), as one sentence, or null when it can. The deletion flows ask it
   * before anything is written, so a store set up without what the last step
   * needs (a `deletedAt` column for a tombstone, a delegate that can delete)
   * fails the call at once and not after the account was half erased.
   * Optional: without it the flows learn it only at the last step.
   */
  deleteUserProblem?(options: { readonly tombstone: boolean }): string | null;
}

export interface StoredSession<A = unknown> {
  /** SHA-256 of the cookie token. The token itself is never stored. */
  readonly id: string;
  readonly userId: string;
  readonly createdAt: number;
  /** When the user last proved a credential; drives `requireFreshAuth`. */
  readonly authenticatedAt: number;
  readonly lastActiveAt: number;
  /** Absolute end, also enforced by the store's TTL. */
  readonly expiresAt: number;
  readonly idleTimeoutMs: number;
  /** The user's revocation epoch captured before the credential was read. */
  readonly epoch: number;
  readonly rememberMe: boolean;
  readonly persistentCookie: boolean;
  readonly ip: string;
  readonly userAgent: string;
  readonly attributes: A;
}

/** What the session manager tells `SessionStore.create`. */
export interface SessionCreateOptions {
  /** The cap on the user's live sessions (`session.maxPerUser`); null for no cap. */
  readonly maxPerUser: number | null;
}

/** What a store that enforces the fence or the cap itself answers from `SessionStore.create`. */
export interface SessionCreateResult {
  /** The ids of the user's older sessions this write deleted to stay within `maxPerUser`. */
  readonly evicted: readonly string[];
  /**
   * True when the store wrote nothing because `session.epoch` was no longer
   * the user's epoch (a revocation landed mid-login): the session manager
   * then refuses the login. Left out, or false, when the session was written.
   */
  readonly fenced?: boolean;
}

export interface SessionStore {
  /**
   * Longest session TTL this store can guard (for example a revocation epoch
   * that must outlive every session). `createAuth` refuses a session config
   * whose remember-me or absolute TTL is longer. Omit when there is no limit.
   */
  readonly maxSessionTtlMs?: number;
  /**
   * How long the store keeps a user's revocation epoch after its last write,
   * for a store that forgets it (and then reads it as 0). Device tokens and
   * trusted devices are fenced by the epoch alone, so `createAuth` refuses a
   * `throttle.lockout.deviceMaxAge`, and the two-factor plugin a
   * `trustedDevices.ttl`, that is not at least `DEVICE_CLOCK_SKEW_MS` (a
   * minute) shorter. Omit when the epoch never lapses; a value that is not a
   * positive number is refused.
   */
  readonly epochTtlMs?: number;
  /**
   * Stores the session with a TTL of `ttlMs` and indexes it under its user.
   *
   * A store may also enforce the epoch fence and the per-user cap in the same
   * write (the Postgres store in `@noctcore/auth-prisma` does). When
   * `session.epoch` is no longer the user's epoch it writes nothing and
   * returns `{ evicted: [], fenced: true }`. Otherwise it deletes the user's
   * oldest live sessions beyond `options.maxPerUser`, never the one it
   * writes, and returns their ids as `evicted`. The session manager reports
   * those ids once, as evictions, even when its own epoch re-read then
   * refuses the login: they are reported with reason `evicted`, not as part
   * of the revoke-all that moved the epoch (its walk ran after they were
   * already gone and never saw them). A store that returns nothing leaves both to the
   * session manager, which re-reads the epoch and evicts after the write
   * either way.
   */
  create(
    session: StoredSession,
    ttlMs: number,
    options?: SessionCreateOptions,
  ): Promise<void | SessionCreateResult>;
  get(id: string): Promise<StoredSession | null>;
  /**
   * Replaces the stored value ONLY IF the session still exists, keeping its
   * TTL (Redis: `SET ... XX KEEPTTL`). Returns false when it is gone. Must
   * never recreate a deleted session, even when racing a delete.
   */
  touch(session: StoredSession): Promise<boolean>;
  /**
   * Deletes the sessions and removes them from the user's index. Should
   * return the ids this call removed (the ones that still existed), so that of
   * concurrent deletes of one session exactly one reports it: the per-user cap
   * reports evictions from it. A store that returns nothing is taken to have
   * removed every id it was given, and racing evictions may then report a
   * session twice.
   */
  delete(userId: string, ids: readonly string[]): Promise<void | readonly string[]>;
  /** The user's sessions that still exist (expired ones are not returned). */
  listByUser(userId: string): Promise<StoredSession[]>;
  /** The user's revocation epoch; 0 when never bumped. */
  getEpoch(userId: string): Promise<number>;
  /** Atomically increments and returns the epoch. Its TTL must outlive every session. */
  bumpEpoch(userId: string): Promise<number>;
}

export interface StoredToken {
  readonly purpose: string;
  readonly userId: string;
  /** SHA-256 of a link token, or an HMAC of a short code. */
  readonly hash: string;
  readonly expiresAt: number;
  readonly attempts: number;
  readonly data: Readonly<Record<string, string>>;
}

export interface TokenStore {
  /** Stores the token, replacing any token of the same purpose for the same user. Concurrent puts never throw. */
  put(token: StoredToken): Promise<void>;
  find(purpose: string, hash: string): Promise<StoredToken | null>;
  findByUser(purpose: string, userId: string): Promise<StoredToken | null>;
  /** Atomically removes and returns the token: of many concurrent callers exactly one gets it. */
  consume(purpose: string, hash: string): Promise<StoredToken | null>;
  /**
   * Moves the expiry of the token with that hash to `expiresAt`, only if it
   * still exists and has not expired (its expiry is after `now`), in one step;
   * true when a token was changed. Never creates a token, so a token consumed
   * meanwhile stays consumed, and never extends one that expired meanwhile.
   * Optional for backward compatibility: without it `OneTimeTokens.extendLink`
   * consumes the token and puts it back. That never revives a consumed token,
   * but it hides the token for one round trip, overwrites a token of the same
   * user and purpose issued in between (the put replaces it), and loses the
   * token if the put fails after the consume. The conformance suite expects it.
   */
  extendExpiry?(purpose: string, hash: string, expiresAt: number, now: number): Promise<boolean>;
  /**
   * Atomically increments the attempt count of the user's token of that purpose
   * if it is below `max`, returning the new count; null when it is missing or
   * already at `max`. Of N concurrent callers at most `max` get a number.
   */
  incrementAttempts(purpose: string, userId: string, max: number): Promise<number | null>;
  /**
   * `incrementAttempts` for the token with that hash only: null when it is
   * missing (consumed, or replaced by a newer token of the same user and
   * purpose) or already at `max`. A code check counts its attempt on the code
   * it read, so a code resent meanwhile is never charged for a guess at the
   * old one. Optional for backward compatibility: without it the attempt is
   * counted by user and purpose, which charges a code resent between the read
   * and the count. The conformance suite expects it.
   */
  incrementAttemptsByHash?(purpose: string, hash: string, max: number): Promise<number | null>;
  /** Deletes the user's tokens, of the given purposes or of every purpose. */
  deleteByUser(userId: string, purposes?: readonly string[]): Promise<void>;
}

export interface CounterWindow {
  readonly count: number;
  /** When the window ends, in ms since the epoch. */
  readonly resetAt: number;
}

export interface CounterStore {
  /**
   * Increments the counter. The first hit arms a TTL of `windowMs`; later hits
   * never extend it. Every key has a TTL, always. Of N concurrent callers each
   * sees a distinct count.
   */
  increment(key: string, windowMs: number): Promise<CounterWindow>;
  get(key: string): Promise<CounterWindow | null>;
  /** Overwrites the counter with `count` and a fresh TTL of `windowMs`. */
  set(key: string, count: number, windowMs: number): Promise<void>;
  /**
   * Takes one back: atomically lowers the counter by 1, never below 0, keeping
   * its TTL. A missing key stays missing. Used to refund a reserved attempt.
   */
  decrement(key: string): Promise<void>;
  reset(key: string): Promise<void>;
}
