/**
 * The shared steps every flow runs through. See plugin-context.ts for what
 * each one promises.
 */
import type { Door } from './config';
import type { CoreDependencies } from './dependencies';
import {
  ACTIONS_PENDING_REASON,
  DELETED_REASON,
  DISABLED_REASON,
  firstRefusal,
  isSecuringReason,
  type HookLists,
  type IssueVia,
  type RevocationReason,
  type SecuringReason,
} from './hooks';
import type {
  IssuedSession,
  IssueOptions,
  PluginContext,
  SessionAccess,
  StoreAndMailOutcome,
} from './plugin-context';
import { narrowSessions } from './session-access';
import { resolveSessionAttributes } from './session-attributes';
import { hmacSha256Base64url, hmacSha256Hex, secretsEqual } from '../crypto/hash';
import { deriveKey } from '../crypto/keys';
import { generateToken, type RandomSource } from '../crypto/random';
import {
  createSessionCookie,
  deviceCookie,
  type CookieSpec,
  type SessionCookieConfig,
} from '../http/cookie';
import type { BreachVerdict } from '../password/breach';
import type { PasswordHasher, VerifyAdmission } from '../password/hasher';
import { checkPasswordPolicy, normalizePassword, type PasswordPolicy } from '../password/policy';
import { admitPasswordVerify, verifyPasswordHash } from '../password/verify';
import type { AuditPage, AuditQuery, AuthEvent } from '../ports/audit';
import type { CaptchaDoor } from '../ports/captcha';
import type { Clock } from '../ports/clock';
import type { Logger, Metrics } from '../ports/logger';
import type { AuthMailEvent } from '../ports/mail';
import type { AuthUser, StoredSession, UserStore, WithPasswordHash } from '../ports/stores';
import type { SessionManager } from '../session/session-manager';
import type { MintInput, MintResult } from '../session/session-types';
import { describeError, errorClassName } from '../shared/describe-error';
import type { NormalizedEmail } from '../shared/email';
import { fail, ok, type AuthFailure, type AuthResult } from '../shared/errors';
import { frozenCopy, frozenUser, tryFrozenView } from '../shared/frozen';
import type { RequestMeta } from '../shared/meta';
import { accountKey } from '../throttle/counter-keys';
import { createDeviceToken, verifyDeviceToken } from '../throttle/device-token';
import type { LockTarget, NewLock, WindowHit } from '../throttle/rules';
import type { Throttle } from '../throttle/throttle';
import type { OneTimeTokens } from '../tokens/one-time-tokens';

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

const NO_ACTIONS: readonly string[] = Object.freeze([]);

/**
 * A store's answer as a frozen, sorted list of action names, each once:
 * null (no live user) reads as none, and a value that is not a list of
 * strings reads as none too, logged nowhere (the conformance suite checks
 * the shape).
 */
function pendingList(found: readonly string[] | null | undefined): readonly string[] {
  if (!Array.isArray(found) || found.length === 0) return NO_ACTIONS;

  const names = new Set<string>();

  for (const name of found as readonly unknown[]) if (typeof name === 'string') names.add(name);

  return Object.freeze([...names].sort(byName));
}

function byName(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * `action_required` when the account owes an action and `allowed` is not one
 * of them; null when none is pending or the flow serves one that is.
 */
export function actionsRefusal(
  pending: readonly string[],
  allowed: string | undefined,
): AuthFailure | null {
  if (pending.length === 0 || (allowed !== undefined && pending.includes(allowed))) return null;

  return fail('action_required', ACTIONS_PENDING_REASON);
}

/**
 * Vias that complete a sign-in: issued without `inherit`, they start the count
 * toward the permanent lockout tier over and, with `countSuccesses` false,
 * hand the password's account-wide slot back (`Throttle.signInCompleted`).
 */
const SIGN_IN_VIAS: ReadonlySet<IssueVia> = new Set(['password', 'second-factor']);

/** The audit reason of a re-issue refused because support ended its source session meanwhile. */
const REISSUE_SOURCE_ENDED = 'reissue_source_ended';

/** Vias that re-issue a session the user already holds: they must pass it as `inherit`. */
const REISSUE_VIAS: ReadonlySet<IssueVia> = new Set([
  'password-change',
  'reauthenticate',
  'revoke-others',
  'email-verified',
  'email-changed',
]);

export class AuthCore<U extends AuthUser, A> implements PluginContext<U, A> {
  readonly users: UserStore<U>;
  /** Everything about sessions except minting, which only `issueSession` may do. */
  readonly sessions: SessionAccess<A>;
  readonly tokens: OneTimeTokens;
  readonly throttle: Throttle;
  readonly hasher: PasswordHasher;
  readonly policy: PasswordPolicy;
  readonly hooks: HookLists<U, A>;
  /** Who added each `afterAccountDeleted` hook, in the same order: a plugin id, or `app`. */
  readonly sweepOwners: readonly string[];
  readonly clock: Clock;
  readonly random: RandomSource;
  readonly logger: Logger;
  readonly metrics: Metrics;
  readonly cookie: SessionCookieConfig;

  // Native private fields: unreachable from plugins and from `auth.context` at runtime.
  readonly #deps: CoreDependencies<U, A>;
  readonly #manager: SessionManager<A>;
  /** Sessions `confirmLiveSession` read live, each good for one re-issue. */
  readonly #confirmed = new WeakSet<StoredSession<A>>();

  constructor(deps: CoreDependencies<U, A>) {
    this.#deps = deps;
    this.#manager = deps.sessions;
    this.users = deps.users;
    this.sessions = Object.freeze(narrowSessions(deps.sessions));
    this.tokens = deps.tokens;
    this.throttle = deps.throttle;
    this.hasher = deps.hasher;
    this.policy = deps.policy;
    this.hooks = deps.hooks;
    this.sweepOwners = deps.sweepOwners;
    this.clock = deps.clock;
    this.random = deps.random;
    this.logger = deps.logger;
    this.metrics = deps.metrics;
    this.cookie = deps.cookie;
  }

  sessionHandle(sessionId: string): string {
    return hmacSha256Base64url(this.#deps.handleKeys[0], sessionId);
  }

  /**
   * Whether `handle` names the session stored under `sessionId`, under the
   * current handle key or a previous secret's. Every key is tried.
   */
  matchesSessionHandle(sessionId: string, handle: string): boolean {
    const matches = this.#deps.handleKeys.map((key) =>
      secretsEqual(hmacSha256Base64url(key, sessionId), handle),
    );

    return matches.includes(true);
  }

  keyedHash(purpose: string, message: string): string {
    return hmacSha256Hex(deriveKey(this.#deps.pluginKeys[0], purpose), message);
  }

  parseSessionAttributes(
    value: unknown,
  ): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
    const schema = this.#deps.attributeSchema;

    if (!schema) return { ok: true, value };

    try {
      return { ok: true, value: schema.parse(value) };
    } catch {
      return { ok: false };
    }
  }

  keyedHashes(purpose: string, message: string): readonly [string, ...string[]] {
    const [current, ...previous] = this.#deps.pluginKeys;

    return [
      hmacSha256Hex(deriveKey(current, purpose), message),
      ...previous.map((key) => hmacSha256Hex(deriveKey(key, purpose), message)),
    ];
  }

  normalizeEmail(input: unknown): NormalizedEmail | null {
    const verdict = this.#deps.emails(input);

    return verdict.ok ? verdict.email : null;
  }

  parseEmail(input: unknown): AuthResult<NormalizedEmail> {
    const verdict = this.#deps.emails(input);

    if (verdict.ok) return ok(verdict.email);

    // The verdict names the public code; the audit reason is spelled apart
    // from every code, so a flow that answers another code (login answers
    // `invalid_credentials`) keeps a reason that `messageFor` cannot read.
    return fail(
      verdict.reason,
      verdict.reason === 'invalid_email' ? 'email_malformed' : 'email_non_ascii',
    );
  }

  admitsDomain(email: NormalizedEmail): boolean {
    return this.#deps.domains(email);
  }

  parseNewEmail(input: unknown): AuthResult<NormalizedEmail> {
    const parsed = this.parseEmail(input);

    if (!parsed.ok || this.admitsDomain(parsed.value)) return parsed;

    return fail('email_domain_not_allowed', 'email_domain_denied');
  }

  isAddressHeld(email: NormalizedEmail): Promise<boolean> {
    return this.#deps.addressHeld(email);
  }

  /** Whether the user store can hold a disabled state (`findDisabled` and the writes). */
  get disablingSupported(): boolean {
    return typeof this.users.findDisabled === 'function';
  }

  async isAccountDisabled(userId: string): Promise<boolean> {
    if (!this.users.findDisabled) return false;

    return (await this.users.findDisabled(userId)) !== null;
  }

  /** Whether the user store holds pending actions (`findPendingActions` and the writes). */
  get pendingActionsSupported(): boolean {
    return typeof this.users.findPendingActions === 'function';
  }

  async pendingActions(userId: string): Promise<readonly string[]> {
    if (!this.users.findPendingActions) return NO_ACTIONS;

    return pendingList(await this.users.findPendingActions(userId));
  }

  async refusePendingActions(userId: string, allowed?: string): Promise<AuthFailure | null> {
    return actionsRefusal(await this.pendingActions(userId), allowed);
  }

  /**
   * Why a session of `userId` may not act, and the account's pending
   * actions. `closed` is `disabled` for a closed account, `deleted` for a
   * user that is no longer live (deleted, a tombstone, soft-deleted), null
   * for an open one; the audit reasons are `DISABLED_REASON` and
   * `DELETED_REASON`, and it is read only with the disabled state in the user
   * store: the deletion flows need it, so without it no user was erased
   * through them. With it, one read per call (`findAccountState`, which also
   * holds the pending actions on a store that has them), or `findById` and
   * `findDisabled` side by side on a store without that method. A session can
   * outlive its user when a sign-in raced the erasure or the epoch row went
   * with the user row. `pendingActions` is empty on a store without them.
   */
  async accountStanding(userId: string): Promise<{
    readonly closed: 'disabled' | 'deleted' | null;
    readonly pendingActions: readonly string[];
  }> {
    const users = this.users;

    if (!users.findDisabled)
      return { closed: null, pendingActions: await this.pendingActions(userId) };

    if (users.findAccountState) {
      const state = await users.findAccountState(userId);

      if (state === null) return { closed: 'deleted', pendingActions: NO_ACTIONS };

      // A store that keeps the actions but does not put them in the state
      // (written before they existed) is read beside it.
      const pendingActions =
        state.pendingActions === undefined
          ? await this.pendingActions(userId)
          : pendingList(state.pendingActions);

      return { closed: state.disabled ? 'disabled' : null, pendingActions };
    }

    const [user, disabled, pendingActions] = await Promise.all([
      users.findById(userId),
      users.findDisabled(userId),
      this.pendingActions(userId),
    ]);

    return { closed: user === null ? 'deleted' : disabled ? 'disabled' : null, pendingActions };
  }

  /** Whether a sign-in of a disabled account, once every factor proved, answers `account_disabled`. */
  get revealDisabled(): boolean {
    return this.#deps.revealDisabled;
  }

  async findCredentialByEmail(email: NormalizedEmail): Promise<WithPasswordHash<U> | null> {
    const found = await this.users.findCredentialByEmail(email);

    if (!found) return null;

    if (found.email !== email) {
      // A row stored in a spelling the normaliser would not produce (written
      // outside the flows, or read through an insensitive collation) is not
      // this address: its owner cannot sign in by it until the row is fixed.
      // Logged with the user id only, never an address.
      this.logger.warn(
        'User store returned a row whose stored email is not the normalised address; treating it as not found',
        { userId: found.id },
      );

      return null;
    }

    return found;
  }

  requireFreshAuth(session: StoredSession<A>): AuthResult<void> {
    return this.clock.now() - session.authenticatedAt <= this.#deps.freshAuthAgeMs
      ? ok()
      : fail('fresh_auth_required', 'stale_authentication');
  }

  /** The live copy of the session (not idle, current epoch) if it is still the same user's; `session_expired` otherwise. */
  async requireLiveSession(session: StoredSession<A>): Promise<AuthResult<StoredSession<A>>> {
    const live = await this.#manager.findActive(session.id);

    return live && live.userId === session.userId
      ? ok(live)
      : fail('session_expired', 'session_not_active');
  }

  async requireFreshLiveSession(session: StoredSession<A>): Promise<AuthResult<StoredSession<A>>> {
    const live = await this.requireLiveSession(session);

    if (!live.ok) return live;

    const fresh = this.requireFreshAuth(live.value);

    return fresh.ok ? live : fresh;
  }

  async requireActingSession(
    session: StoredSession<A>,
    options?: { readonly fresh?: boolean },
  ): Promise<AuthResult<StoredSession<A>>> {
    // A value that is no session object (a plain JavaScript caller's) names no live session.
    const given: unknown = session;

    if (
      typeof given !== 'object' ||
      given === null ||
      typeof (given as { id?: unknown }).id !== 'string'
    )
      return fail('session_expired', 'session_not_active');

    const live = await this.requireLiveSession(session);

    if (!live.ok) return live;

    const { closed, pendingActions } = await this.accountStanding(live.value.userId);

    if (closed !== null)
      return fail('session_expired', closed === 'deleted' ? DELETED_REASON : DISABLED_REASON);

    // A session whose account owes an action acts for nothing here: the
    // flows an action needs (a password change, an address verification)
    // check it themselves.
    const owed = actionsRefusal(pendingActions, undefined);

    if (owed) return owed;

    if (options?.fresh !== true) return live;

    const fresh = this.requireFreshAuth(live.value);

    return fresh.ok ? live : fresh;
  }

  /** The audit sink's `forUser`, or null when there is no sink or it cannot read rows back. */
  get auditReader(): ((query: AuditQuery) => Promise<AuditPage>) | null {
    const sink = this.#deps.audit;

    if (typeof sink?.forUser !== 'function') return null;

    return sink.forUser.bind(sink);
  }

  async emit(event: AuthEvent, meta: RequestMeta | undefined): Promise<void> {
    const tags: Record<string, string> = event.reason
      ? { type: event.type, reason: event.reason }
      : { type: event.type };

    this.metrics.count('auth_event', tags);

    if (!this.#deps.audit) return;

    try {
      await this.#deps.audit.emit(event, meta);
    } catch (error) {
      this.logger.error('Audit sink failed', { type: event.type, error: describeError(error) });
    }
  }

  mail(
    event: DistributiveOmit<AuthMailEvent, 'dedupeKey'>,
    options?: { readonly uncapped?: boolean },
  ): void {
    // Everything inside the task, the dedupe key included, so nothing here can
    // throw into the flow. `send` itself is still called before `mail`
    // returns: its synchronous part runs on the response path.
    this.background(
      `mail ${event.type}`,
      () => this.deliver(event),
      'userId' in event ? { userId: event.userId } : undefined,
      options,
    );
  }

  async storeAndMail(
    label: string,
    store: () => Promise<DistributiveOmit<AuthMailEvent, 'dedupeKey'> | null>,
    details?: Readonly<Record<string, string>>,
  ): Promise<StoreAndMailOutcome> {
    // `sent` is wrapped, so waiting for the store does not wait for the mail.
    const task: { stored?: Promise<{ readonly sent: Promise<void> | null }> } = {};

    this.background(
      label,
      async () => {
        task.stored = (async () => {
          const mail = await store();

          return { sent: mail && this.deliver(mail) };
        })();

        // An error of `store` is the caller's to handle, so it is not logged
        // here as a failed task too.
        const stored = await task.stored.catch(() => null);

        await stored?.sent;
      },
      details,
    );

    // A task starts before `background` returns, unless the cap dropped it.
    if (!task.stored) return 'dropped';

    return (await task.stored).sent ? 'handed-over' : 'nothing-to-mail';
  }

  /**
   * Whether support ended this re-issue's source session (the ended mark).
   * A failed read is tried once more; a counter store that still cannot be
   * read answers false, logged with the session's handle: the admin revoke writes the mark before its delete, so
   * while the store is down no admin revoke completes, and failing closed
   * would end the user's sessions with no new one (a re-issue that ends its
   * source first). Only a mark written just before the outage, read by a
   * re-issue during it, is missed.
   */
  async #sourceEnded(sessionId: string): Promise<boolean> {
    try {
      return await this.throttle.isSessionEnded(sessionId);
    } catch {
      // One blip of the store must not let a revoked session's replacement through.
    }

    try {
      return await this.throttle.isSessionEnded(sessionId);
    } catch {
      this.logger.warn('Ended-session mark unreadable; the re-issue went ahead', {
        sessionHandle: this.sessionHandle(sessionId),
      });

      return false;
    }
  }

  /**
   * Sends a mail and waits for the send, for work that already runs off the
   * response path (a background task, a queue job): the send then belongs to
   * that task, its slot under `maxPending`, its timeout and `flush`, instead
   * of starting a task of its own. Logs a failure, never throws.
   */
  async deliver(event: DistributiveOmit<AuthMailEvent, 'dedupeKey'>): Promise<void> {
    await this.handOver(event);
  }

  /**
   * `deliver`, answering whether `mailer.send` resolved: true once the mailer
   * took the mail, false when it threw or rejected. A failure is logged with
   * the mail's type, its user and the error's class only: a mailer's error
   * can quote the mail, and the mail can carry a link or a code.
   */
  async handOver(event: DistributiveOmit<AuthMailEvent, 'dedupeKey'>): Promise<boolean> {
    try {
      await this.#deps.mailer.send({ ...event, dedupeKey: generateToken(this.random) });

      return true;
    } catch (error) {
      this.logger.error('Mailer failed', {
        type: event.type,
        ...('userId' in event ? { userId: event.userId } : {}),
        error: errorClassName(error),
      });

      return false;
    }
  }

  async rateLimit(
    door: Door,
    key: string,
    meta: RequestMeta | undefined,
  ): Promise<AuthFailure | null> {
    return (await this.reserveRateLimit(door, key, meta)).refusal;
  }

  /**
   * One hit on a door's window, as `rateLimit`, with a `refund` that hands
   * the hit back: for a door that counts only failures, which takes the hit
   * before the check (so a parallel burst cannot overrun the limit) and
   * refunds it when the check passes. A refund that reads a later window
   * hands nothing back, but one caught as the counted window ends (and
   * another request opens the next) can hand back one slot of the new
   * budget. It never throws: a store that cannot take it back leaves the hit
   * counted (it only over-counts) and is logged.
   */
  async reserveRateLimit(
    door: Door,
    key: string,
    meta: RequestMeta | undefined,
  ): Promise<{ readonly refusal: AuthFailure | null; readonly refund: () => Promise<void> }> {
    const scope = `${door}:${key}`;
    const rule = this.#deps.doors.for(door, key);
    const hit = await this.throttle.windowHit(scope, rule);

    const refund = async (): Promise<void> => {
      try {
        await this.throttle.refund(scope, rule, hit.resetAt);
      } catch (error) {
        this.logger.error('Rate limit refund failed; the attempt stays counted', {
          door,
          error: describeError(error),
        });
      }
    };

    return { refusal: await this.refusal(door, rule.mode, hit, scope, meta), refund };
  }

  /**
   * The answer to a hit: none while the window has room or the door only
   * logs, a `rate_limited` failure otherwise. A full window writes one audit
   * row (`rate_limit.logged` in log mode, else `rate_limit.exceeded`) per
   * window, even when a refund lets the count cross the limit again, except
   * in the window's final second (the marker lapses 1 s early), where a
   * refund followed by a re-cross can write one more row. A marker the store
   * cannot write is logged and the row written anyway: it
   * never blocks a request in log mode, and an enforced door still refuses.
   */
  private async refusal(
    door: Door,
    mode: 'enforce' | 'log',
    hit: WindowHit,
    scope: string,
    meta: RequestMeta | undefined,
  ): Promise<AuthFailure | null> {
    if (hit.allowed) return null;

    if (hit.firstRefusal && (await this.firstNotice(door, scope, hit.resetAt))) {
      const type = mode === 'log' ? 'rate_limit.logged' : 'rate_limit.exceeded';

      await this.emit({ type, reason: door }, meta);
    }

    // A door in log mode lets the request through: the row says it would
    // have refused, so the limit can be measured before it bites.
    if (mode === 'log') return null;

    return fail('rate_limited', `rate_limited:${door}`, {
      retryAfterSeconds: hit.retryAfterSeconds,
    });
  }

  /** Whether this crossing writes the window's row: true too when the marker cannot be written. */
  private async firstNotice(door: Door, scope: string, resetAt: number): Promise<boolean> {
    try {
      return await this.throttle.noticeOnce(scope, resetAt);
    } catch (error) {
      this.logger.error('Rate limit notice marker failed; the row is written anyway', {
        door,
        error: describeError(error),
      });

      return true;
    }
  }

  async checkCaptcha(
    door: CaptchaDoor,
    token: string | undefined,
    meta: RequestMeta,
  ): Promise<AuthFailure | null> {
    if (!this.#deps.captcha) return null;

    const verdict = await this.#deps.captcha.verify(token, { ip: meta.ip, door });

    this.metrics.count('auth_captcha', { door, verdict });

    if (verdict === 'pass') return null;

    return verdict === 'unavailable'
      ? fail('captcha_unavailable', 'captcha_unreachable')
      : fail('captcha_failed', 'captcha_rejected');
  }

  async verifyPassword(
    passwordHash: string | null | undefined,
    password: string,
    admission?: VerifyAdmission,
  ): Promise<boolean> {
    return verifyPasswordHash(this.hasher, this.policy, passwordHash, password, admission);
  }

  /**
   * A place for `verifyPassword` on these values under the hasher's bound on
   * verifies at once (`PasswordHasher.admit`): null when there is none,
   * undefined when the check is not bounded. Login takes it before it counts
   * the attempt. `trusted`: the sign-in presents a valid trusted-device
   * cookie for the account.
   */
  admitPasswordVerify(
    passwordHash: string | null | undefined,
    password: string,
    trusted = false,
  ): VerifyAdmission | null | undefined {
    return admitPasswordVerify(this.hasher, this.policy, passwordHash, password, trusted);
  }

  async hashNewPassword(
    password: string,
    meta: RequestMeta | undefined,
  ): Promise<AuthResult<string>> {
    const checked = await this.checkNewPassword(password, meta);

    return checked.ok ? ok(await this.hasher.hash(checked.value)) : checked;
  }

  /**
   * The policy and breach checks of `hashNewPassword`, without the hash:
   * returns the normalized password to pass to `hashCheckedPassword`. For a
   * flow whose hooks run between the two, so a refused password spends
   * nothing a hook asked for and a hook's refusal costs no hash.
   */
  async checkNewPassword(
    password: string,
    meta: RequestMeta | undefined,
  ): Promise<AuthResult<string>> {
    const verdict = checkPasswordPolicy(password, this.policy);

    if (verdict === 'too_short') return fail('weak_password', 'password_too_short');
    if (verdict === 'too_long') return fail('password_too_long', 'password_over_max_length');

    const normalized = normalizePassword(password);

    const breach = await this.#breachVerdict(normalized, meta);

    if (breach === 'breached') return fail('breached_password', 'password_breached');

    return ok(normalized);
  }

  /** Whether a correct password at login is checked against the breach list (`password.breachCheckAtLogin`). */
  get breachCheckAtLogin(): boolean {
    return this.#deps.breachCheckAtLogin;
  }

  /** Whether a breached password at login requires `change-password` (`password.requireChangeOnBreach`). */
  get requireChangeOnBreach(): boolean {
    return this.#deps.requireChangeOnBreach;
  }

  /**
   * The breach check of a password that just proved correct at login, for
   * work off the response path: counted under `auth_login_breach_check`, and
   * an `unavailable` answer logged and audited with the user id (the sign-in
   * already went ahead). The caller checks `breachCheckAtLogin` first.
   * Undefined with no checker. Nothing it writes holds the password, its
   * hash or its hash prefix.
   */
  async breachVerdictAtLogin(
    password: string,
    userId: string,
    meta: RequestMeta,
  ): Promise<BreachVerdict | undefined> {
    return this.#breachVerdict(normalizePassword(password), meta, { userId });
  }

  /**
   * The configured breach check, counted, and failing open: an `unavailable`
   * answer, or a checker that throws, is logged and audited as
   * `password.breach_check_unavailable`.
   * `login` names the account a login check runs for. Undefined with no check
   * configured.
   */
  async #breachVerdict(
    normalized: string,
    meta: RequestMeta | undefined,
    login?: { readonly userId: string },
  ): Promise<BreachVerdict | undefined> {
    const check = this.#deps.breachCheck;

    if (!check) return undefined;

    let verdict: BreachVerdict;
    // The class of what a throwing checker threw, never its message: an app's
    // own checker may put the password or its hash prefix in one.
    let thrown: string | undefined;

    try {
      // Only the check at login, off the response path, may answer from the
      // checker's cache: a cached answer on a response path would be faster.
      verdict = await check(normalized, { cached: login !== undefined });
    } catch (error) {
      verdict = 'unavailable';
      thrown = error instanceof Error ? error.name : typeof error;
    }

    this.metrics.count(login ? 'auth_login_breach_check' : 'auth_breach_check', { verdict });

    if (verdict !== 'unavailable') return verdict;

    const cause = thrown === undefined ? {} : { error: thrown };

    if (login) {
      this.logger.warn('Breached-password check unavailable at login; the sign-in went ahead', {
        userId: login.userId,
        ...cause,
      });
    } else if (thrown === undefined) {
      this.logger.warn('Breached-password check unavailable; accepting the password unchecked');
    } else {
      this.logger.warn(
        'Breached-password check unavailable; accepting the password unchecked',
        cause,
      );
    }

    const type = 'password.breach_check_unavailable';

    await this.emit(
      login
        ? { type, userId: login.userId, data: { accepted: true, at: 'login' } }
        : { type, data: { accepted: true } },
      meta,
    );

    return verdict;
  }

  /** Hashes a password `checkNewPassword` accepted (and normalized). */
  async hashCheckedPassword(normalized: string): Promise<string> {
    return this.hasher.hash(normalized);
  }

  /**
   * Re-reads `session` from the store and returns the stored copy if it is
   * live (unexpired, not idle, current epoch) and still the same user's; null
   * otherwise. A re-issue flow calls this BEFORE it revokes anything and
   * passes the returned object as `inherit`: only such an object, once, opens
   * the re-issue vias of `issueSession`.
   */
  async confirmLiveSession(session: StoredSession<A>): Promise<StoredSession<A> | null> {
    const live = await this.#manager.findActive(session.id);

    if (!live || live.userId !== session.userId) return null;

    this.#confirmed.add(live);

    return live;
  }

  /** Whether `inherit` came from `confirmLiveSession` for this user; spends it either way. */
  #takeConfirmed(inherit: StoredSession<A> | undefined, userId: string): boolean {
    if (!inherit || !this.#confirmed.delete(inherit)) return false;

    return inherit.userId === userId;
  }

  /**
   * The live session an issue replaces, or null when it names none. A
   * re-issue via of the core needs the object `confirmLiveSession` returned;
   * an app's own via with an `inherit` needs that object or a session the
   * store still holds live for this user. The sign-in vias name none (the
   * plugin's enrollment passes a session it has just revoked, for its shape).
   * `read`: it was read from the store here, not confirmed by the flow.
   */
  async #reissueOf(
    user: U,
    options: IssueOptions<A>,
  ): Promise<AuthResult<{ readonly session: StoredSession<A>; readonly read: boolean } | null>> {
    const { via, inherit } = options;

    if (SIGN_IN_VIAS.has(via) || (!REISSUE_VIAS.has(via) && inherit === undefined)) return ok(null);

    if (inherit && this.#takeConfirmed(inherit, user.id))
      return ok({ session: inherit, read: false });

    if (!REISSUE_VIAS.has(via) && inherit) {
      const live = await this.#manager.findActive(inherit.id);

      if (live?.userId === user.id) return ok({ session: live, read: true });
    }

    await this.#loginFailure(user, `reissue_without_session:${via}`, options);

    return fail('session_expired', `reissue_without_session:${via}`);
  }

  /** The attributes of an issue, once every `beforeSessionCreate` hook let it through. */
  async #admit(
    user: U,
    options: IssueOptions<A>,
    stage: { readonly reissueOf?: StoredSession<A>; readonly beforeChallenge?: true },
  ): Promise<AuthResult<A>> {
    // A disabled account gets no session on any path. An issue reads the
    // state again after the hooks, behind the epoch. One exception to "runs
    // no hook": with `accounts.revealDisabled` the check before a password
    // login's challenge is left to the issue that ends it, so the answer
    // names the state only after every factor proved correct, and the
    // password alone gets what an enabled account gets: `sessionAttributes`
    // and `beforeSessionCreate` (with `beforeChallenge`) run here, and a
    // refusal of theirs is the answer. An account with a confirmed factor
    // then gets its challenge, and the login credits the throttle, rehashes
    // and runs the breach check as it makes it. One without gets no
    // enrollment challenge (the two-factor plugin skips it), so the issue
    // answers at the password, before any of those three.
    const beforeFactors =
      stage.beforeChallenge === true && this.revealDisabled && options.via === 'password';

    if (!beforeFactors && (await this.isAccountDisabled(user.id))) {
      await this.#loginFailure(user, DISABLED_REASON, options);

      return this.#disabledRefusal(options);
    }

    // One object per run of the hooks, so a hook can tie what it computed in
    // `sessionAttributes` to this issue alone.
    const issue = {};

    const attributes = await resolveSessionAttributes(
      { hooks: this.hooks, schema: this.#deps.attributeSchema, logger: this.logger },
      user,
      options,
      issue,
    );

    // A session no view can be made of would be refused on every validation:
    // it is refused here instead, so it is never minted.
    const resolved = attributes.ok ? this.#viewable(attributes) : attributes;

    // After a correct password, the app's broken schema must not answer
    // differently from a wrong password: the operator has the log line.
    if (!resolved.ok && options.via === 'password') {
      await this.#loginFailure(user, resolved.reason, options);

      return fail('invalid_credentials', resolved.reason);
    }

    if (!resolved.ok) {
      if (resolved !== attributes) await this.#loginFailure(user, resolved.reason, options);

      return resolved;
    }

    const reissueOf = this.#reissueView(user, stage.reissueOf);

    if (!reissueOf.ok) {
      await this.#loginFailure(user, reissueOf.reason, options);

      return reissueOf;
    }

    // Every hook sees one frozen context, with frozen copies of the
    // attributes and the replaced session (`user` and `meta` are frozen
    // views already, see `#readOnly`): a hook can neither swap `issue` nor
    // write a value after another hook checked it, and the session is minted
    // from `resolved`, which no hook was handed.
    const refusal = await firstRefusal(
      this.hooks.beforeSessionCreate,
      Object.freeze({
        user,
        via: options.via,
        attributes: frozenCopy(resolved.value),
        meta: options.meta,
        issue,
        ...(reissueOf.value ? { reissueOf: reissueOf.value } : {}),
        ...(stage.beforeChallenge ? { beforeChallenge: true as const } : {}),
      }),
    );

    if (!refusal) return resolved;

    await this.#loginFailure(user, refusal.reason, options);

    return fail(refusal.code, refusal.reason);
  }

  /**
   * The answer to an issue for a disabled account: `session_expired` for a
   * re-issue (the session it replaces is gone), `account_disabled` for a
   * sign-in with `accounts.revealDisabled` (every factor proved by now), and
   * `invalid_credentials` otherwise, the answer of a wrong password.
   */
  #disabledRefusal(options: IssueOptions<A>): AuthFailure {
    if (REISSUE_VIAS.has(options.via) || options.inherit !== undefined)
      return fail('session_expired', DISABLED_REASON);

    if (this.revealDisabled && SIGN_IN_VIAS.has(options.via))
      return fail('account_disabled', DISABLED_REASON);

    return fail('invalid_credentials', DISABLED_REASON);
  }

  /**
   * The attributes, when a session holding them can be handed to the hooks
   * that read it later (`onSessionValidate`, `sessionStanding`): the same
   * check validation runs, so a session too deep for a view is never minted.
   */
  #viewable(attributes: AuthResult<A> & { ok: true }): AuthResult<A> {
    const view = this.readOnlySession(
      { attributes: attributes.value } as StoredSession<A>,
      'issue',
    );

    return view.ok ? attributes : view;
  }

  /**
   * A frozen copy of the session a re-issue replaces, for the hooks. A
   * session a custom store handed over that cannot be copied (a function in
   * it, say) is refused, not thrown.
   */
  #reissueView(
    user: U,
    session: StoredSession<A> | undefined,
  ): AuthResult<StoredSession<A> | undefined> {
    if (!session) return ok(undefined);

    try {
      return ok(frozenCopy(session));
    } catch (error) {
      this.logger.error('The session a re-issue replaces could not be copied for the hooks', {
        userId: user.id,
        error: describeError(error),
      });

      return fail('forbidden', 'reissued_session_not_cloneable');
    }
  }

  /**
   * What every hook of an issue and the mint read: a frozen view of the user
   * (`frozenUser`: its id and email read once and pinned) and of the request
   * meta, so a hook cannot change the user id, the email or the meta that a
   * later hook checks, the lockout key is read from, or the session is
   * minted for, and a write to the caller's objects during the issue does
   * not reach it either. A user `readOnlyUser` refuses is refused, with a
   * `login.failure` row.
   */
  async #readOnly(
    user: U,
    options: IssueOptions<A>,
  ): Promise<AuthResult<{ user: U; options: IssueOptions<A> }>> {
    const view = this.readOnlyUser(user, `issue:${options.via}`);

    if (!view.ok) {
      await this.emit(
        { type: 'login.failure', reason: view.reason, data: { via: options.via } },
        options.meta,
      );

      return view;
    }

    return ok({
      user: view.value,
      options: { ...options, meta: Object.freeze({ ...options.meta }) },
    });
  }

  /**
   * A frozen view of `user` for hooks (`frozenUser`): its id and email read
   * once and pinned, so no hook can steer a later hook's check or a write
   * after the hooks at another account. A flow that hands a user to hooks
   * reads it from here and uses the view for everything after. A user whose
   * id is not a string, or nested too deep, is refused and logged with
   * `context`.
   */
  readOnlyUser(user: U, context: string): AuthResult<U> {
    const view = frozenUser(user);

    if (!view.ok)
      this.logger.error('A user handed to the hooks could not be frozen; refused', {
        context,
        reason: view.reason,
      });

    return view;
  }

  /**
   * A frozen view of `session` for hooks (`frozenView`), so no hook can change
   * what a later hook reads (its id, its user) or what the flow uses after
   * them. A session nested too deep is refused and logged with `context`.
   */
  readOnlySession(session: StoredSession<A>, context: string): AuthResult<StoredSession<A>> {
    // A session is written as JSON: shared plain data counts at its deepest path.
    const view = tryFrozenView(session, {}, 'json');

    if (view.ok) return view;

    const reason = `session_${view.reason}`;

    this.logger.error('A session handed to the hooks could not be frozen; refused', {
      context,
      reason,
    });

    return fail('forbidden', reason);
  }

  /**
   * After a correct password, before any challenge hook runs: the
   * `beforeSessionCreate` hooks for the password sign-in, with
   * `beforeChallenge: true`, so an account a hook refuses never learns that
   * its password was right and no challenge is written for it. Null when
   * every hook lets it through.
   */
  async refuseBeforeChallenge(user: U, options: IssueOptions<A>): Promise<AuthFailure | null> {
    const view = await this.#readOnly(user, options);

    if (!view.ok) return view;

    const admitted = await this.#admit(view.value.user, view.value.options, {
      beforeChallenge: true,
    });

    return admitted.ok ? null : admitted;
  }

  issueSession(user: U, options: IssueOptions<A>): Promise<AuthResult<IssuedSession<A>>> {
    return this.#issue(user, options, undefined);
  }

  /**
   * The password login's issue: `credit` (the throttle's success, a rehash)
   * runs once every hook let the session through, before it is minted. A
   * failure says whether it ran, so a refusal before it can be counted as a
   * wrong password.
   */
  async issueAfterPassword(
    user: U,
    options: IssueOptions<A>,
    credit: () => Promise<void>,
  ): Promise<
    | { readonly ok: true; readonly value: IssuedSession<A> }
    | (AuthFailure & { readonly credited: boolean })
  > {
    let credited = false;

    const issued = await this.#issue(user, options, async () => {
      credited = true;
      await credit();
    });

    return issued.ok ? issued : { ...issued, credited };
  }

  async #issue(
    caller: U,
    callerOptions: IssueOptions<A>,
    onAdmitted: (() => Promise<void>) | undefined,
  ): Promise<AuthResult<IssuedSession<A>>> {
    // From here on, the user and the meta are read-only views: the hooks see
    // them, and the session is minted for the same user id they checked.
    const view = await this.#readOnly(caller, callerOptions);

    if (!view.ok) return view;

    const user = view.value.user;
    let options = view.value.options;

    // A re-issue names the session it replaces, read live from the store for
    // this user: hooks (a second factor's enforcement, say) let re-issues
    // through on the strength of that, so a call that only claims the label,
    // or hands over a revoked, expired or another user's session, is refused.
    const replaced = await this.#reissueOf(user, options);

    if (!replaced.ok) return replaced;

    const reissueOf = replaced.value?.session;

    // What carries over comes from the store's copy, not the caller's object.
    // One read here, not confirmed before the flow ended anything, also fences
    // the new session at its epoch: a revoke-all or a reset that lands before
    // the mint ends it too.
    if (reissueOf)
      options = {
        ...options,
        inherit: reissueOf,
        ...(replaced.value?.read && options.epoch === undefined ? { epoch: reissueOf.epoch } : {}),
      };

    const admitted = await this.#admit(user, options, reissueOf ? { reissueOf } : {});

    if (!admitted.ok) return admitted;

    const attributes = admitted.value;

    // The disabled state once more, after the hooks, with the epoch read
    // before it: a disable that lands after this read moves the epoch, and
    // the mint is fenced. A revocation a hook made is behind the read, as it
    // was behind the mint's own read.
    if (this.disablingSupported) {
      if (options.epoch === undefined)
        options = { ...options, epoch: await this.#manager.readEpoch(user.id) };

      if (await this.isAccountDisabled(user.id)) {
        await this.#loginFailure(user, DISABLED_REASON, options);

        return this.#disabledRefusal(options);
      }
    }

    if (onAdmitted) await onAdmitted();

    // Every factor is proved and nothing refused: a completed sign-in. Before
    // the mint, so a store that fails here leaves no session behind.
    if (SIGN_IN_VIAS.has(options.via) && options.inherit === undefined)
      await this.#signInCompleted(user);

    const rememberMe = options.rememberMe ?? options.inherit?.rememberMe ?? false;

    const persistentCookie =
      options.persistentCookie ?? options.inherit?.persistentCookie ?? rememberMe;

    const minted = await this.#startSession({
      userId: user.id,
      attributes,
      rememberMe,
      persistentCookie,
      authenticatedAt: options.authenticatedAt ?? this.clock.now(),
      meta: options.meta,
      ...(options.epoch === undefined ? {} : { epoch: options.epoch }),
    });

    if (!minted.ok) {
      // Sessions a capping store evicted before the fence refused this login
      // are gone all the same, so the hooks still hear of them, with reason
      // `evicted`: the revoke-all that moved the epoch never saw them, so its
      // own report does not list them.
      if (minted.evicted.length > 0) await this.notifyRevoked(user.id, minted.evicted, 'evicted');

      await this.#loginFailure(user, minted.reason, options);

      return fail('session_expired', minted.reason);
    }

    // A re-issue whose source session support ended by handle while this
    // issue was under way (`auth.admin.sessions.revoke` marks it before the
    // delete): the new session would outlive that revocation, so it is
    // deleted again and refused. Read after the mint, so a mark written
    // before the mint finished is seen.
    if (options.inherit && (await this.#sourceEnded(options.inherit.id))) {
      await this.#manager.revoke(user.id, [minted.session.id]);

      if (minted.evicted.length > 0) await this.notifyRevoked(user.id, minted.evicted, 'evicted');

      await this.#loginFailure(user, REISSUE_SOURCE_ENDED, options);

      return fail('session_expired', REISSUE_SOURCE_ENDED);
    }

    // A grant: its audit row is written before the session is handed out.
    await this.emit(
      { type: 'session.created', userId: user.id, data: { via: options.via, rememberMe } },
      options.meta,
    );

    // `emit` logs a failing audit sink and `notifyRevoked` logs a failing hook,
    // so neither stops the evictions reaching the hooks or fails the sign-in.
    // The hooks are awaited here, on the sign-in path.
    if (minted.evicted.length > 0) await this.notifyRevoked(user.id, minted.evicted, 'evicted');

    const cookie = createSessionCookie(this.cookie, minted.token, {
      expiresAt: minted.session.expiresAt,
      persistent: persistentCookie,
      now: this.clock.now(),
      origin: options.meta.origin,
    });

    // Only here, after every factor: the device token for the lockout bypass,
    // bound to the user and the epoch the session was stamped with.
    const device = this.#deviceCookie(user.id, minted.session.epoch, options.meta.origin);

    return ok({
      token: minted.token,
      session: minted.session,
      cookie,
      deviceCookie: device,
      evicted: minted.evicted,
      evictedHandles: minted.evicted.map((id) => this.sessionHandle(id)),
      // After the mint: the client routes by it, and validation reads the
      // store again on every request whatever this said.
      pendingActions: await this.pendingActions(user.id),
    });
  }

  /**
   * The count toward the permanent tier starts over and, with
   * `countSuccesses` false, the password's account-wide slot comes back.
   * Nothing is read while the tier is off and successes count.
   */
  async #signInCompleted(user: U): Promise<void> {
    if (!this.throttle.permanentTier && this.throttle.countSuccesses) return;

    const email = this.normalizeEmail(user.email);

    if (email) await this.throttle.signInCompleted(accountKey(email));
  }

  /**
   * The lockout key of a target and, when it names an account, that account.
   * Null when a user id names no account or the address is refused by the
   * email policy.
   */
  async resolveLockTarget(target: LockTarget): Promise<{ account: string; owner?: U } | null> {
    if ('userId' in target) {
      const user = await this.users.findById(target.userId);
      const email = user ? this.normalizeEmail(user.email) : null;

      return user && email ? { account: accountKey(email), owner: user } : null;
    }

    const email = this.normalizeEmail(target.email);

    if (!email) return null;

    const user = await this.findCredentialByEmail(email);

    return user ? { account: accountKey(email), owner: user } : { account: accountKey(email) };
  }

  async recordFailedProof(
    input: LockTarget & { readonly meta: RequestMeta },
  ): Promise<{ newLock?: NewLock }> {
    const target = await this.resolveLockTarget(input);

    if (!target) return {};

    const { newLock } = await this.throttle.recordFailure(target.account, target.owner?.id);

    if (!newLock) return {};
    if (target.owner) await this.#deps.announceLock(target.owner, newLock, input.meta);

    return { newLock };
  }

  async escalateLock(input: {
    readonly userId: string;
    readonly meta: RequestMeta;
  }): Promise<{ newLock?: NewLock }> {
    if (!this.throttle.permanentTier) return {};

    const target = await this.resolveLockTarget({ userId: input.userId });

    if (!target?.owner) return {};

    const { newLock } = await this.throttle.escalate(target.account, target.owner.id);

    if (!newLock) return {};

    await this.#deps.announceLock(target.owner, newLock, input.meta);

    return { newLock };
  }

  /** The audit row for a sign-in that got this far and was still refused. */
  async #loginFailure(user: U, reason: string, options: IssueOptions<A>): Promise<void> {
    await this.emit(
      { type: 'login.failure', userId: user.id, reason, data: { via: options.via } },
      options.meta,
    );
  }

  /** A trusted-device cookie for a session just issued at `epoch`. */
  #deviceCookie(userId: string, epoch: number, origin: string | undefined): CookieSpec {
    const issuedAt = this.clock.now();

    const token = createDeviceToken(
      this.#deps.deviceKeys[0],
      { userId, epoch, issuedAt },
      this.random,
    );

    const maxAgeSeconds = Math.floor(this.throttle.deviceMaxAgeMs / 1000);

    return deviceCookie(this.cookie, token, maxAgeSeconds, origin);
  }

  /** The only call that mints a session. Private: every caller goes through `issueSession`. */
  #startSession(input: MintInput<A>): Promise<MintResult<A>> {
    return this.#manager.mint(input);
  }

  /**
   * Runs a task off the response path; failures are logged, never thrown.
   * `details` (ids, never user input) go into the log lines about the task.
   * Mail inside the task goes through `deliver`, not `mail`.
   */
  background(
    label: string,
    task: () => Promise<void>,
    details?: Readonly<Record<string, string>>,
    options?: { readonly uncapped?: boolean },
  ): void {
    this.#deps.background.run(label, task, details, options);
  }

  /**
   * Writes an audit event off the response path, as a task `maxPending` never
   * drops: under a cap, mail can be dropped, the audit trail cannot.
   */
  auditInBackground(event: AuthEvent, meta: RequestMeta | undefined): void {
    this.background(
      `audit ${event.type}`,
      () => this.emit(event, meta),
      event.userId === undefined ? undefined : { userId: event.userId },
      { uncapped: true },
    );
  }

  /**
   * The device id when `token` is a valid, unexpired device token for this
   * user at this epoch, under the current device key or a previous secret's.
   * Every key is tried; the next sign-in writes a new cookie under the current one.
   */
  verifyDevice(userId: string, epoch: number, token: string | null | undefined): string | null {
    const check = { userId, epoch, now: this.clock.now(), maxAgeMs: this.throttle.deviceMaxAgeMs };
    const ids = this.#deps.deviceKeys.map((key) => verifyDeviceToken(key, token, check));

    return ids.find((id) => id !== null) ?? null;
  }

  async revokeAllSessions(
    userId: string,
    reason: RevocationReason,
    options: { scope?: string } = {},
  ): Promise<void> {
    const securing = isSecuringReason(reason) ? reason : null;
    const before = securing === null ? null : await this.#secureAccount(userId, securing);
    const ids = await this.sessions.revokeAll(userId);

    await this.emit({ type: 'sessions.revoked', userId, reason }, undefined);
    await this.notifyRevoked(userId, ids, reason, options);

    if (securing === null) return;

    const after = await this.#secureAccount(userId, securing);
    const failure = before ?? after;

    if (failure !== null) throw failure.error;
  }

  /**
   * The `secureAccount` hooks, every one of them even after one fails. The
   * first failure, for the revocation to throw once the sessions are revoked;
   * null when every hook succeeded.
   */
  async #secureAccount(
    userId: string,
    reason: SecuringReason,
  ): Promise<{ readonly error: unknown } | null> {
    let failure: { readonly error: unknown } | null = null;

    for (const hook of this.hooks.secureAccount) {
      try {
        await hook({ userId, reason });
      } catch (error) {
        this.logger.error('A secureAccount hook failed; the flow fails once sessions are revoked', {
          userId,
          reason,
          error: describeError(error),
        });

        failure ??= { error };
      }
    }

    return failure;
  }

  async notifyRevoked(
    userId: string,
    sessionIds: readonly string[],
    reason: RevocationReason,
    options: { scope?: string } = {},
  ): Promise<void> {
    const sessionHandles = sessionIds.map((id) => this.sessionHandle(id));

    const context =
      options.scope === undefined
        ? { userId, sessionIds, sessionHandles, reason }
        : { userId, sessionIds, sessionHandles, reason, scope: options.scope };

    for (const hook of this.hooks.onSessionsRevoked) {
      try {
        await hook(context);
      } catch (error) {
        this.logger.error('onSessionsRevoked hook failed', {
          userId,
          reason,
          error: describeError(error),
        });
      }
    }
  }
}
