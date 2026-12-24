/**
 * Deleting an account across every store the library owns:
 * `auth.accounts.delete` (support and the app's erasure jobs),
 * `requestDeletion` (the user, from a fresh session with a second-factor
 * proof), `cancelDeletion` and `inspectDeletionCancel` (the cancel link of a
 * grace period) and `auth.jobs.processAccountDeletion` (the job that finishes
 * a deletion after its grace period).
 *
 * An erasure runs these steps, each after the one before:
 *
 * 0. the plan: the `beforeAccountDeletion` hooks name the scopes the
 *    erasure would leave without an admin, given the app's `scopes`
 *    decisions; any scope refuses the deletion (`last_admin`) before
 *    anything is written;
 * 1. `state`: the disabled state, taken over with the erasure's own reason
 *    `deletion` by a compare-and-set on the reason read just before (the
 *    reason it replaces goes in the `account.deletion_started` row), so from
 *    here every flow refuses the account, a sign-in that read it before is
 *    ended at mint by the epoch fence, and neither the cancel link nor
 *    `accounts.enable` can open it again: only finishing the erasure ends
 *    that state;
 * 2. `sessions`: every session, through the epoch (reason
 *    `account-deleted`), and with it the device cookies of the lockout
 *    bypass and the trusted devices;
 * 3. `tokens`: every link, code and marker filed under the account, of
 *    every purpose (reset, verification, email change and revert, the hold
 *    on an old address, API key grants, a cancel link);
 * 4. `hooks`: the `onAccountDeleted` hooks, where each plugin deletes what
 *    it keeps (provider accounts, API keys, the second factor and its
 *    recovery codes and trusted devices, memberships, invitations sent and
 *    received);
 * 5. `user`: the user row, deleted (or kept as a tombstone with
 *    `accounts.deletion.tombstone`).
 *
 * Steps 2 to 4 each run even after one fails; when any failed, the call
 * throws `AccountStepError` and step 5 does not run, so the user row is
 * always the last thing to go and a crash never leaves a deleted user with
 * a live session. A repeat runs every step again and finishes. Once the row
 * is gone, a repeat answers `missing`.
 *
 * The revocation epoch is moved, never deleted: a deleted epoch reads as 0,
 * and a sign-in that read 0 before the erasure would then pass the fence.
 * The rows a deletion keeps are listed in the Build guide, "Account
 * deletion".
 *
 * Guide: Build, "Account deletion"; Learn, "Erasure and audit trails".
 */
import { runDisableHooks, runSteps, VOIDED_ON_DISABLE } from './accounts';
import { PURPOSE, type FlowSettings } from './settings';
import type { AuthCore } from '../core/auth-core';
import type { AccountDeletionJob } from '../core/config';
import { MIN_DELETION_GRACE_MS } from './resolve-settings';
import {
  ACCOUNT_DELETED_REVOCATION,
  ACCOUNT_DISABLED_REVOCATION,
  DELETION_REASON,
  DELETION_REQUESTED_REASON,
  DISABLED_REASON,
  firstRefusal,
  type ScopeDecision,
  type ScopeDecisions,
} from '../core/hooks';
import { KEYED_HASH_PURPOSE } from '../crypto/purposes';
import { mailMeta } from '../ports/mail';
import type {
  AuthUser,
  DisableAccountResult,
  DisabledAccount,
  StoredSession,
  UserStore,
} from '../ports/stores';
import { assertAdminText } from '../shared/admin-input';
import { errorClassName } from '../shared/describe-error';
import {
  AccountStepError,
  AuthConfigError,
  fail,
  ok,
  type AuthFailure,
  type AuthResult,
} from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

/** The actor of a deletion the user asked for, in the state and the audit rows. */
export const SELF_ACTOR = 'self';

/** The action name the `beforeSensitiveAction` hooks see for a deletion the user asks for. */
export const DELETE_ACTION = 'account_delete';

/** The audit reason of a deletion refused because a scope would be left without an admin. */
const SOLE_ADMIN_REASON = 'sole_admin_of_scope';

/** The most scope decisions one deletion takes. */
const MAX_SCOPE_DECISIONS = 1000;

/** How many times the takeover reads the state again when another write moved it first. */
const TAKEOVER_TRIES = 3;

/**
 * How long the erasure waits for each `afterAccountDeleted` hook: 10
 * seconds. A hook still running then is not cancelled; it counts as failed
 * on the `account.deleted` row (`data.sweepFailed`).
 */
export const SWEEP_HOOK_TIMEOUT_MS = 10_000;

/** What a sweep hook that did not settle in time answers. */
const SWEEP_TIMED_OUT = Symbol('sweep timed out');

/**
 * The time an erasure or a request writes, in whole milliseconds: a job
 * matches it exactly, and a store may keep no fraction of a millisecond.
 */
function wholeMs<U extends AuthUser, A>(core: AuthCore<U, A>): number {
  return Math.floor(core.clock.now());
}

/** A user store that can disable, take the state over and delete. */
type DeletingUserStore<U extends AuthUser> = UserStore<U> &
  Required<
    Pick<
      UserStore<U>,
      'findDisabled' | 'disableAccount' | 'enableAccount' | 'transitionDisabled' | 'deleteUser'
    >
  >;

/**
 * The user store, when it can delete; an `AuthConfigError` naming the call
 * otherwise. With `settings`, also asks the store whether it can delete the
 * way the settings ask (`deleteUserProblem`), before anything is written.
 */
function deletingStore<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  call: string,
  settings?: FlowSettings,
): DeletingUserStore<U> {
  const users = core.users;

  if (
    typeof users.findDisabled !== 'function' ||
    typeof users.disableAccount !== 'function' ||
    typeof users.enableAccount !== 'function' ||
    typeof users.transitionDisabled !== 'function' ||
    typeof users.deleteUser !== 'function'
  )
    throw new AuthConfigError(
      `accounts.${call} needs a user store with the disabled state (findDisabled, disableAccount, enableAccount, transitionDisabled) and deleteUser`,
    );

  const problem = settings
    ? (users.deleteUserProblem?.({ tombstone: settings.deletion.tombstone }) ?? null)
    : null;

  if (problem !== null) throw new AuthConfigError(`accounts.${call}: ${problem}`);

  return users as DeletingUserStore<U>;
}

/** The app's scope decisions, checked and copied into a map; `AuthConfigError` for a malformed one. */
export function scopeDecisions(call: string, input: unknown): ScopeDecisions {
  const decisions = new Map<string, ScopeDecision>();

  if (input === undefined) return decisions;

  if (typeof input !== 'object' || input === null || Array.isArray(input))
    throw new AuthConfigError(`${call}: scopes must be an object of scope ids to decisions`);

  const entries = Object.entries(input as Record<string, unknown>);

  if (entries.length > MAX_SCOPE_DECISIONS)
    throw new AuthConfigError(`${call}: scopes takes at most ${MAX_SCOPE_DECISIONS} decisions`);

  for (const [scope, value] of entries) {
    assertAdminText(call, 'a scope id', scope, true);
    decisions.set(scope, scopeDecision(call, value));
  }

  return decisions;
}

function scopeDecision(call: string, value: unknown): ScopeDecision {
  const decision = (typeof value === 'object' && value !== null ? value : {}) as {
    readonly action?: unknown;
    readonly to?: unknown;
  };

  if (decision.action === 'delete-scope') return { action: 'delete-scope' };

  if (decision.action === 'transfer') {
    assertAdminText(call, 'scopes[].to', decision.to, true);

    return { action: 'transfer', to: decision.to as string };
  }

  throw new AuthConfigError(
    `${call}: each scope decision must be { action: 'transfer', to } or { action: 'delete-scope' }`,
  );
}

/** The decisions as plain data, for a queued job. */
function plainDecisions(decisions: ScopeDecisions): Record<string, ScopeDecision> {
  const plain: Record<string, ScopeDecision> = Object.create(null) as Record<string, ScopeDecision>;

  for (const [scope, decision] of decisions) plain[scope] = { ...decision };

  return plain;
}

/** The scopes the erasure would leave without an admin, from every `beforeAccountDeletion` hook. */
async function blockedScopes<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  scopes: ScopeDecisions,
): Promise<string[]> {
  const blocked = new Set<string>();

  for (const hook of core.hooks.beforeAccountDeletion) {
    const answer = await hook({ userId, scopes });

    for (const scope of answer?.lastAdminOf ?? []) blocked.add(scope);
  }

  return [...blocked].sort();
}

/** Every `onAccountDeleted` hook, each even after one throws; the first error is rethrown. */
async function runDeleteHooks<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  user: AuthUser,
  scopes: ScopeDecisions,
): Promise<void> {
  let failure: { readonly error: unknown } | null = null;

  for (const hook of core.hooks.onAccountDeleted) {
    try {
      await hook({ userId: user.id, email: user.email, scopes });
    } catch (error) {
      failure ??= { error };
    }
  }

  if (failure) throw failure.error;
}

/** One sweep hook, given at most `SWEEP_HOOK_TIMEOUT_MS`. */
async function sweepInTime(run: () => unknown): Promise<unknown> {
  let timer: ReturnType<typeof setTimeout> | undefined;

  const expired = new Promise<typeof SWEEP_TIMED_OUT>((resolve) => {
    timer = setTimeout(() => resolve(SWEEP_TIMED_OUT), SWEEP_HOOK_TIMEOUT_MS);
    // A timer must not keep a finished process alive on its own; a runtime
    // whose setTimeout returns a number has no unref.
    (timer as { unref?: () => void }).unref?.();
  });

  try {
    return await Promise.race([Promise.resolve().then(run), expired]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Every `afterAccountDeleted` hook, each even after one fails, each given at
 * most `SWEEP_HOOK_TIMEOUT_MS`. A failure is logged and never rethrown: the
 * user row is gone, so nothing could repeat it. Answers who failed (the
 * plugin id, or `app`), for the `account.deleted` row.
 */
async function runSweepHooks<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  user: AuthUser,
): Promise<string[]> {
  const failed: string[] = [];

  for (const [index, hook] of core.hooks.afterAccountDeleted.entries()) {
    const owner = core.sweepOwners[index] ?? 'app';
    let error: string | null = null;

    try {
      if (
        (await sweepInTime(() => hook({ userId: user.id, email: user.email }))) === SWEEP_TIMED_OUT
      )
        error = 'timeout';
    } catch (thrown) {
      error = errorClassName(thrown);
    }

    if (error === null) continue;

    core.logger.error('An afterAccountDeleted hook failed; the account is deleted', {
      userId: user.id,
      owner,
      error,
    });

    if (!failed.includes(owner)) failed.push(owner);
  }

  return failed;
}

/** What an erasure did. */
export type EraseResult =
  | { readonly result: 'deleted' | 'missing' }
  | { readonly result: 'last_admin'; readonly scopes: readonly string[] };

interface EraseInput {
  readonly userId: string;
  readonly actor: string;
  readonly scopes: ScopeDecisions;
  readonly meta: RequestMeta | undefined;
  /**
   * The state the takeover starts from: `any` (support, or the owner with no
   * grace period), or only the owner's pending request (the job, so a cancel
   * that won the race leaves the account open).
   */
  readonly from: 'any' | typeof DELETION_REQUESTED_REASON;
  /**
   * The job's request time: the erasure takes over only the account whose
   * state carries it (that request, pending or under way). Only with `from`
   * the pending request.
   */
  readonly requestedAt?: number;
}

/** What the takeover of the state found. */
type Takeover =
  | { readonly result: 'taken'; readonly previous: string | null; readonly disabledAt: number }
  | { readonly result: 'missing' | 'not_pending' };

/**
 * Writes the erasure's state over the one read just before, a compare-and-set
 * on its reason, reading again when another write moved it first. An erasure
 * already under way (reason `deletion`) is taken as it is. The job takes over
 * only its own request (`requestedAt`) and keeps the request's time, so a job
 * of any other request finds another time on the account, also once this
 * erasure is under way; every other erasure writes a time of its own.
 */
async function takeOver<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  store: DeletingUserStore<U>,
  input: Pick<EraseInput, 'userId' | 'actor' | 'from' | 'requestedAt'>,
): Promise<Takeover> {
  const { userId, actor, from, requestedAt } = input;

  for (let attempt = 0; attempt < TAKEOVER_TRIES; attempt++) {
    const state = await store.findDisabled(userId);
    const reason = state?.reason ?? null;

    if (requestedAt !== undefined && state?.disabledAt !== requestedAt)
      return { result: 'not_pending' };
    if (state && reason === DELETION_REASON)
      return { result: 'taken', previous: null, disabledAt: state.disabledAt };
    if (from !== 'any' && reason !== from) return { result: 'not_pending' };

    // Never the time of the state it replaces: a job of that request must
    // not match this erasure, even one in the same millisecond.
    const disabledAt = requestedAt ?? Math.max(wholeMs(core), (state?.disabledAt ?? -1) + 1);

    // On the state just read, reason and time: a state that moved since (a
    // cancel and a new request) is stale, and read again.
    const write = await store.transitionDisabled(userId, state, {
      disabledAt,
      reason: DELETION_REASON,
      actor,
    });

    if (write === 'done') return { result: 'taken', previous: reason, disabledAt };
    if (write === 'missing') return { result: 'missing' };
  }

  throw new Error("the account's disabled state kept changing during the takeover");
}

/** The erasure itself: plan, state, sessions, tokens, hooks, then the user row. */
async function erase<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  store: DeletingUserStore<U>,
  input: EraseInput,
): Promise<EraseResult | { readonly result: 'not_pending' }> {
  const { userId, actor, scopes, meta } = input;
  const user = await store.findById(userId);

  if (!user) return { result: 'missing' };

  const lastAdminOf = await blockedScopes(core, userId, scopes);

  if (lastAdminOf.length > 0) {
    await core.emit(
      {
        type: 'account.deletion_refused',
        userId,
        reason: SOLE_ADMIN_REASON,
        data: { actor, scopes: lastAdminOf.join(' ') },
      },
      meta,
    );

    return { result: 'last_admin', scopes: lastAdminOf };
  }

  let state: Takeover;

  try {
    state = await takeOver(core, store, input);
  } catch (error) {
    throw new AccountStepError(userId, [{ step: 'state', error }], { cause: error });
  }

  if (state.result !== 'taken') return { result: state.result };

  // The record that an erasure began, written before anything else can
  // fail, so an erasure that never finishes still left a row.
  await core.emit(
    {
      type: 'account.deletion_started',
      userId,
      data: { actor, ...(state.previous === null ? {} : { previousReason: state.previous }) },
    },
    meta,
  );

  // Each runs even after one fails; when any failed this throws, and the
  // user row below stays for the repeat. The error carries the erasure's
  // time, for a retry job's `requestedAt`.
  const requestedAt = state.disabledAt;

  await runSteps(
    core,
    userId,
    [
      ['sessions', () => core.revokeAllSessions(userId, ACCOUNT_DELETED_REVOCATION)],
      ['tokens', () => core.tokens.revokeEvery(userId)],
      ['hooks', () => runDeleteHooks(core, user, scopes)],
    ],
    { requestedAt },
  );

  let removed: 'deleted' | 'missing';

  try {
    removed = await store.deleteUser(
      userId,
      settings.deletion.tombstone
        ? { tombstone: { email: tombstoneEmail(core, user), deletedAt: core.clock.now() } }
        : undefined,
    );
  } catch (error) {
    throw new AccountStepError(userId, [{ step: 'user', error }], { cause: error, requestedAt });
  }

  // Another erasure of the same account deleted the row first and wrote the row below.
  if (removed === 'missing') return { result: 'missing' };

  const sweepFailed = await runSweepHooks(core, user);

  await core.emit(
    {
      type: 'account.deleted',
      userId,
      data: {
        actor,
        pseudonym: core.keyedHash(KEYED_HASH_PURPOSE.auditPseudonym, userId),
        ...(sweepFailed.length === 0 ? {} : { sweepFailed: sweepFailed.join(' ') }),
      },
    },
    meta,
  );

  return { result: 'deleted' };
}

/**
 * What a tombstone holds in place of the address: a keyed hash of the user
 * id and the address, 64 hex characters and no `@`, so it is never an
 * address and is unique per account (an address deleted twice, by two
 * accounts, gives two values).
 */
function tombstoneEmail<U extends AuthUser, A>(core: AuthCore<U, A>, user: AuthUser): string {
  return core.keyedHash(KEYED_HASH_PURPOSE.accountTombstone, `${user.id}\n${user.email}`);
}

export interface DeleteAccountInput {
  readonly userId: string;
  /** Who is deleting it (your support user's id, or a named system actor such as `erasure-job`), for the state and the audit rows. */
  readonly actor: string;
  /**
   * What to do with each scope where the user is the last admin: `transfer`
   * the user's role to another member, or `delete-scope` (every member of
   * the scope is removed; your app deletes the scope). Without a decision
   * such a scope refuses the deletion.
   */
  readonly scopes?: Readonly<Record<string, ScopeDecision>>;
  readonly meta?: RequestMeta;
}

/**
 * Erases the account now. Answers `{ result: 'deleted' }`, `'missing'` when
 * there is no such live user (never created, or deleted before), or
 * `'last_admin'` with the scopes it would leave without an admin (nothing
 * written). Throws `AccountStepError` when a step failed: call it again.
 */
export async function deleteAccount<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: DeleteAccountInput,
): Promise<EraseResult> {
  const store = deletingStore(core, 'delete', settings);

  assertAdminText('accounts.delete', 'userId', input.userId, true);
  assertAdminText('accounts.delete', 'actor', input.actor, true);

  const scopes = scopeDecisions('accounts.delete', input.scopes);

  // From any state, the takeover never answers `not_pending`.
  return erase(core, settings, store, {
    userId: input.userId,
    actor: input.actor,
    scopes,
    meta: input.meta,
    from: 'any',
  }) as Promise<EraseResult>;
}

export interface RequestDeletionInput<A> {
  /** The user's session, as `validateRequest` returned it: read again from the store. */
  readonly session: StoredSession<A>;
  /** A second-factor code, for a user with a factor whose session holds no step-up. */
  readonly secondFactor?: string;
  /** The user's decisions for the scopes they are the last admin of (see `accounts.delete`). */
  readonly scopes?: Readonly<Record<string, ScopeDecision>>;
  readonly meta: RequestMeta;
}

export interface DeletionRequested {
  /**
   * When the account will be deleted (ms since the epoch), with a grace
   * period; null when it is deleted already.
   */
  readonly deleteAt: number | null;
}

/** A refusal of `requestDeletion`, with its audit row. */
async function requestRefused<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  failure: AuthFailure,
  meta: RequestMeta,
): Promise<AuthFailure> {
  await core.emit(
    {
      type: 'account.deletion_refused',
      ...(userId === undefined ? {} : { userId }),
      reason: failure.reason,
      data: { actor: SELF_ACTOR },
    },
    meta,
  );

  return failure;
}

/**
 * The user deletes their own account. Needs a live session of an open
 * account whose last credential proof is within `session.freshAuthAge`, and
 * passes the `beforeSensitiveAction` hooks (action `account_delete`: the
 * two-factor plugin demands its step-up or a code there for a user with a
 * factor). Without a grace period the account is erased now (`deleteAt`
 * null); with one it is closed now and erased by the job after the period
 * unless the mailed link cancels it. Throws `AccountStepError` when a step
 * failed (see the Build guide).
 */
export async function requestDeletion<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: RequestDeletionInput<A>,
): Promise<AuthResult<DeletionRequested>> {
  const store = deletingStore(core, 'requestDeletion', settings);
  const scopes = scopeDecisions('accounts.requestDeletion', input.scopes);
  const { meta } = input;

  const acting = await core.requireActingSession(input.session, { fresh: true });

  if (!acting.ok) return requestRefused(core, undefined, acting, meta);

  const live = acting.value;
  const found = await store.findById(live.userId);

  // A session outliving its user (a store written outside the flows): the
  // answer of a deletion, with nothing left to delete.
  if (!found) return ok({ deleteAt: null });

  // Frozen views, id and email pinned: no hook can point the proof or the
  // erasure after it at another account or session.
  const user = core.readOnlyUser(found, 'account-deletion');

  if (!user.ok) return requestRefused(core, live.userId, user, meta);

  const session = core.readOnlySession(live, 'account-deletion');

  if (!session.ok) return requestRefused(core, live.userId, session, meta);

  const refusal = await firstRefusal(core.hooks.beforeSensitiveAction, {
    user: user.value,
    session: session.value,
    action: DELETE_ACTION,
    secondFactor: input.secondFactor,
    meta,
  });

  if (refusal) return requestRefused(core, live.userId, fail(refusal.code, refusal.reason), meta);

  if (settings.deletion.graceMs === null) {
    const erased = await erase(core, settings, store, {
      userId: user.value.id,
      actor: SELF_ACTOR,
      scopes,
      meta,
      from: 'any',
    });

    return erased.result === 'last_admin'
      ? fail('last_admin', SOLE_ADMIN_REASON)
      : ok({ deleteAt: null });
  }

  return startGracePeriod(core, settings, store, {
    user: user.value,
    graceMs: settings.deletion.graceMs,
    scopes,
    meta,
  });
}

/**
 * Closes the account and mails the cancel link: the request of a deletion
 * with a grace period. The job is scheduled first and the link issued
 * before the state is written: a job whose state never landed finds nothing
 * pending, and an account closed for deletion always has its link.
 */
async function startGracePeriod<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  store: DeletingUserStore<U>,
  input: {
    readonly user: AuthUser;
    readonly graceMs: number;
    readonly scopes: ScopeDecisions;
    readonly meta: RequestMeta;
  },
): Promise<AuthResult<DeletionRequested>> {
  const { user, scopes, meta } = input;
  const userId = user.id;
  const lastAdminOf = await blockedScopes(core, userId, scopes);

  if (lastAdminOf.length > 0)
    return requestRefused(core, userId, fail('last_admin', SOLE_ADMIN_REASON), meta);

  const disabledAt = wholeMs(core);
  const deleteAt = disabledAt + input.graceMs;

  await (settings.deletion.schedule as (job: AccountDeletionJob) => Promise<void>)({
    userId,
    deleteAt,
    requestedAt: disabledAt,
    ...(scopes.size === 0 ? {} : { scopes: plainDecisions(scopes) }),
  });

  // Expires no later than `deleteAt`, the first moment the job may erase.
  // The link keeps the `deleteAt` the mail names, for the page it opens.
  const { token } = await core.tokens.issueLink(
    PURPOSE.accountDeletionCancel,
    userId,
    Math.max(1, deleteAt - core.clock.now()),
    { deleteAt: String(deleteAt) },
  );

  const cancelUrl = cancelLink(
    core,
    settings.urls.cancelAccountDeletion as (token: string) => string,
    token,
    userId,
  );

  let state: DisableAccountResult;

  try {
    state = await store.disableAccount(userId, {
      disabledAt,
      reason: DELETION_REQUESTED_REASON,
      actor: SELF_ACTOR,
    });
  } catch (error) {
    throw new AccountStepError(userId, [{ step: 'state', error }], { cause: error });
  }

  if (state !== 'disabled') {
    const kept = state === 'already' ? await store.findDisabled(userId) : null;

    // A request of the same user in another tab closed it first: this link
    // replaced the one it issued, so this mail goes out.
    if (kept?.reason !== DELETION_REQUESTED_REASON) {
      await core.tokens.revokeAll(userId, [PURPOSE.accountDeletionCancel]);

      return state === 'missing'
        ? ok({ deleteAt: null })
        : requestRefused(core, userId, fail('session_expired', DISABLED_REASON), meta);
    }
  }

  core.mail({
    type: 'account-deletion-requested',
    to: user.email,
    userId,
    cancelUrl,
    deleteAt: new Date(deleteAt),
    ...mailMeta(meta),
  });

  await core.emit(
    { type: 'account.deletion_requested', userId, data: { deleteAt: String(deleteAt) } },
    meta,
  );

  await runSteps(core, userId, [
    ['sessions', () => core.revokeAllSessions(userId, ACCOUNT_DISABLED_REVOCATION)],
    ['tokens', () => core.tokens.revokeAll(userId, VOIDED_ON_DISABLE)],
    ['hooks', () => runDisableHooks(core, userId)],
  ]);

  return ok({ deleteAt });
}

/**
 * The link the mail carries, from your `urls.cancelAccountDeletion`. When
 * that throws, the error is replaced by one that cannot carry the token.
 */
function cancelLink<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  url: (token: string) => string,
  token: string,
  userId: string,
): string {
  let built: { readonly link: string } | null = null;

  try {
    built = { link: url(token) };
  } catch (error) {
    core.logger.error('urls.cancelAccountDeletion threw; the deletion was not requested', {
      userId,
      error: errorClassName(error),
    });
  }

  // Thrown outside the catch and with no cause on purpose: the cause is the
  // error that could quote the token.
  if (built === null)
    throw new Error('urls.cancelAccountDeletion threw; the deletion was not requested');

  return built.link;
}

/** A pending deletion's state, or null when the account has none. */
async function pendingDeletion<U extends AuthUser>(
  store: DeletingUserStore<U>,
  userId: string,
): Promise<DisabledAccount | null> {
  const state = await store.findDisabled(userId);

  return state?.reason === DELETION_REQUESTED_REASON ? state : null;
}

/**
 * When the job may erase: the `deleteAt` the request mailed and scheduled,
 * whatever the grace period is today, and never sooner than the shortest
 * grace period after the request.
 */
function dueAt(job: AccountDeletionJob, disabledAt: number): number {
  return Math.max(job.deleteAt, disabledAt + MIN_DELETION_GRACE_MS);
}

/** A refused cancel, with its audit row. */
async function cancelRefused<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  reason: string,
  meta: RequestMeta,
): Promise<AuthFailure> {
  await core.emit(
    {
      type: 'account.deletion_cancel_failed',
      ...(userId === undefined ? {} : { userId }),
      reason,
    },
    meta,
  );

  return fail('invalid_token', reason);
}

/**
 * For the page the cancel link opens: whether the link would cancel a
 * pending deletion, and when that deletion is due. Spends nothing, so a
 * mail scanner that follows the link cancels nothing; the page posts to
 * `cancelDeletion`.
 */
export async function inspectDeletionCancel<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: { readonly token: string; readonly meta: RequestMeta },
): Promise<AuthResult<{ readonly deleteAt: number }>> {
  const store = deletingStore(core, 'inspectDeletionCancel');
  const { meta } = input;

  const limited = await core.rateLimit(
    'account-deletion-cancel',
    core.throttle.ipKey(meta.ip),
    meta,
  );

  if (limited) return limited;

  const link = await core.tokens.peekLink(PURPOSE.accountDeletionCancel, input.token);

  if (link.status !== 'valid') return fail('invalid_token', `cancel_link_${link.status}`);

  if (!(await pendingDeletion(store, link.userId)))
    return fail('invalid_token', 'deletion_not_pending');

  // The date the mail named, kept with the link.
  return ok({ deleteAt: Number(link.data['deleteAt']) });
}

/**
 * Cancels a pending deletion with the mailed link, once: the account opens
 * again and the job finds nothing to do. Restores nothing else: the user
 * signs in again. Answers `invalid_token` for a link that is unknown,
 * expired or spent, or whose account has no pending deletion. Call it from
 * a POST, never from the GET that opens the link.
 */
export async function cancelDeletion<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: { readonly token: string; readonly meta: RequestMeta },
): Promise<AuthResult<void>> {
  const store = deletingStore(core, 'cancelDeletion');
  const { meta } = input;

  const limited = await core.rateLimit(
    'account-deletion-cancel',
    core.throttle.ipKey(meta.ip),
    meta,
  );

  if (limited) return limited;

  const link = await core.tokens.redeemLink(PURPOSE.accountDeletionCancel, input.token);

  if (link.status !== 'valid')
    return cancelRefused(
      core,
      link.status === 'unknown' ? undefined : link.namedUserId,
      `cancel_link_${link.status}`,
      meta,
    );

  const { userId } = link;

  const pending = await pendingDeletion(store, userId);

  if (!pending) return cancelRefused(core, userId, 'deletion_not_pending', meta);

  // As `enable` does: a link minted by a request that raced the close dies
  // while the account still refuses it.
  await core.tokens.revokeAll(userId, VOIDED_ON_DISABLE);

  // Only the owner's pending request is cleared, by a compare-and-set on its
  // state: an erasure that took the state over meanwhile (the job at the
  // end of the period, or support's `accounts.delete`) leaves nothing to open.
  if ((await store.transitionDisabled(userId, pending, null)) !== 'done')
    return cancelRefused(core, userId, 'deletion_not_pending', meta);

  await core.emit({ type: 'account.deletion_cancelled', userId }, meta);

  return ok();
}

/** What `auth.jobs.processAccountDeletion` did. */
export type ProcessDeletionResult =
  | EraseResult
  /** No deletion of this job's request is pending: it was cancelled (a later request has its own job), support opened or deleted the account, or there is no such user. */
  | { readonly result: 'not_pending' }
  /** The grace period has not ended: run the job again at `deleteAt`. */
  | { readonly result: 'not_due'; readonly deleteAt: number };

/**
 * Finishes a deletion the user asked for once its grace period ended (at the
 * job's `deleteAt`, the date the mail named), or the erasure of the job's
 * request (or of its `AccountStepError.requestedAt`) that a failed step
 * left, whenever it runs. A job that runs early answers `not_due`; one whose
 * request was cancelled or replaced, by a later request or by support's
 * delete, answers `not_pending`: the account carries another time than the
 * job's `requestedAt`. Throws `AuthConfigError` for a job without a whole
 * `requestedAt`, and `AccountStepError` when a step failed: run it again.
 */
export async function processAccountDeletion<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  job: AccountDeletionJob,
): Promise<ProcessDeletionResult> {
  const store = deletingStore(core, 'processAccountDeletion', settings);

  assertAdminText('jobs.processAccountDeletion', 'userId', job.userId, true);

  if (typeof job.deleteAt !== 'number' || !Number.isFinite(job.deleteAt))
    throw new AuthConfigError('jobs.processAccountDeletion: deleteAt must be a number of ms');

  if (!Number.isSafeInteger(job.requestedAt))
    throw new AuthConfigError(
      'jobs.processAccountDeletion: requestedAt must be the whole ms of the request the job belongs to',
    );

  const scopes = scopeDecisions('jobs.processAccountDeletion', job.scopes);
  const state = await store.findDisabled(job.userId);

  // Only the job of the request on the account goes on: a job of a request
  // that was cancelled, of an earlier one, or of another erasure finds
  // another time there, pending or under way. A pending one only when due.
  if (
    !state ||
    state.disabledAt !== job.requestedAt ||
    (state.reason !== DELETION_REASON && state.reason !== DELETION_REQUESTED_REASON)
  )
    return { result: 'not_pending' };

  if (state.reason === DELETION_REQUESTED_REASON) {
    const deleteAt = dueAt(job, state.disabledAt);

    if (core.clock.now() < deleteAt) return { result: 'not_due', deleteAt };
  }

  return erase(core, settings, store, {
    userId: job.userId,
    actor: SELF_ACTOR,
    scopes,
    meta: undefined,
    from: DELETION_REQUESTED_REASON,
    requestedAt: job.requestedAt,
  });
}

/**
 * The pseudonym of a user id: the keyed hash `account.deleted` carries as
 * `data.pseudonym`, for an app that rewrites the deleted user's audit rows.
 * Under the current secret: a rotated secret gives another pseudonym.
 */
export function auditPseudonym<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): string {
  return core.keyedHash(KEYED_HASH_PURPOSE.auditPseudonym, userId);
}
