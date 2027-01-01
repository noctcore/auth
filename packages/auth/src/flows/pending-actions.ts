/**
 * Actions a user must finish before the app opens: set a new password, verify
 * the address, accept new terms. `auth.accounts.requireAction` and
 * `clearAction` are admin calls (they trust the caller, so run your own checks
 * first and never expose them on a public route); the pending actions live in
 * the user store (`findPendingActions`, `addPendingAction`,
 * `removePendingAction`).
 *
 * - Session validation reads the actions from the store on every request and
 *   attaches them as the session's standing (`pendingActions`), never storing
 *   them in the session, so an action required while a session is live
 *   confines it from its next request, and clearing one frees it just as
 *   soon. The adapters let such a session reach only the routes marked for
 *   one of its actions (closed by default); the core flows that act for the
 *   user of a session read the store again and refuse it with
 *   `action_required`, whatever the session object says.
 * - The built-in actions clear themselves when the flow that finishes them
 *   succeeds: `change-password` when `changePassword` writes the new
 *   password, `verify-email` when the address is verified. An app's own
 *   action clears only through `clearAction`, from the app's own route once
 *   the user did it.
 * - Every write that changed the store is audited: `account.action_required`
 *   and `account.action_cleared`, with the action and the actor (the admin
 *   your call names, `self` for a built-in action the user finished,
 *   `breach-check` for the breach check at login).
 * - A store write that throws may still have committed (the connection
 *   dropped after the commit): the account is read again, and a write it
 *   shows landed goes on as if the store had answered, audit row included
 *   (the same rule as `read-back.ts`). One it does not show is thrown (an
 *   admin call) or logged (a built-in step).
 *
 * Guide: Build, "Required actions".
 */
import type { AuthCore } from '../core/auth-core';
import { secretsEqual } from '../crypto/hash';
import type { AuthUser, UserStore } from '../ports/stores';
import { assertAdminText } from '../shared/admin-input';
import { describeError } from '../shared/describe-error';
import { AuthConfigError } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

/** The actions the library finishes itself. */
export const BUILT_IN_ACTIONS = Object.freeze({
  /** Cleared when `changePassword` writes a new password (not the current one). */
  changePassword: 'change-password',
  /** Cleared when the account's address is verified (`verifyEmailCode`, `verifyEmailLink`). */
  verifyEmail: 'verify-email',
} as const);

export type BuiltInAction = (typeof BUILT_IN_ACTIONS)[keyof typeof BUILT_IN_ACTIONS];

/** The actor of an action a flow of the library cleared for the user who finished it. */
export const SELF_ACTION_ACTOR = 'self';

/** The actor of a `change-password` the breach check at login required. */
export const BREACH_CHECK_ACTOR = 'breach-check';

/**
 * The actors the library writes: an app's call may not name them, in any
 * case, with spaces around them or in a compatibility form (NFKC). Lookalike
 * letters from another script (a Cyrillic `\u0455`, a Unicode hyphen) are not
 * caught: this keeps the library's own rows apart, it does not police names.
 */
const RESERVED_ACTORS: ReadonlySet<string> = new Set([SELF_ACTION_ACTOR, BREACH_CHECK_ACTOR]);

/**
 * A format character (Unicode Cf: zero-width spaces and joiners, direction
 * marks, the byte order mark). Invisible in an audit viewer, so `self` with
 * one appended would read as the library's own actor: refused in an actor.
 */
const FORMAT_CHARACTER = /\p{Cf}/u;

/** An actor as the reserved-actor check compares it: NFKC, trimmed, lower case. */
const actorKey = (actor: string): string => actor.normalize('NFKC').trim().toLowerCase();

/** Lowercase letters and digits in words joined by single hyphens, starting with a letter. */
const ACTION_NAME = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/u;

/** The longest action name. */
export const MAX_ACTION_LENGTH = 64;

/** Whether `value` is an action name the stores take (what `requireAction` checks). */
export function isActionName(value: unknown): value is string {
  return typeof value === 'string' && value.length <= MAX_ACTION_LENGTH && ACTION_NAME.test(value);
}

export interface RequireActionInput {
  readonly userId: string;
  /**
   * `change-password`, `verify-email`, or an action of your own
   * (`accept-terms`): lowercase letters and digits in words joined by single
   * hyphens, starting with a letter, at most 64 characters.
   */
  readonly action: string;
  /**
   * Who is asking (your admin's id, or a named system actor), for the audit
   * row. The row carries an actor only when you give one. Text without
   * control or format characters; `self` and `breach-check` (in any case,
   * with spaces around them, or in a compatibility form; lookalike letters
   * from another script are not caught) are the library's
   * own and refused.
   */
  readonly actor?: string;
  readonly meta?: RequestMeta;
}

/**
 * What `auth.accounts.requireAction` did: `required` when this call added the
 * action; `already` when it was pending before (nothing written); `missing`
 * when there is no live user; `already_verified` for `verify-email` on an
 * account whose address is verified already, and `no_password` for
 * `change-password` on an account without a password (it signs in through a
 * provider only). Nothing is written for the last two: no flow could clear
 * the action.
 */
export type RequireActionResult =
  'required' | 'already' | 'missing' | 'already_verified' | 'no_password';

export interface ClearActionInput {
  readonly userId: string;
  readonly action: string;
  /**
   * Who is clearing it (your admin's id, or the user's own id from your
   * route), for the audit row, which carries an actor only when you give
   * one. The same checks as `requireAction`'s actor.
   */
  readonly actor?: string;
  readonly meta?: RequestMeta;
}

/**
 * What `auth.accounts.clearAction` did: `cleared` when this call took the
 * action off; `already` when it was not pending; `missing` when there is no
 * live user.
 */
export type ClearActionResult = 'cleared' | 'already' | 'missing';

/** A user store with the pending actions methods. */
type ActionStore<U extends AuthUser> = UserStore<U> &
  Required<Pick<UserStore<U>, 'findPendingActions' | 'addPendingAction' | 'removePendingAction'>>;

/** The user store, when it holds pending actions; an `AuthConfigError` naming the call otherwise. */
function actionStore<U extends AuthUser, A>(core: AuthCore<U, A>, call: string): ActionStore<U> {
  const users = core.users;

  if (
    typeof users.findPendingActions !== 'function' ||
    typeof users.addPendingAction !== 'function' ||
    typeof users.removePendingAction !== 'function'
  )
    throw new AuthConfigError(
      `accounts.${call} needs a user store with the pending actions (findPendingActions, addPendingAction, removePendingAction)`,
    );

  return users as ActionStore<U>;
}

/** Throws `AuthConfigError` for an id, action or actor the store and the audit trail must not take. */
function assertInput(call: string, input: RequireActionInput | ClearActionInput): void {
  assertAdminText('accounts', 'userId', input.userId, true);
  assertAdminText('accounts', 'actor', input.actor, false);

  if (!isActionName(input.action))
    throw new AuthConfigError(
      `accounts.${call}: action must be lowercase letters and digits in words joined by single hyphens, starting with a letter, at most ${MAX_ACTION_LENGTH} characters`,
    );

  if (input.actor === undefined) return;

  if (FORMAT_CHARACTER.test(input.actor))
    throw new AuthConfigError(
      `accounts.${call}: actor must not contain format characters (zero-width or direction marks)`,
    );

  if (RESERVED_ACTORS.has(actorKey(input.actor)))
    throw new AuthConfigError(
      `accounts.${call}: actor ${input.actor.trim()} is written only by the library; name your admin`,
    );
}

/**
 * Adds an action the account must finish. Its sessions are confined from
 * their next request (none is ended), and every sign-in after this answers
 * with it in `pendingActions`. Answers `{ result }`: `required`, `already`,
 * `missing`, `already_verified` or `no_password`. Audits
 * `account.action_required` when it wrote.
 */
export async function requireAction<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: RequireActionInput,
): Promise<{ readonly result: RequireActionResult }> {
  const store = actionStore(core, 'requireAction');

  assertInput('requireAction', input);

  const { userId, action } = input;
  const verify = action === BUILT_IN_ACTIONS.verifyEmail;

  if (verify) {
    const user = await store.findById(userId);

    if (!user) return { result: 'missing' };
    if (user.emailVerified) return { result: 'already_verified' };
  }

  if (action === BUILT_IN_ACTIONS.changePassword) {
    const credential = await store.findCredentialById(userId);

    if (!credential) return { result: 'missing' };
    if (!credential.passwordHash) return { result: 'no_password' };
  }

  const added = await settleActionWrite(core, userId, action, 'added', () =>
    store.addPendingAction(userId, action),
  );

  if (added === 'missing') return { result: 'missing' };
  if (added === 'already') return { result: 'already' };

  // A verification that finished between the read above and the write would
  // leave an action no mail can clear: it comes off again.
  if (verify && (await store.findById(userId))?.emailVerified === true) {
    await store.removePendingAction(userId, action);

    return { result: 'already_verified' };
  }

  await core.emit(
    {
      type: 'account.action_required',
      userId,
      data: { action, ...(input.actor === undefined ? {} : { actor: input.actor }) },
    },
    input.meta,
  );

  return { result: 'required' };
}

/**
 * Takes an action off the account, for your own route once the user did it
 * (accepted the terms). Never trust a flag the client sent: decide from what
 * your server recorded. Answers `{ result }`: `cleared`, `already` or
 * `missing`. Audits `account.action_cleared` when it wrote.
 */
export async function clearAction<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: ClearActionInput,
): Promise<{ readonly result: ClearActionResult }> {
  const store = actionStore(core, 'clearAction');

  assertInput('clearAction', input);

  const removed = await settleActionWrite(core, input.userId, input.action, 'removed', () =>
    store.removePendingAction(input.userId, input.action),
  );

  if (removed !== 'removed') return { result: removed };

  await emitCleared(core, input.userId, input.action, input.actor, input.meta);

  return { result: 'cleared' };
}

/** The account's pending actions, sorted; empty when none (or no live user). For a support page. */
export async function listPendingActions<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): Promise<readonly string[]> {
  actionStore(core, 'pendingActions');
  assertAdminText('accounts', 'userId', userId, true);

  return core.pendingActions(userId);
}

/**
 * Runs one pending-action write. When it throws, reads the account's actions
 * again: if `action` is now in the list (`landed` is `added`) or out of it
 * (`removed`), the write landed and answers `landed`; otherwise, or when the
 * read fails too, the write's error is thrown.
 */
async function settleActionWrite<U extends AuthUser, A, R extends string, L extends R>(
  core: AuthCore<U, A>,
  userId: string,
  action: string,
  landed: L & ('added' | 'removed'),
  write: () => Promise<R>,
): Promise<R> {
  try {
    return await write();
  } catch (error) {
    let pending: readonly string[] | null;

    try {
      pending = (await core.users.findPendingActions?.(userId)) ?? null;
    } catch {
      throw error;
    }

    if (pending !== null && pending.includes(action) === (landed === 'added')) return landed;

    throw error;
  }
}

async function emitCleared<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  action: string,
  actor: string | undefined,
  meta: RequestMeta | undefined,
): Promise<void> {
  await core.emit(
    {
      type: 'account.action_cleared',
      userId,
      data: { action, ...(actor === undefined ? {} : { actor }) },
    },
    meta,
  );
}

/**
 * Takes a built-in action off once the flow that finishes it succeeded, with
 * the actor `self`. A tidy-up step after the write that matters (the new
 * password, the verified mark): a store that cannot take it off is logged,
 * never thrown, and the action stays pending, so the user is asked again
 * (it fails closed). Nothing is read or written on a store without the
 * pending actions.
 */
export async function clearFinishedAction<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  action: BuiltInAction,
  meta: RequestMeta | undefined,
): Promise<void> {
  const remove = core.users.removePendingAction?.bind(core.users);

  if (!core.pendingActionsSupported || !remove) return;

  try {
    const removed = await settleActionWrite(core, userId, action, 'removed', () =>
      remove(userId, action),
    );

    if (removed !== 'removed') return;
  } catch (error) {
    core.logger.error('A finished action could not be taken off; it stays pending', {
      userId,
      action,
      error: describeError(error),
    });

    return;
  }

  await emitCleared(core, userId, action, SELF_ACTION_ACTOR, meta);
}

/** The password the breach check at login looked up, and the hash the login verified it against. */
export interface CheckedPassword {
  readonly hash: string | null;
  readonly password: string;
}

/**
 * `change-password` for an account whose password the breach check at login
 * found on the list (`password.requireChangeOnBreach`). Runs off the
 * response path; a store that cannot write it is logged.
 *
 * Bound to the password that was checked: the account is read just before
 * the write, and nothing is written unless it still holds that password,
 * either as the hash the login verified or as one that accepts the password
 * (another login's rehash). So a password changed while the lookup ran gets
 * no stale action. A change whose write lands between that read and this
 * write still leaves it, and the user changes the password once more.
 */
export async function requireChangeAfterBreach<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  checked: CheckedPassword,
  meta: RequestMeta,
): Promise<void> {
  const add = core.users.addPendingAction?.bind(core.users);

  if (!core.pendingActionsSupported || !add) return;

  const action = BUILT_IN_ACTIONS.changePassword;

  try {
    const current = await core.users.findCredentialById(userId);

    if (!(await stillHolds(core, current?.passwordHash, checked))) return;

    const added = await settleActionWrite(core, userId, action, 'added', () => add(userId, action));

    if (added !== 'added') return;
  } catch (error) {
    core.logger.error('The breach check could not require a password change', {
      userId,
      error: describeError(error),
    });

    return;
  }

  await core.emit(
    { type: 'account.action_required', userId, data: { action, actor: BREACH_CHECK_ACTOR } },
    meta,
  );
}

/**
 * Whether the stored hash is still the checked password: the same hash, or
 * a new one that accepts the password (a rehash by another login). A hash
 * that differs costs one verify, off the response path.
 */
async function stillHolds<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  current: string | null | undefined,
  checked: CheckedPassword,
): Promise<boolean> {
  if (!current) return false;
  if (checked.hash && secretsEqual(current, checked.hash)) return true;

  return core.verifyPassword(current, checked.password);
}
