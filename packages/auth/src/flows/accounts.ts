/**
 * Closing an account for now (a ban, a suspension, a fraud hold, a dormant
 * account) and opening it again: `auth.accounts.disable`, `enable` and
 * `status`. Admin calls: they trust the caller, so run your own checks first
 * and never expose them on a public route.
 *
 * `disable` writes the state first, then ends every credential the account
 * holds, each step after the one before:
 *
 * 1. `state`: the disabled state, a compare-and-set in the user store. From
 *    here the flows refuse the account (every sign-in, every issue, every
 *    change of its password, address or second factor by the user; the email
 *    revert is kept on purpose), and every issue reads the epoch
 *    before the state, so a sign-in that read the account before this write
 *    is ended at mint by the epoch fence (step 2 moves the epoch);
 * 2. `sessions`: every session, through the epoch (revoke-all, reason
 *    `account-disabled`), which also voids the device cookies of the lockout
 *    bypass; the `onSessionsRevoked` hooks hear it (the two-factor plugin
 *    deletes the trusted devices);
 * 3. `tokens`: the account's reset links, codes and tickets, its email
 *    verification link or code, its email change link or code, any open
 *    second-factor challenge, and the link that cancels a pending deletion;
 * 4. `hooks`: the `onAccountDisabled` hooks, where plugins end what they hold
 *    (API keys, stored provider tokens, trusted devices and a pending
 *    second-factor enrolment, the invitations the account sent).
 *
 * A step that fails does not stop the ones after it; the call then throws
 * `AccountStepError` naming the steps that failed, and is safe to repeat: a
 * repeat finds the state written (`already`, the first reason kept), writes
 * an `account.disabled` row marked `repeat` (a first call whose write
 * committed but threw wrote none) with the kept reason and actor and its own
 * as `repeatReason` and `repeatBy`, and runs every step again. Nothing ever
 * re-enables the account but `enable`.
 *
 * `enable` voids the links and codes again (one minted by a request racing
 * the disable), then clears the state. It restores nothing: sessions,
 * links, trusted devices and keys stay ended, and the user signs in again.
 * The email revert link and the hold on the old address are left alone: a
 * revert only takes access away, so the owner can still undo a hijack.
 *
 * Guide: Build, "Closing accounts".
 */
import { PURPOSE } from './settings';
import type { AuthCore } from '../core/auth-core';
import { ACCOUNT_DISABLED_REVOCATION } from '../core/hooks';
import type {
  AuthUser,
  DisabledAccount,
  DisableAccountResult,
  EnableAccountResult,
  UserStore,
} from '../ports/stores';
import { assertAdminText } from '../shared/admin-input';
import { describeError } from '../shared/describe-error';
import { AccountStepError, AuthConfigError, type AccountStep } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

/** The token purposes a disabled account loses: every link and code that leads to a session or a password. */
export const VOIDED_ON_DISABLE: readonly string[] = [
  PURPOSE.passwordReset,
  PURPOSE.passwordResetTicket,
  PURPOSE.emailVerification,
  PURPOSE.emailChange,
  PURPOSE.twoFactorChallenge,
];

/**
 * What support's `disable` and `enable` void: the same, and the link that
 * cancels a pending deletion. After support disables an account whose
 * owner asked to delete it, the owner can no longer reopen it with that
 * link; after `enable`, the deletion job finds no pending deletion.
 */
const VOIDED_BY_SUPPORT: readonly string[] = [...VOIDED_ON_DISABLE, PURPOSE.accountDeletionCancel];

/** The longest reason code `disable` takes. */
const MAX_REASON_LENGTH = 100;

export interface DisableAccountInput {
  readonly userId: string;
  /**
   * Your reason code (`banned`, `fraud_hold`, `dormant`): 1 to 100
   * characters, no control characters. Stored with the state and written to
   * the audit row; never in an answer to the user.
   */
  readonly reason: string;
  /** Who is disabling it (your admin's id), for the state and the audit row. */
  readonly actor?: string;
  readonly meta?: RequestMeta;
}

export interface EnableAccountInput {
  readonly userId: string;
  /** Who is enabling it, for the audit row. */
  readonly actor?: string;
  readonly meta?: RequestMeta;
}

/** What `auth.accounts.status` answers, for a support page. */
export type AccountStatus =
  { readonly disabled: false } | ({ readonly disabled: true } & DisabledAccount);

/** A user store with the disabled state methods. */
type DisablingUserStore<U extends AuthUser> = UserStore<U> &
  Required<Pick<UserStore<U>, 'findDisabled' | 'disableAccount' | 'enableAccount'>>;

/** The user store, when it holds the disabled state; an `AuthConfigError` naming the call otherwise. */
function disablingStore<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  call: string,
): DisablingUserStore<U> {
  const users = core.users;

  if (
    typeof users.findDisabled !== 'function' ||
    typeof users.disableAccount !== 'function' ||
    typeof users.enableAccount !== 'function'
  )
    throw new AuthConfigError(
      `accounts.${call} needs a user store with the disabled state (findDisabled, disableAccount, enableAccount)`,
    );

  return users as DisablingUserStore<U>;
}

function assertText(name: string, value: unknown, required: boolean, max?: number): void {
  assertAdminText('accounts', name, value, required, max);
}

/** Runs each step in order, every one even after one fails; throws once all ran. */
export async function runSteps<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  steps: ReadonlyArray<readonly [AccountStep, () => Promise<void>]>,
): Promise<void> {
  const failures: { step: AccountStep; error: unknown }[] = [];

  for (const [step, run] of steps) {
    try {
      await run();
    } catch (error) {
      core.logger.error('An account step failed; call again to finish', {
        userId,
        step,
        error: describeError(error),
      });

      failures.push({ step, error });
    }
  }

  if (failures.length > 0) throw new AccountStepError(userId, failures);
}

/** Every `onAccountDisabled` hook, each even after one throws; the first error is rethrown. */
export async function runDisableHooks<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): Promise<void> {
  let failure: { readonly error: unknown } | null = null;

  for (const hook of core.hooks.onAccountDisabled) {
    try {
      await hook({ userId });
    } catch (error) {
      failure ??= { error };
    }
  }

  if (failure) throw failure.error;
}

/**
 * The `account.disabled` row of a call that closed the account, or of a
 * repeat. A repeat's row carries the kept reason and actor (the state that
 * holds), plus its own as `repeatReason` and `repeatBy`. When the kept state
 * cannot be read (the read fails, or the account was opened again) the row
 * is marked `keptUnread` and carries no `reason` or `actor`.
 */
async function emitDisabled<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  store: DisablingUserStore<U>,
  input: DisableAccountInput,
  result: Exclude<DisableAccountResult, 'missing'>,
  actor: string | null,
): Promise<void> {
  const data: Record<string, string | boolean> =
    result === 'disabled'
      ? { reason: input.reason, ...(actor === null ? {} : { actor }) }
      : await repeatData(store, input, actor);

  await core.emit({ type: 'account.disabled', userId: input.userId, data }, input.meta);
}

/** The data of a repeat's row: the kept state when it can be read, and the repeat's own values. */
async function repeatData<U extends AuthUser>(
  store: DisablingUserStore<U>,
  input: DisableAccountInput,
  actor: string | null,
): Promise<Record<string, string | boolean>> {
  const kept = await store.findDisabled(input.userId).catch(() => null);

  return {
    ...(kept
      ? { reason: kept.reason, ...(kept.actor === null ? {} : { actor: kept.actor }) }
      : { keptUnread: true }),
    repeat: true,
    repeatReason: input.reason,
    ...(actor === null ? {} : { repeatBy: actor }),
  };
}

/**
 * Closes the account and ends every credential it holds. Answers
 * `{ result: 'disabled' }` when this call closed it, `'already'` when it was
 * closed before (every step runs again, the first reason is kept, and the
 * audit row is marked `repeat`) and
 * `'missing'` when there is no such live user (nothing runs). Throws
 * `AccountStepError` when a step failed: call it again.
 */
export async function disableAccount<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: DisableAccountInput,
): Promise<{ readonly result: DisableAccountResult }> {
  const store = disablingStore(core, 'disable');

  assertText('userId', input.userId, true);
  assertText('reason', input.reason, true, MAX_REASON_LENGTH);
  assertText('actor', input.actor, false);

  const { userId } = input;
  const actor = input.actor ?? null;

  let result: DisableAccountResult;

  try {
    result = await store.disableAccount(userId, {
      disabledAt: core.clock.now(),
      reason: input.reason,
      actor,
    });
  } catch (error) {
    throw new AccountStepError(userId, [{ step: 'state', error }], { cause: error });
  }

  if (result === 'missing') return { result };

  // The record of the closure, written before anything else can fail. A
  // repeat writes one too, marked `repeat` and holding the state that is
  // kept: a first call whose write committed but threw wrote none, and
  // nothing tells that call from one that did, so a closed account may get
  // a second row but never ends up with none.
  await emitDisabled(core, store, input, result, actor);

  await runSteps(core, userId, [
    ['sessions', () => core.revokeAllSessions(userId, ACCOUNT_DISABLED_REVOCATION)],
    ['tokens', () => core.tokens.revokeAll(userId, VOIDED_BY_SUPPORT)],
    ['hooks', () => runDisableHooks(core, userId)],
  ]);

  return { result };
}

/**
 * Opens the account again. Restores nothing: the user signs in again.
 * Answers `{ result: 'enabled' }`, `'already'` (it was not disabled) or
 * `'missing'`. Throws `AccountStepError` when a step failed: call it again.
 */
export async function enableAccount<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: EnableAccountInput,
): Promise<{ readonly result: EnableAccountResult }> {
  const store = disablingStore(core, 'enable');

  assertText('userId', input.userId, true);
  assertText('actor', input.actor, false);

  const { userId } = input;

  // Before the state clears: a link minted by a request that raced the
  // disable dies here, while the account still refuses it.
  await runSteps(core, userId, [
    ['tokens', () => core.tokens.revokeAll(userId, VOIDED_BY_SUPPORT)],
  ]);

  let result: EnableAccountResult;

  try {
    result = await store.enableAccount(userId);
  } catch (error) {
    throw new AccountStepError(userId, [{ step: 'state', error }], { cause: error });
  }

  if (result === 'enabled')
    await core.emit(
      {
        type: 'account.enabled',
        userId,
        ...(input.actor === undefined ? {} : { data: { actor: input.actor } }),
      },
      input.meta,
    );

  return { result };
}

/** The account's state for a support page: enabled, or disabled since when, why and by whom. */
export async function accountStatus<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): Promise<AccountStatus> {
  const store = disablingStore(core, 'status');
  const state = await store.findDisabled(userId);

  return state
    ? { disabled: true, disabledAt: state.disabledAt, reason: state.reason, actor: state.actor }
    : { disabled: false };
}
