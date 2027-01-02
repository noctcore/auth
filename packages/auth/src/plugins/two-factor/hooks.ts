/**
 * Where the two-factor plugin plugs into the core flows.
 *
 * - `loginChallenge`: a correct password becomes a challenge (challenge.ts).
 * - `secondFactorActive`: true for a confirmed factor, so the OAuth plugin
 *   never links a provider account to it by address.
 * - `beforeSessionCreate`: enforcement. Every session in the library is minted
 *   by `issueSession`, and this hook refuses every one for a user with a
 *   confirmed factor, or one the app requires, unless it is the plugin's own
 *   (`second-factor`) or a re-issue of a session the user already holds
 *   (password change, re-authentication, sign out of other devices, email
 *   verified, email changed; the core refuses those labels unless the call passes that user's
 *   session as `inherit`). So sign-up with `autoLogin`, a plugin's sign-in
 *   and a plain password issue never get past the factor. An app's own via
 *   passes with a live `inherit` of the user (`reissueOf`) created after the
 *   factor's enrollment window closed, or holding an open step-up
 *   (`provedFactor`): a best effort with known gaps (see there), so turn the
 *   factor on with `revokeOtherSessions: true`. Before a login challenge
 *   (`beforeChallenge`) it refuses nothing: the challenge is the factor. Plugins are trusted code: one
 *   that issues with `via: 'second-factor'` claims to have checked the factor.
 * - `beforePasswordReset`: a reset of an account with a factor needs a code or
 *   a recovery code before the password is written, so a stolen mailbox alone
 *   cannot take the account. The factor survives the reset.
 * - `passwordResetRequirements`: says so ahead of time, for a reset page that
 *   checks its link on load (`inspectPasswordReset`), so it can show the code
 *   field before the user types a new password.
 * - `beforePasswordChange`: the current password is not enough with a factor
 *   on; it needs a step-up in this session or a code with the request.
 * - `beforeEmailChange`: the same for an email change request, on top of the
 *   core's fresh-auth check, so a stolen session (even with the password)
 *   cannot move the account to a new address without the factor.
 * - `beforeSensitiveAction`: the same for the actions other plugins guard
 *   (creating an API key), on top of their fresh-auth check.
 * - `sessionStanding` (only with `enforcement`): the grace or enrollment-only
 *   standing of a required user without a factor, on every request
 *   (enforcement.ts). With `enforcement`, `beforeSessionCreate` refuses only
 *   for a confirmed factor: a required user without one signs in, and the
 *   standing confines the session.
 * - `sessionAttributes` (only with `enforcementStanding: 'at-issue'`): the
 *   stamp of a session issued unrestricted, which then skips the
 *   `sessionStanding` reads (enforcement.ts).
 * - `onSessionsRevoked`: a password change, a reset, revoke-all and the like
 *   also delete the trusted devices (they are already void by the epoch).
 * - `onAccountDisabled`: a closed account loses its trusted devices and a
 *   pending enrolment (a confirmed factor stays).
 * - `onAccountDeleted`: an erased account loses its factor, its recovery
 *   codes and its trusted devices.
 * - `accountExport`: whether a factor is set up, how many recovery codes are
 *   left and the trusted devices' dates; never the secret or a hash.
 *
 * Guide: Learn, "Second factors".
 */
import { loginChallenge } from './challenge';
import { sessionStanding, stampIsOurs, standingAtIssue } from './enforcement';
import { checkProof, parseProof } from './proofs';
import type { TwoFactorSettings } from './options';
import { factorAccount, limitIp, type Runtime } from './runtime';
import { hasStepUp } from './step-up';
import { refuse, type HookInput, type HookResult, type IssueVia } from '../../core/hooks';
import type { ExportedTwoFactor } from '../../ports/account-export';
import type { AuthUser, StoredSession } from '../../ports/stores';
import type { StoredTotpFactor } from '../../ports/two-factor';
import { AuthConfigError } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

/** Re-issues of a session the user already holds, and the plugin's own issue. */
const PASSES_ENFORCEMENT: ReadonlySet<IssueVia> = new Set([
  'second-factor',
  'password-change',
  'reauthenticate',
  'revoke-others',
  'email-verified',
  'email-changed',
]);

/** Revocations that leave the user's trusted devices alone: one session ended, nothing was compromised. */
const KEEPS_TRUSTED_DEVICES: ReadonlySet<string> = new Set([
  'logout',
  'revoke-one',
  'evicted',
  'reauthenticate',
]);

export function twoFactorHooks(
  runtime: () => Runtime,
  options: { readonly enforced: boolean; readonly standing: TwoFactorSettings['standing'] },
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
): HookInput<AuthUser, any> {
  const { standing } = options;

  return {
    loginChallenge: (context) => loginChallenge(runtime(), context),
    secondFactorActive: async ({ user }) =>
      (await runtime().store.findFactor(user.id))?.confirmed === true,
    beforeSessionCreate: ({ user, via, attributes, reissueOf, beforeChallenge, issue }) => {
      if (standing !== null && !stampIsOurs(issue, attributes))
        return standingNotOurs(runtime(), user);

      // Before the challenge the factor is still to come: the challenge is it.
      return beforeChallenge ? undefined : enforce(runtime(), user, via, reissueOf);
    },
    // Only with `enforcement`: without it, validation reads nothing extra.
    ...(options.enforced
      ? { sessionStanding: ({ session }) => sessionStanding(runtime(), session) }
      : {}),
    // Only with `enforcementStanding: 'at-issue'`: the stamp of an unrestricted issue.
    ...(standing === null
      ? {}
      : {
          sessionAttributes: ({ user, issue }) => standingAtIssue(runtime(), user, issue, standing),
        }),
    passwordResetRequirements: async ({ user }) => ({
      secondFactor: (await runtime().store.findFactor(user.id))?.confirmed === true,
    }),
    beforePasswordReset: ({ user, secondFactor, meta }) =>
      demandProof(runtime(), user, secondFactor, meta, 'reset'),
    beforePasswordChange: ({ user, session, secondFactor, meta }) =>
      demandStepUp(runtime(), user, session, secondFactor, meta, 'password_change'),
    beforeEmailChange: ({ user, session, secondFactor, meta }) =>
      demandStepUp(runtime(), user, session, secondFactor, meta, 'email_change'),
    beforeSensitiveAction: ({ user, session, secondFactor, meta, action }) =>
      demandStepUp(runtime(), user, session, secondFactor, meta, action),
    onSessionsRevoked: async ({ userId, reason }) => {
      if (!KEEPS_TRUSTED_DEVICES.has(reason)) await runtime().store.deleteTrustedDevices(userId);
    },
    onAccountDisabled: ({ userId }) => endForDisabled(runtime(), userId),
    onAccountDeleted: ({ userId }) => endForDeleted(runtime(), userId),
    accountExport: ({ userId }) => exportTwoFactor(runtime(), userId),
  };
}

/**
 * The `accountExport` section. Every trusted device the store holds is
 * listed, one past its expiry included until the store drops it.
 * `AuthConfigError` for a store without `listTrustedDevices`.
 */
async function exportTwoFactor(
  runtime: Runtime,
  userId: string,
): Promise<{ readonly twoFactor: ExportedTwoFactor }> {
  const { store } = runtime;

  if (typeof store.listTrustedDevices !== 'function')
    throw new AuthConfigError(
      'twoFactor: exporting an account needs a two-factor store with listTrustedDevices',
    );

  const [factor, devices, recoveryCodesLeft] = await Promise.all([
    store.findFactor(userId),
    store.listTrustedDevices(userId),
    store.countRecoveryCodes(userId),
  ]);

  return {
    twoFactor: {
      enrolled: factor?.confirmed === true,
      method: factor ? 'totp' : null,
      createdAt: factor ? factor.createdAt : null,
      recoveryCodesLeft,
      trustedDevices: devices.map((device) => ({
        createdAt: device.createdAt,
        expiresAt: device.expiresAt,
      })),
    },
  };
}

/**
 * What an erased account loses here: the factor (pending or confirmed), its
 * recovery codes and its trusted devices. A step-up is keyed by a session
 * the erasure already ended, and expires on its own.
 */
async function endForDeleted(runtime: Runtime, userId: string): Promise<void> {
  await runtime.store.deleteTrustedDevices(userId);
  await runtime.store.replaceRecoveryCodes(userId, []);
  await runtime.store.deleteFactor(userId);
}

/**
 * What a disabled account loses here: its trusted devices (again, failing
 * `disable` this time when the store does) and a pending enrolment, which
 * would otherwise let a session minted after `enable` finish setting up a
 * secret chosen before. A confirmed factor stays, like the password.
 */
async function endForDisabled(runtime: Runtime, userId: string): Promise<void> {
  await runtime.store.deleteTrustedDevices(userId);

  const factor = await runtime.store.findFactor(userId);

  if (factor && !factor.confirmed) await runtime.store.deleteFactor(userId);
}

/** A session whose `twoFactorStanding` another hook replaced: refused, and logged for the operator. */
function standingNotOurs(runtime: Runtime, user: AuthUser): HookResult {
  runtime.core.logger.error(
    'twoFactor: a sessionAttributes hook replaced twoFactorStanding; the session is refused',
    { userId: user.id },
  );

  return refuse('two_factor_standing_replaced', 'forbidden');
}

async function enforce(
  runtime: Runtime,
  user: AuthUser,
  via: IssueVia,
  reissueOf: StoredSession<unknown> | undefined,
): Promise<HookResult> {
  if (PASSES_ENFORCEMENT.has(via)) return undefined;

  const factor = await runtime.store.findFactor(user.id);

  if (factor?.confirmed === true)
    return reissueOf && (await provedFactor(runtime, reissueOf, factor))
      ? undefined
      : refusedWithoutFactor(via);

  // With `enforcement`, a required user without a factor still gets a
  // session: validation confines it (grace, then enrollment-only).
  if (!runtime.settings.enforcement && (await runtime.settings.required({ user })))
    return refusedWithoutFactor(via);

  return undefined;
}

/**
 * Whether the live session an app's own re-issue replaces is let through:
 * created after the factor's enrollment window closed, or holding a step-up
 * of its own still open. Sessions carry no record of how they began, so this
 * is NOT a proof that the session descends from a proof of the factor. Two
 * known ways an unproved session passes:
 * - a session from before the enrollment that one of the core's re-issues
 *   (sign out of other devices, re-authentication, email verified) renewed
 *   after the window gets a new `createdAt`;
 * - a password login that read the factor as still pending, during the
 *   enrollment, and minted its session after the window, without a challenge.
 * Turning the factor on with `revokeOtherSessions: true` ends both.
 */
async function provedFactor(
  runtime: Runtime,
  session: StoredSession<unknown>,
  factor: StoredTotpFactor,
): Promise<boolean> {
  if (session.createdAt >= factor.createdAt + runtime.settings.enrollmentWindowMs) return true;

  return hasStepUp(runtime, session);
}

const refusedWithoutFactor = (via: IssueVia): HookResult =>
  refuse(`second_factor_required:${via}`, 'second_factor_required');

/** A proof with the request, for a user with a confirmed factor; nothing for one without. */
async function demandProof(
  runtime: Runtime,
  user: AuthUser,
  secondFactor: string | undefined,
  meta: RequestMeta,
  action: string,
): Promise<HookResult> {
  const factor = await runtime.store.findFactor(user.id);

  if (factor?.confirmed !== true) return undefined;
  if (!secondFactor) return refuse(`${action}_second_factor_missing`, 'second_factor_required');

  const limited = await limitIp(runtime, meta);

  if (limited) return refuse(limited.reason, limited.code);

  const check = await checkProof(runtime, {
    userId: user.id,
    account: factorAccount(user.id),
    proof: parseProof(secondFactor),
    blocked: null,
    meta,
  });

  if (!check.ok) return refuse(`${action}_second_factor_${check.reason}`, 'invalid_second_factor');

  await runtime.core.emit(
    { type: 'two_factor.verified', userId: user.id, data: { method: check.kind, action } },
    meta,
  );

  return undefined;
}

/** A step-up already in this session, or a proof with the request. */
async function demandStepUp(
  runtime: Runtime,
  user: AuthUser,
  session: StoredSession<unknown>,
  secondFactor: string | undefined,
  meta: RequestMeta,
  action: string,
): Promise<HookResult> {
  if (await hasStepUp(runtime, session)) return undefined;

  return demandProof(runtime, user, secondFactor, meta, action);
}
