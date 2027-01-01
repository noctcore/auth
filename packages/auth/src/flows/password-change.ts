/**
 * Flows that prove the current password of a signed-in user: re-authenticating
 * (a step-up before a sensitive action) and changing the password. By default
 * each attempt spends login's lockout budget, so guesses through login and
 * both doors add up (see `proveCurrentPassword`); with
 * `throttle.lockout.sessionProofs: 'door'` only the door's own limit counts,
 * so a stolen session cannot lock the owner out of sign-in by guessing
 * passwords at these two doors (`proveAtDoor`). Wrong second-factor codes at a
 * step-up are another budget: they still lock the factor and count toward the
 * permanent tier.
 *
 * Both take a session whose account owes an action (`auth.accounts.requireAction`):
 * re-authenticating proves the password and re-issues a session that is
 * confined the same way, so it widens nothing. A change is refused with
 * `action_required` unless `change-password` is among the actions; then it
 * also refuses the current password as the new one (`password_unchanged`),
 * ends every other session, takes the action off and re-issues this session,
 * in that order. A change whose sessions could not be ended keeps the action.
 */
import { sendLockNotice } from './lock-notice';
import { gateRefusal } from './login';
import { permanentLockRefusal } from './permanent-lock';
import { closeAfterWrite, writePasswordHash } from './password-write';
import { BUILT_IN_ACTIONS, clearFinishedAction } from './pending-actions';
import { publicUser } from './settings';
import { actionsRefusal, type AuthCore } from '../core/auth-core';
import { DISABLED_REASON, firstRefusal } from '../core/hooks';
import { normalizePassword } from '../password/policy';
import type { IssuedSession } from '../core/plugin-context';
import { mailMeta } from '../ports/mail';
import type { AuthUser, StoredSession, WithPasswordHash } from '../ports/stores';
import { sha256Hex } from '../crypto/hash';
import { fail, ok, type AuthFailure, type AuthResult } from '../shared/errors';
import type { NormalizedEmail } from '../shared/email';
import type { RequestMeta } from '../shared/meta';
import { accountKey } from '../throttle/counter-keys';

/**
 * Proves the password again and re-issues the session with a fresh
 * `authenticatedAt`. The attempt spends login's lockout budget. The session
 * it ends is reported to `onSessionsRevoked` (reason `reauthenticate`)
 * right after the revoke, whether or not the reissue then succeeds.
 */
export async function reauthenticate<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: { session: StoredSession<A>; password: string; meta: RequestMeta },
): Promise<AuthResult<IssuedSession<A>>> {
  const live = await core.confirmLiveSession(input.session);

  if (!live) return fail('session_expired', 'session_not_active');

  const proved = await proveCurrentPassword(
    core,
    live,
    input.password,
    input.meta,
    'reauthenticate',
  );

  if (!proved.ok) return proved;

  const ended = await core.sessions.revoke(live.userId, [live.id]);

  // Audited and reported before the reissue, so the end is on record and the
  // app hears of it even when a hook or the store then refuses the new
  // session (no other row says the old one is gone). A throwing hook is logged
  // inside `notifyRevoked` and cannot fail the step-up.
  if (ended.length > 0) {
    await core.emit(
      { type: 'session.revoked', userId: live.userId, reason: 'reauthenticate' },
      input.meta,
    );

    await core.notifyRevoked(live.userId, ended, 'reauthenticate');
  }

  return core.issueSession(proved.value.user, {
    via: 'reauthenticate',
    meta: input.meta,
    inherit: live,
    epoch: live.epoch,
  });
}

export async function changePassword<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: {
    session: StoredSession<A>;
    currentPassword: string;
    newPassword: string;
    secondFactor?: string;
    meta: RequestMeta;
  },
): Promise<AuthResult<IssuedSession<A>>> {
  const { meta } = input;
  // Read live before anything is written or revoked: only a session that is
  // still active can be the one this change re-issues.
  const session = await core.confirmLiveSession(input.session);

  if (!session) return fail('session_expired', 'session_not_active');

  // Before the password is proved: an account that owes another action
  // spends no attempt here.
  const pending = await core.pendingActions(session.userId);
  const owed = actionsRefusal(pending, BUILT_IN_ACTIONS.changePassword);

  if (owed) return changeRefused(core, session.userId, owed, meta);

  const proved = await proveCurrentPassword(
    core,
    session,
    input.currentPassword,
    meta,
    'password-change',
  );

  if (!proved.ok) return proved;

  // A change the account owes must change it. Checked once the current
  // password proved correct, so this tells the caller nothing new.
  const forced = pending.includes(BUILT_IN_ACTIONS.changePassword);

  if (forced && (await sameAsCurrent(core, proved.value.passwordHash, input)))
    return changeRefused(
      core,
      session.userId,
      fail('password_unchanged', 'password_same_as_current'),
      meta,
    );

  // Frozen views, id and email pinned: no hook can steer a later hook's
  // check (a step-up on the session, a factor of the user) or the write
  // after the hooks at another account or session.
  const userView = core.readOnlyUser(proved.value.user, 'password-change');

  if (!userView.ok) return changeRefused(core, session.userId, userView, meta);

  const user = userView.value;
  const sessionView = core.readOnlySession(session, 'password-change');

  if (!sessionView.ok) return changeRefused(core, session.userId, sessionView, meta);

  // The new password is checked before the hooks, so one the policy refuses
  // does not spend what a hook asked for (a second factor's code, say).
  const hashed = await core.hashNewPassword(input.newPassword, meta);

  if (!hashed.ok) {
    await core.emit(
      { type: 'password.change_failed', userId: user.id, reason: hashed.reason },
      meta,
    );

    return hashed;
  }

  const refusal = await firstRefusal(core.hooks.beforePasswordChange, {
    user,
    session: sessionView.value,
    secondFactor: input.secondFactor,
    meta,
  });

  if (refusal) {
    await core.emit(
      { type: 'password.change_failed', userId: user.id, reason: refusal.reason },
      meta,
    );

    return fail(refusal.code, refusal.reason);
  }

  // Every reset link and ticket dies before the write (password-write.ts).
  let written: boolean;

  try {
    // A compare-and-set on the hash just verified and the address the
    // account had: an email revert that moved the account back and removed
    // the password while this change hashed makes the write refuse, instead
    // of setting the new password on the recovered account (and re-issuing
    // a session the revert ended).
    written = await writePasswordHash(core, user.id, hashed.value, 'password-change', {
      expected: proved.value.passwordHash,
      email: user.email as NormalizedEmail,
      // Only over the same password rehashed: a newer password the owner set
      // while this change hashed stands, and this change is refused.
      retryOver: (hash) => core.verifyPassword(hash, input.currentPassword),
    });
  } catch (error) {
    // The account was not seen holding the new hash (a write that committed
    // and then threw is read back and goes on below), so the password may or
    // may not have changed: every session, this one included, was ended in
    // case it did.
    await core.emit(
      { type: 'password.change_failed', userId: user.id, reason: 'write_failed' },
      meta,
    );

    throw error;
  }

  if (!written) {
    await core.emit(
      { type: 'password.change_failed', userId: user.id, reason: 'write_refused' },
      meta,
    );

    return fail('session_expired', 'write_refused');
  }

  // Stricter than the auth guide's "offer it": every session ends, the
  // current one is re-issued, and the change is mailed to the owner.
  // The sessions end even when the sweep fails; a failure of either is
  // thrown once the owner has been told (password-write.ts).
  const closed = await closeAfterWrite(core, user.id, 'password-change');

  await core.emit({ type: 'password.changed', userId: user.id }, meta);

  core.mail({
    type: 'password-changed',
    to: user.email,
    userId: user.id,
    at: new Date(core.clock.now()),
    ...mailMeta(meta),
  });

  // Only a change the account owed when this flow read its actions takes
  // `change-password` off: one required after that read was never checked
  // against the current password. It fails closed: when ending the other
  // sessions threw, the action stays and the change throws. A sweep of the
  // reset links that failed while the sessions did end still clears it (a
  // link goes to the owner's mailbox, and a reset never clears the action).
  // Cleared before the session is re-issued, so the new one owes nothing.
  // Never throws: a store that cannot take it off leaves it pending.
  if (forced && !closed.revokeFailed)
    await clearFinishedAction(core, user.id, BUILT_IN_ACTIONS.changePassword, meta);

  if (closed.failed) throw closed.error;

  return core.issueSession(user, { via: 'password-change', meta, inherit: session });
}

/**
 * Whether the new password is the current one: the same text once
 * normalised, or any password the current hash accepts (a legacy hash that
 * reads only part of it, say).
 */
async function sameAsCurrent<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  currentHash: string,
  input: { readonly currentPassword: string; readonly newPassword: string },
): Promise<boolean> {
  if (normalizePassword(input.newPassword) === normalizePassword(input.currentPassword))
    return true;

  return core.verifyPassword(currentHash, input.newPassword);
}

/** The audit row of a password change refused before its hooks, and the refusal. */
async function changeRefused<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  failure: AuthFailure,
  meta: RequestMeta,
): Promise<AuthFailure> {
  await core.emit({ type: 'password.change_failed', userId, reason: failure.reason }, meta);

  return failure;
}

/** The proved user, and the hash the password was verified against (what a change writes over). */
interface ProvedPassword<U> {
  readonly user: U;
  readonly passwordHash: string;
}

/**
 * Each attempt reserves a slot in login's lockout budget BEFORE the verify,
 * through the same gate and keys as login (`Throttle.gateLogin`): the
 * per (account, IP) and account-wide budgets while the account is unlocked,
 * so guesses through login and both doors add up. Under a lock the live
 * session stands in for a trusted device: the attempt reserves a slot in
 * the session's own budget and in the budget shared by every trusted device
 * of the account (5 per 15 min by default), so the owner can still step up
 * under a lock an outsider set, while a stolen session gets no more checks
 * than a stolen device cookie would at login. Refusals answer like login's
 * (`invalid_credentials`, or `account_locked` with `revealLocked`) after the
 * same password verify, so a spent budget and a wrong password take the same
 * work. The per-door rate limit still applies first. With
 * `sessionProofs: 'door'` the lockout is left out entirely (`proveAtDoor`).
 */
async function proveCurrentPassword<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  session: StoredSession<A>,
  password: string,
  meta: RequestMeta,
  door: 'password-change' | 'reauthenticate',
): Promise<AuthResult<ProvedPassword<U>>> {
  const limited = await core.rateLimit(door, session.userId, meta);

  if (limited) return limited;

  const locked = await permanentLockRefusal(core, session.userId, 'session');

  if (locked) return locked;

  const credential = await core.users.findCredentialById(session.userId);

  if (!credential) return fail('session_expired', 'user_missing');
  if (await core.isAccountDisabled(credential.id)) return fail('session_expired', DISABLED_REASON);
  if (!credential.passwordHash) return fail('password_not_set', 'no_password');

  if (core.throttle.sessionProofs === 'door')
    return proveAtDoor(core, credential, credential.passwordHash, password, meta, door);

  const account = accountKey(credential.email);
  const deviceId = sessionDeviceId(session.id);
  const gate = await core.throttle.gateLogin(account, meta.ip, deviceId, credential.id);
  const correct = await core.verifyPassword(credential.passwordHash, password);

  if (!gate.allowed) {
    if (gate.newLock) await sendLockNotice(core, credential, gate.newLock, meta);

    await emitChangeFailed(core, credential.id, `${gate.reason}:${door}`, meta);

    return gateRefusal(core, gate);
  }

  if (!correct) {
    // Under a lock a wrong password keeps its device slots and also counts
    // against the account-wide budget; otherwise the gate already counted it.
    if (gate.viaDevice) {
      const { newLock } = await core.throttle.deviceFailed(account, credential.id);

      if (newLock) await sendLockNotice(core, credential, newLock, meta);
    }

    await emitChangeFailed(core, credential.id, `wrong_password:${door}`, meta);

    return fail('invalid_credentials', 'wrong_password');
  }

  await core.throttle.loginSucceeded(account, meta.ip, gate.viaDevice ? deviceId : null);

  // The caller holds a session from a completed sign-in, so a correct password
  // here is not a step toward one: with `countSuccesses` false its slot comes
  // back now. A device slot was handed back above, and owed nothing.
  if (!gate.viaDevice) await core.throttle.refundSuccess(account);

  return ok({ user: publicUser(credential), passwordHash: credential.passwordHash });
}

/**
 * `sessionProofs: 'door'`: the door's per-user limit (checked by the caller)
 * is the only budget. No lockout counter is read or written, so a wrong
 * password cannot lock the owner out of sign-in or climb the permanent tier,
 * and a temporary lock does not refuse a correct one. The verify is the same
 * work either way. Nothing tells the owner: with no lock there is no lock
 * mail, and a wrong guess is only the `password.change_failed` event, which
 * an app watches if it wants to alert anyone.
 */
async function proveAtDoor<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  credential: WithPasswordHash<U>,
  hash: string,
  password: string,
  meta: RequestMeta,
  door: 'password-change' | 'reauthenticate',
): Promise<AuthResult<ProvedPassword<U>>> {
  if (!(await core.verifyPassword(hash, password))) {
    await emitChangeFailed(core, credential.id, `wrong_password:${door}`, meta);

    return fail('invalid_credentials', 'wrong_password');
  }

  return ok({ user: publicUser(credential), passwordHash: hash });
}

/**
 * The trusted-device id a live session stands in for under a lock. Hashed,
 * so the counter store never holds a session's store key.
 */
function sessionDeviceId(sessionId: string): string {
  return sha256Hex(`session-device:${sessionId}`);
}

async function emitChangeFailed<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  reason: string,
  meta: RequestMeta,
): Promise<void> {
  await core.emit({ type: 'password.change_failed', userId, reason }, meta);
}
