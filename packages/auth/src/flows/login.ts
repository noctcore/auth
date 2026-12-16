/**
 * Password login.
 *
 * Every refusal after the captcha and the door limit answers
 * `invalid_credentials`: an unknown address, a wrong password, a locked
 * account and an account a hook refused all look the same, and known and
 * unknown addresses do the same work (the lockout counters are keyed on the
 * address, and an unknown address pays for a full password verify). The one
 * opt-in exception is `throttle.lockout.revealLocked`, which answers
 * `account_locked` for a locked address, known or not, after the same work.
 *
 * Order matters:
 * 1. the lockout gate reserves an attempt BEFORE the password is checked, so
 *    parallel guesses cannot overrun the budget;
 * 2. the revocation epoch is read BEFORE the password hash, so a password
 *    change that lands during the login invalidates the session it mints;
 * 3. a second-factor plugin can turn the login into a challenge, carrying the
 *    epoch along, and finish it through `issueSession` later; the
 *    `beforeSessionCreate` hooks run before any challenge is made, so an
 *    account they refuse never learns its password was right;
 * 4. the correct password is credited to the throttle (and rehashed) only
 *    once no hook refused the account: a refusal counts as a wrong password,
 *    so the lockout's next answer cannot tell the two apart;
 * 5. a locked account still pays for the password verify, and the lock notice
 *    (audit row and owner mail) runs off the response path;
 * 6. a disabled account (`auth.accounts.disable`) with a correct password is
 *    refused like a wrong one, its state read for every address after the
 *    epoch; only `accounts.revealDisabled` answers `account_disabled`, and
 *    only from the issue, after the password and any second factor proved
 *    correct (an account with a factor is challenged like an enabled one);
 * 7. a hasher whose bound on verifies at once is full for the stored hash
 *    (`migratingHasher`, for an imported hash) answers `rate_limited` before
 *    the IP's daily budget or the lockout gate is touched, so nothing is
 *    counted; a sign-in with a valid trusted-device cookie for the account
 *    takes a place from the hasher's small reserve instead, so a flood does
 *    not refuse the owner's trusted device while that reserve lasts;
 * 8. the opt-in breach check at login (`password.breachCheckAtLogin`) starts
 *    last, only for a login that answers with a challenge or a session, and
 *    runs off the response path: it never refuses or slows a sign-in.
 *
 * Every issued session carries a trusted-device cookie (`session.deviceCookie`),
 * minted in `issueSession`, so never before the last factor. Presenting it on a
 * later login lets a correct password through an account lock (see throttle/throttle.ts).
 */
import { checkBreachAtLogin } from './breach-at-login';
import { sendLockNotice } from './lock-notice';
import { rehash } from './rehash';
import { publicUser } from './settings';
import type { AuthCore } from '../core/auth-core';
import { DISABLED_REASON } from '../core/hooks';
import type { IssuedSession } from '../core/plugin-context';
import type { VerifyAdmission } from '../password/hasher';
import { NO_SUCH_USER_ID, type AuthUser } from '../ports/stores';
import { fail, ok, type AuthFailure, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';
import { accountKey } from '../throttle/counter-keys';
import type { LoginGate, NewLock } from '../throttle/rules';

export interface LoginInput {
  readonly email: string;
  readonly password: string;
  readonly rememberMe?: boolean;
  readonly captchaToken?: string;
  /** The value of the trusted-device cookie, if the request carried one (`auth.readDeviceToken`). */
  readonly deviceToken?: string | null;
  readonly meta: RequestMeta;
}

export type LoginOutcome<A> =
  | { readonly kind: 'session'; readonly session: IssuedSession<A> }
  | { readonly kind: 'challenge'; readonly challenge: string; readonly methods: readonly string[] };

type Credential = { readonly id: string; readonly email: string } | null;

/** The audit reason of a sign-in refused because the hasher's verify queue was full. */
const VERIFY_QUEUE_FULL = 'verify_queue_full';

export async function login<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: LoginInput,
): Promise<AuthResult<LoginOutcome<A>>> {
  const { meta } = input;
  const rememberMe = input.rememberMe ?? false;
  const captcha = await core.checkCaptcha('login', input.captchaToken, meta);

  if (captcha) {
    await core.emit({ type: 'login.failure', reason: captcha.reason }, meta);

    return captcha;
  }

  const ipKey = core.throttle.ipKey(meta.ip);
  const limited = await core.rateLimit('login', ipKey, meta);

  if (limited) return limited;

  const parsed = core.parseEmail(input.email);

  if (!parsed.ok) {
    await core.emit({ type: 'login.failure', reason: parsed.reason }, meta);

    return fail('invalid_credentials', parsed.reason);
  }

  const email = parsed.value;

  // Known and unknown addresses, locked or not, make the same store calls and
  // pay for the same password verify.
  const account = accountKey(email);
  const found = await core.findCredentialByEmail(email);
  const epoch = await core.sessions.readEpoch(found?.id ?? NO_SUCH_USER_ID);
  const credential = await core.users.findCredentialById(found?.id ?? NO_SUCH_USER_ID);
  // After the epoch: a disable that lands after this read is ended at mint.
  const disabled = await core.isAccountDisabled(credential?.id ?? NO_SUCH_USER_ID);
  const deviceId = core.verifyDevice(credential?.id ?? NO_SUCH_USER_ID, epoch, input.deviceToken);

  // A place under the hasher's bound on verifies at once (`migratingHasher`,
  // for an imported hash), taken before any budget is reserved: with none,
  // the answer is the login rate limit's, and as no budget was touched the
  // refused attempt is not counted, so a correct password refused here costs
  // its owner nothing. Unbounded hashes (the current format, an unknown
  // address) take no place and are never refused here. The cookie was
  // checked above against this account and its epoch, so only the owner's
  // device (or a copy of its cookie) gets the hasher's reserve of places: a
  // flood that fills the bound does not refuse the owner's trusted device
  // while the reserve lasts (it is shared by every account).
  const admission = core.admitPasswordVerify(
    credential?.passwordHash,
    input.password,
    deviceId !== null,
  );

  if (admission === null) {
    await emitFailure(core, credential, VERIFY_QUEUE_FULL, meta);

    return fail('rate_limited', VERIFY_QUEUE_FULL, { retryAfterSeconds: 1 });
  }

  const { daily, gate, verified } = await gateAndVerify(
    core,
    { account, ipKey, deviceId, credential, password: input.password, admission },
    meta,
  ).finally(() => admission?.cancel());

  if (!gate) {
    await emitFailure(core, credential, 'ip_daily_budget', meta);

    return fail('invalid_credentials', 'ip_daily_budget');
  }

  if (!gate.allowed) {
    notifyLock(core, credential, gate.newLock, meta);

    await emitFailure(core, credential, gate.reason, meta);

    return gateRefusal(core, gate);
  }

  if (!credential || !verified) {
    // A device token lets only a correct password through a lock; a wrong one
    // counts against the devices' shared failures and the account-wide budget.
    if (gate.viaDevice) {
      const { newLock } = await core.throttle.deviceFailed(account, credential?.id);

      notifyLock(core, credential, newLock, meta);
    }

    const reason = !credential
      ? 'unknown_user'
      : credential.passwordHash
        ? 'wrong_password'
        : 'no_password';

    await emitFailure(core, credential, reason, meta);

    return fail('invalid_credentials', reason);
  }

  // A disabled account with its correct password does what a wrong password
  // does: the same audit row, the attempt the gate reserved stays spent.
  // With `accounts.revealDisabled` the login goes on like any other: an
  // account with a second factor gets its challenge, and the issue names the
  // state (`account_disabled`) only once every factor proved correct.
  if (disabled && !core.revealDisabled) {
    await emitFailure(core, credential, DISABLED_REASON, meta);

    return refusedAsWrong(
      core,
      credential,
      account,
      gate,
      fail('invalid_credentials', DISABLED_REASON),
      meta,
    );
  }

  // A frozen view, id and email pinned: a `loginChallenge` hook can change
  // neither for the hooks after it, nor for the session issued below.
  const view = core.readOnlyUser(publicUser(credential), 'login');

  if (!view.ok) {
    // No user id on the row: the store's id may not be text.
    await emitFailure(core, null, view.reason, meta);

    return refusedAsWrong(
      core,
      credential,
      account,
      gate,
      fail('invalid_credentials', view.reason),
      meta,
    );
  }

  const user = view.value;

  const issue = { via: 'password', meta, rememberMe, epoch } as const;

  // Only once no hook refuses the account does the correct password count as
  // one: before that, a refusal must leave the throttle exactly as a wrong
  // password does, or the lockout's next answer would tell the two apart.
  // The hash stored once the login is done: the rehash below may replace it.
  let storedHash = credential.passwordHash;

  const credit = async (): Promise<void> => {
    await core.throttle.loginSucceeded(account, meta.ip, gate.viaDevice ? deviceId : null);
    // Never throws: a refund the store cannot take leaves the slot counted.
    await daily.refund();

    if (credential.passwordHash && core.hasher.needsRehash(credential.passwordHash))
      storedHash = await rehash(core, credential.id, credential.passwordHash, input.password, meta);
  };

  // The last step of a login that answers with a challenge or a session: the
  // password proved correct and no hook refused the account
  // (flows/breach-at-login.ts). Off the response path.
  const checkBreach = (): void => {
    checkBreachAtLogin(
      core,
      { id: credential.id, email: credential.email, passwordHash: storedHash },
      input.password,
      meta,
    );
  };

  // With a challenge plugin, the hooks refuse before any challenge hook runs:
  // a refused account never sees a challenge that says the password was
  // right, and no challenge is written for it.
  if (core.hooks.loginChallenge.length > 0) {
    const refused = await core.refuseBeforeChallenge(user, issue);

    if (refused) return refusedAsWrong(core, credential, account, gate, refused, meta);
  }

  for (const hook of core.hooks.loginChallenge) {
    const challenge = await hook({ user, rememberMe, epoch, meta });

    if (!challenge) continue;

    await credit();

    // No device cookie yet: it comes with the session, after every factor.
    const methods = challenge.methods.join(',');

    await core.emit({ type: 'login.challenge', userId: user.id, data: { methods } }, meta);
    checkBreach();

    return ok({ kind: 'challenge', challenge: challenge.challenge, methods: challenge.methods });
  }

  const issued = await core.issueAfterPassword(user, issue, credit);

  if (!issued.ok)
    return issued.credited ? issued : refusedAsWrong(core, credential, account, gate, issued, meta);

  await core.emit({ type: 'login.success', userId: user.id }, meta);
  checkBreach();

  return ok({ kind: 'session', session: issued.value });
}

/**
 * The IP's daily budget, the lockout gate and the password verify, in that
 * order, the verify in the place `admission` holds. Every path pays for the
 * verify, a refused gate included.
 */
async function gateAndVerify<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  attempt: {
    readonly account: string;
    readonly ipKey: string;
    readonly deviceId: string | null;
    readonly credential: { readonly id: string; readonly passwordHash: string | null } | null;
    readonly password: string;
    readonly admission: VerifyAdmission | undefined;
  },
  meta: RequestMeta,
) {
  const { account, credential } = attempt;
  // The client IP's failure budget across every account (`login-daily`): a
  // slot is reserved here and handed back only by a correct password. Spent,
  // it refuses before the account's own budgets, so a caller past it cannot
  // lock anyone out, and answers like a wrong password after the same verify.
  const daily = await core.reserveRateLimit('login-daily', attempt.ipKey, meta);

  const gate = daily.refusal
    ? null
    : await core.throttle.gateLogin(account, meta.ip, attempt.deviceId, credential?.id);

  const verified = await core.verifyPassword(
    credential?.passwordHash,
    attempt.password,
    attempt.admission,
  );

  return { daily, gate, verified };
}

/**
 * A correct password a hook refused, counted as a wrong one: the attempt the
 * gate reserved stays spent and a device token's shared failures grow, as
 * after a wrong password. The hook's refusal is the answer.
 */
async function refusedAsWrong<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  credential: NonNullable<Credential>,
  account: string,
  gate: Extract<LoginGate, { allowed: true }>,
  refusal: AuthFailure,
  meta: RequestMeta,
): Promise<AuthFailure> {
  if (gate.viaDevice) {
    const { newLock } = await core.throttle.deviceFailed(account, credential.id);

    notifyLock(core, credential, newLock, meta);
  }

  return refusal;
}

/** The audit row of a refused login; the user id only when the address belongs to an account. */
async function emitFailure<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  credential: Credential,
  reason: string,
  meta: RequestMeta,
): Promise<void> {
  await core.emit(
    { type: 'login.failure', ...(credential ? { userId: credential.id } : {}), reason },
    meta,
  );
}

/**
 * The answer to a refused gate: `invalid_credentials`, or with `revealLocked`
 * and a refusal that is the account's lock, `account_locked` (with
 * `retryAfterSeconds` unless the lock is permanent).
 */
export function gateRefusal<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  gate: Extract<LoginGate, { allowed: false }>,
): AuthFailure {
  if (!core.throttle.revealLocked || !gate.lock) return fail('invalid_credentials', gate.reason);
  if ('permanent' in gate.lock) return fail('account_locked', gate.reason);

  const retryAfterSeconds = Math.max(1, Math.ceil((gate.lock.until - core.clock.now()) / 1000));

  return fail('account_locked', gate.reason, { retryAfterSeconds });
}

/** A new lock's notice, off the response path so a known account answers no slower. */
function notifyLock<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  credential: Credential,
  newLock: NewLock | undefined,
  meta: RequestMeta,
): void {
  if (!newLock || !credential) return;

  void sendLockNotice(core, credential, newLock, meta, true);
}
