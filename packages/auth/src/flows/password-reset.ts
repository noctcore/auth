/**
 * Completing a password reset, and checking a reset link before it is used.
 *
 * Applying a reset (from a link, or from the ticket a verified code was
 * exchanged for) peeks the token first, so a password that fails the policy
 * does not burn it, then checks the new password against the policy (before
 * the hooks, so a refused password spends nothing a hook asked for), runs the
 * hooks and only then hashes (so a refusal costs no hash, like a dead link),
 * then consumes it atomically, so of two
 * concurrent resets exactly one writes. Every outstanding reset token is voided
 * before the write (password-write.ts). A completed reset revokes every
 * session, lifts the lockout (the mailbox was proved) and, by default, marks
 * the address verified; once the password is written, a failure to lift the
 * lock or mark the address is logged and the reset still answers ok.
 *
 * Every link, code and ticket names the address it was mailed to, and is
 * refused (as a dead link, audited as `address_changed`) once the account has
 * left that address: a reset job that looked the account up before an email
 * change or a revert finished can still mint and mail a link to the old
 * address, and no token sweep sees it. A token that names no address (one
 * issued before this binding) is refused too (`address_missing`).
 *
 * An app that changes the account in its own code in a way that must end a
 * pending reset (an email change it runs itself, an admin moving the account
 * to a new address, a support "secure this account" action) voids the links,
 * codes and tickets with `revokePasswordResets`: a link mailed to an address
 * the account no longer uses would let whoever reads that mailbox take it.
 */
import { afterPasswordWrite, closeAfterWrite, writePasswordHash } from './password-write';
import {
  PURPOSE,
  publicUser,
  RESET_PURPOSES,
  resetAddress,
  resetAddressRefusal,
  type FlowSettings,
} from './settings';
import type { AuthCore } from '../core/auth-core';
import { DISABLED_REASON } from '../core/hooks';
import { mailMeta } from '../ports/mail';
import type { AuthUser } from '../ports/stores';
import type { NormalizedEmail } from '../shared/email';
import { fail, ok, type AuthErrorCode, type AuthFailure, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';
import { accountKey } from '../throttle/counter-keys';

/** Exchanges a correct reset code for a short-lived ticket that `resetPassword` accepts. */
export async function verifyPasswordResetCode<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { email: string; code: string; meta: RequestMeta },
): Promise<AuthResult<{ ticket: string; expiresAt: number }>> {
  const { meta } = input;
  const limited = await core.rateLimit('password-reset-code', core.throttle.ipKey(meta.ip), meta);

  if (limited) return limited;

  const email = core.normalizeEmail(input.email);

  // Guesses are also counted per address, whether or not it has an account or
  // a code outstanding, so spreading guesses over many IPs does not help.
  const perAddress = await core.rateLimit(
    'password-reset-code-address',
    accountKey(email ?? input.email),
    meta,
  );

  if (perAddress) return perAddress;

  const user = await core.findCredentialByEmail(email ?? ('' as NormalizedEmail));

  // In `link` mode the row holds the link's hash, so no code can match it, and
  // a code check must not count an attempt against it (at the cap the row, and
  // the user's mailed link, would be removed). Checked as for no account: the
  // same work, an unknown code, the row untouched.
  const redemption = await core.tokens.redeemCode(
    PURPOSE.passwordReset,
    settings.reset.kind === 'link' ? null : (user?.id ?? null),
    input.code,
    settings.reset.maxAttempts,
  );

  if (redemption.status !== 'valid') {
    await core.emit(
      {
        type: 'password.reset_code_failed',
        ...(redemption.status === 'unknown' ? {} : { userId: redemption.namedUserId }),
        reason: redemption.status,
      },
      meta,
    );

    return fail('invalid_token', `reset_code_${redemption.status}`);
  }

  // The code names the address it was mailed to; the ticket carries it on.
  // (A valid redemption always names the account the address found.)
  const refusal = !user
    ? 'user_missing'
    : (resetAddressRefusal(redemption.data, user) ??
      ((await core.isAccountDisabled(user.id)) ? DISABLED_REASON : null));

  if (!user || refusal) {
    const reason = refusal ?? 'user_missing';

    await core.emit(
      { type: 'password.reset_code_failed', userId: redemption.userId, reason },
      meta,
    );

    return fail('invalid_token', `reset_code_${reason}`);
  }

  const ticket = await core.tokens.issueLink(
    PURPOSE.passwordResetTicket,
    redemption.userId,
    settings.reset.ticketTtlMs,
    resetAddress(user),
  );

  await core.emit({ type: 'password.reset_code_verified', userId: redemption.userId }, meta);

  return ok({ ticket: ticket.token, expiresAt: ticket.expiresAt });
}

/**
 * A live reset link (or ticket), as `inspectPasswordReset` found it. Anyone
 * holding the link sees it, so it names the account by id and address only,
 * never the rest of your user type.
 */
export interface PasswordResetInspection {
  /** The account the link resets. */
  readonly userId: string;
  /** Its address, for "choose a new password for ada@example.com". */
  readonly email: string;
  /** When the link (or ticket) stops working, in ms since the epoch. */
  readonly expiresAt: number;
  /**
   * `resetPassword` will refuse this reset without a `secondFactor`: show the
   * code field with the new password. From the `passwordResetRequirements`
   * hooks (the two-factor plugin answers it for a confirmed factor).
   */
  readonly secondFactorRequired: boolean;
}

/**
 * Checks a reset link (a ticket in code mode) when the reset page loads,
 * without spending it and without mailing anything: an unknown, expired or
 * spent link gets its own page, and an account whose reset will ask for a
 * second factor gets the code field up front. Counted on the same
 * `password-reset` door as `resetPassword`, so checking a link gives no more
 * guesses than applying it. Unknown, expired and spent links answer the same
 * `invalid_token`.
 */
export async function inspectPasswordReset<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { token: string; meta: RequestMeta },
): Promise<AuthResult<PasswordResetInspection>> {
  const { meta } = input;
  const limited = await core.rateLimit('password-reset', core.throttle.ipKey(meta.ip), meta);

  if (limited) return limited;

  const peek = await core.tokens.peekLink(resetPurpose(settings), input.token);

  if (peek.status !== 'valid')
    return inspectFailed(
      core,
      peek.status === 'unknown' ? undefined : peek.namedUserId,
      peek.status,
      meta,
    );

  const found = await core.users.findById(peek.userId);

  if (!found) return inspectFailed(core, peek.userId, 'user_missing', meta);

  if (await core.isAccountDisabled(found.id))
    return inspectFailed(core, peek.userId, DISABLED_REASON, meta);

  const moved = resetAddressRefusal(peek.data, found);

  if (moved) return inspectFailed(core, peek.userId, moved, meta);

  // A frozen view, id and email pinned: what every hook reads and the answer uses.
  const view = core.readOnlyUser(found, 'password-reset-inspect');

  if (!view.ok) return inspectFailed(core, peek.userId, view.reason, meta);

  const user = view.value;

  let secondFactorRequired = false;

  for (const hook of core.hooks.passwordResetRequirements) {
    const needs = await hook({ user });

    if (needs && 'refuse' in needs)
      return inspectFailed(core, user.id, needs.reason, meta, needs.code);

    if (needs?.secondFactor === true) secondFactorRequired = true;
  }

  await core.emit({ type: 'password.reset_inspected', userId: user.id }, meta);

  return ok({
    userId: user.id,
    email: user.email,
    expiresAt: peek.expiresAt,
    secondFactorRequired,
  });
}

/**
 * Voids every reset link, code and ticket the account has outstanding, and
 * nothing else: a pending email change, a revert link and a verification link
 * stay live. Never mails and never fails for an account with nothing to void,
 * so it is safe to call on every change your own code makes. Answers whether
 * a live reset token was removed, and writes `password.reset_revoked` only then.
 */
export async function revokePasswordResets<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: { userId: string; meta?: RequestMeta },
): Promise<{ revoked: boolean }> {
  const live = await Promise.all(
    RESET_PURPOSES.map((purpose) => core.tokens.findLive(purpose, input.userId)),
  );

  await core.tokens.revokeAll(input.userId, RESET_PURPOSES);

  const revoked = live.some((token) => token !== null);

  if (revoked)
    await core.emit({ type: 'password.reset_revoked', userId: input.userId }, input.meta);

  return { revoked };
}

export async function resetPassword<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { token: string; password: string; secondFactor?: string; meta: RequestMeta },
): Promise<AuthResult<void>> {
  const { meta } = input;
  const limited = await core.rateLimit('password-reset', core.throttle.ipKey(meta.ip), meta);

  if (limited) return limited;

  const purpose = resetPurpose(settings);
  const peek = await core.tokens.peekLink(purpose, input.token);

  if (peek.status !== 'valid')
    return failed(
      core,
      peek.status === 'unknown' ? undefined : peek.namedUserId,
      peek.status,
      meta,
    );

  // The hash as it is now: the write is a compare-and-set on it and on the
  // address, so a write that changed or removed the password since, or moved
  // the account (an email revert, say), makes this reset fail instead of
  // setting a password over it.
  const credential = await core.users.findCredentialById(peek.userId);

  if (!credential) return failed(core, peek.userId, 'user_missing', meta);

  // A disabled account sets no password, whenever its link was minted.
  if (await core.isAccountDisabled(credential.id))
    return failed(core, peek.userId, DISABLED_REASON, meta);

  const found = publicUser(credential);

  // The link (or ticket) names the address it was mailed to: once the account
  // has left that address (an email change, a revert), it cannot set the
  // password, whenever it was minted.
  const moved = resetAddressRefusal(peek.data, found);

  if (moved) return failed(core, peek.userId, moved, meta);

  // A frozen view, id and email pinned: no hook can steer the factor check
  // of a later hook, or the write after the hooks, at another account.
  const view = core.readOnlyUser(found, 'password-reset');

  if (!view.ok) return failed(core, peek.userId, view.reason, meta);

  const user = view.value;

  // The new password is checked before the hooks, so one the policy refuses
  // does not spend what a hook asked for (a second factor's code, say), and
  // hashed after them, so a refusal (a lockout, say) costs no hash.
  const checked = await core.checkNewPassword(input.password, meta);

  if (!checked.ok) return checked;

  for (const hook of core.hooks.beforePasswordReset) {
    const refusal = await hook({ user, secondFactor: input.secondFactor, meta });

    if (refusal) return failed(core, user.id, refusal.reason, meta, refusal.code);
  }

  const hashed = await core.hashCheckedPassword(checked.value);

  const redeemed = await core.tokens.redeemLink(purpose, input.token);

  if (redeemed.status !== 'valid')
    return failed(core, user.id, `lost_race_${redeemed.status}`, meta);

  // Every reset link and ticket dies before the write (password-write.ts).
  let written: boolean;

  try {
    written = await writePasswordHash(core, user.id, hashed, 'password-reset', {
      expected: credential.passwordHash,
      // The address the link was mailed to (checked equal above): a revert
      // that moved the account since makes the write refuse.
      email: user.email as NormalizedEmail,
    });
  } catch (error) {
    // The sweep or the write threw and the account was not seen holding the
    // new hash (a write that committed and then threw is read back and goes
    // on below): the link is spent, and the password may or may not have
    // changed (the sessions were ended in case it did). The failure is on the
    // audit trail before it is thrown.
    await failed(core, user.id, 'write_failed', meta);

    throw error;
  }

  if (!written) return failed(core, user.id, 'write_refused', meta);

  // The sessions end even when the sweep fails; a failure of either is
  // thrown at the end, once the owner has been told (password-write.ts).
  const closed = await closeAfterWrite(core, user.id, 'password-reset');

  // The password has changed: a failure from here on is logged, not answered.
  await afterPasswordWrite(core, 'lift lockout', user.id, () =>
    core.throttle.clearAccount(accountKey(user.email)),
  );

  if (settings.reset.markEmailVerified && !user.emailVerified) {
    await afterPasswordWrite(core, 'mark email verified', user.id, () =>
      core.users.markEmailVerified(user.id, user.email as NormalizedEmail),
    );
  }

  await core.emit({ type: 'password.reset', userId: user.id }, meta);

  core.mail({
    type: 'password-changed',
    to: user.email,
    userId: user.id,
    at: new Date(core.clock.now()),
    ...mailMeta(meta),
  });

  if (closed.failed) throw closed.error;

  return ok();
}

/** What a reset is applied with: the link in link mode, the ticket a code bought in code mode. */
function resetPurpose(settings: FlowSettings): string {
  return settings.reset.kind === 'code' ? PURPOSE.passwordResetTicket : PURPOSE.passwordReset;
}

async function inspectFailed<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  reason: string,
  meta: RequestMeta,
  code: AuthErrorCode = 'invalid_token',
): Promise<AuthFailure> {
  await core.emit(
    { type: 'password.reset_inspect_failed', ...(userId ? { userId } : {}), reason },
    meta,
  );

  return fail(code, `reset_${reason}`);
}

async function failed<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  reason: string,
  meta: RequestMeta,
  code: AuthErrorCode = 'invalid_token',
): Promise<AuthFailure> {
  await core.emit({ type: 'password.reset_failed', ...(userId ? { userId } : {}), reason }, meta);

  return fail(code, `reset_${reason}`);
}
