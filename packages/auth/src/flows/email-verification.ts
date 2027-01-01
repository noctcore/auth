/**
 * Email verification. The default is an 8-digit code, the form the auth guide
 * prefers: it is typed on the device that started the flow, by a signed-in
 * user, so it is bound to that account's session, and it is bound to the
 * address it was sent to. Links are available for apps that need them, and
 * `kind: 'both'` mails a code and a link that are one verification: one token
 * row (`OneTimeTokens.issueCodeAndLink`), so spending either spends both.
 *
 * Verifying an address revokes every session of the account and re-issues the
 * current one. That closes account pre-hijacking: someone who registered the
 * address first and kept a session loses it the moment the real owner proves
 * the mailbox.
 *
 * `emailVerification.linkWithoutSession` also accepts a link opened with no
 * session at all. The proof is still the single-use token, bound to the account
 * and to the address it was sent to; the revocation still runs, bumping the
 * epoch, so every session of the account ends, a squatter's included; and no
 * session is issued, so the link alone never signs anyone in. Nothing is
 * required of the epoch on the way in: there is no session to check it against.
 *
 * A session whose account owes an action (`auth.accounts.requireAction`) may
 * verify only when `verify-email` is among them (`action_required`
 * otherwise); a verified address takes that action off.
 */
import { BUILT_IN_ACTIONS, clearFinishedAction } from './pending-actions';
import { permanentLockRefusal } from './permanent-lock';
import { settleThrownWrite } from './read-back';
import { PURPOSE, type FlowSettings } from './settings';
import type { AuthCore } from '../core/auth-core';
import { DISABLED_REASON } from '../core/hooks';
import { mailLink } from '../core/mail-link';
import type { IssuedSession } from '../core/plugin-context';
import type { AuthUser, StoredSession } from '../ports/stores';
import type { NormalizedEmail } from '../shared/email';
import { fail, ok, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';
import type { TokenRedemption } from '../tokens/one-time-tokens';

/**
 * Mails the user a new verification code, link, or both, off the response
 * path. One capped task issues it and hands the mail over: dropped under
 * `maxPending`, it replaces nothing, so what was mailed before keeps working.
 */
export function mailVerification<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  user: U,
  meta: RequestMeta,
): void {
  core.background('verification mail', () => sendVerification(core, settings, user, meta), {
    userId: user.id,
  });
}

/**
 * Issues a verification code, link, or both for the user's current address and
 * mails it, inside a background task. The audit row is written at the
 * hand-over, not after delivery.
 */
async function sendVerification<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  user: U,
  meta: RequestMeta,
): Promise<void> {
  const data = { email: user.email };
  let sent: Promise<void>;
  const { kind } = settings.verification;

  if (kind === 'code') {
    const { code, expiresAt } = await core.tokens.issueCode(
      PURPOSE.emailVerification,
      user.id,
      settings.verification.ttlMs,
      settings.verification.digits,
      data,
    );

    sent = core.deliver({
      type: 'verify-email',
      to: user.email,
      userId: user.id,
      code,
      expiresAt: new Date(expiresAt),
    });
  } else {
    const url = settings.urls.verifyEmail;

    if (!url) throw new Error('urls.verifyEmail is required for link verification');

    const linkFor = (token: string) =>
      mailLink(core, { option: 'urls.verifyEmail', mail: 'verification', url }, token, user.id);

    if (kind === 'both') {
      // One token: the code and the link are the same verification.
      const { code, token, expiresAt } = await core.tokens.issueCodeAndLink(
        PURPOSE.emailVerification,
        user.id,
        settings.verification.ttlMs,
        settings.verification.digits,
        data,
      );

      sent = core.deliver({
        type: 'verify-email',
        to: user.email,
        userId: user.id,
        code,
        url: linkFor(token),
        expiresAt: new Date(expiresAt),
      });
    } else {
      const { token, expiresAt } = await core.tokens.issueLink(
        PURPOSE.emailVerification,
        user.id,
        settings.verification.ttlMs,
        data,
      );

      sent = core.deliver({
        type: 'verify-email',
        to: user.email,
        userId: user.id,
        url: linkFor(token),
        expiresAt: new Date(expiresAt),
      });
    }
  }

  await Promise.all([
    sent,
    core.emit(
      {
        type: 'email.verification_sent',
        userId: user.id,
        data: { kind },
      },
      meta,
    ),
  ]);
}

/**
 * A signed-in user asks for a new verification mail. Already verified: nothing
 * is sent. `sent: true` says one was asked for: a mail that is dropped or fails
 * is only logged, as at sign-up.
 */
export async function requestEmailVerification<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { session: StoredSession<A>; meta: RequestMeta },
): Promise<AuthResult<{ sent: boolean }>> {
  const limited = await core.rateLimit(
    'email-verification-request',
    input.session.userId,
    input.meta,
  );

  if (limited) return limited;

  const user = await core.users.findById(input.session.userId);

  if (!user) return fail('session_expired', 'user_missing');
  if (await core.isAccountDisabled(user.id)) return fail('session_expired', DISABLED_REASON);

  const owed = await core.refusePendingActions(user.id, BUILT_IN_ACTIONS.verifyEmail);

  if (owed) return owed;

  if (user.emailVerified) {
    // A `verify-email` left on a verified address (an email revert that
    // restored a verified one) has nothing left to do.
    await clearFinishedAction(core, user.id, BUILT_IN_ACTIONS.verifyEmail, input.meta);

    return ok({ sent: false });
  }

  mailVerification(core, settings, user, input.meta);

  return ok({ sent: true });
}

export interface VerifiedEmail<A> {
  /** The caller's session, re-issued; null when the request carried none of this user's. */
  readonly session: IssuedSession<A> | null;
}

/** Verifies a code typed by the signed-in user. */
export async function verifyEmailCode<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { session: StoredSession<A>; code: string; meta: RequestMeta },
): Promise<AuthResult<VerifiedEmail<A>>> {
  const limited = await core.rateLimit(
    'email-verification',
    core.throttle.ipKey(input.meta.ip),
    input.meta,
  );

  if (limited) return limited;

  const locked = await permanentLockRefusal(core, input.session.userId, 'session');

  if (locked) return locked;

  const owed = await core.refusePendingActions(input.session.userId, BUILT_IN_ACTIONS.verifyEmail);

  if (owed) return owed;

  // In `link` mode the row holds the link's hash, so no code can match it, and
  // a code check must not count an attempt against it (at the cap the row, and
  // the user's mailed link, would be removed). Checked as for no account: the
  // same work, an unknown code, the row untouched.
  const redemption = await core.tokens.redeemCode(
    PURPOSE.emailVerification,
    settings.verification.kind === 'link' ? null : input.session.userId,
    input.code,
    settings.verification.maxAttempts,
  );

  return finish(core, redemption, input.session, input.meta);
}

/**
 * Verifies a link. By default the click must come from a signed-in session of
 * the same account; otherwise the link is left unspent so the user can sign in
 * and open it again. That keeps the pre-hijacking defence: a squatter's session
 * can never be the one that completes verification.
 *
 * With `linkWithoutSession` a click with no session verifies too, and gets no
 * session back. A session of another account is refused either way, and the
 * link stays unspent.
 */
export async function verifyEmailLink<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { token: string; session: StoredSession<A> | null; meta: RequestMeta },
): Promise<AuthResult<VerifiedEmail<A>>> {
  const limited = await core.rateLimit(
    'email-verification',
    core.throttle.ipKey(input.meta.ip),
    input.meta,
  );

  if (limited) return limited;

  const peek = await core.tokens.peekLink(PURPOSE.emailVerification, input.token);
  const sessionless = input.session === null && settings.verification.linkWithoutSession;

  if (peek.status === 'valid' && !sessionless && input.session?.userId !== peek.userId) {
    await core.emit(
      { type: 'email.verification_failed', userId: peek.userId, reason: 'session_required' },
      input.meta,
    );

    return fail('session_expired', 'verification_session_required');
  }

  const locked = input.session
    ? await permanentLockRefusal(core, input.session.userId, 'session')
    : null;

  if (locked) return locked;

  // Left unspent for a session that owes another action.
  const owed = input.session
    ? await core.refusePendingActions(input.session.userId, BUILT_IN_ACTIONS.verifyEmail)
    : null;

  if (owed) return owed;

  const redemption = await core.tokens.redeemLink(PURPOSE.emailVerification, input.token);

  return finish(core, redemption, input.session, input.meta);
}

async function finish<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  redemption: TokenRedemption,
  current: StoredSession<A> | null,
  meta: RequestMeta,
): Promise<AuthResult<VerifiedEmail<A>>> {
  if (redemption.status !== 'valid') {
    await core.emit(
      {
        type: 'email.verification_failed',
        ...(redemption.status === 'unknown' ? {} : { userId: redemption.namedUserId }),
        reason: redemption.status,
      },
      meta,
    );

    return fail('invalid_token', `verification_${redemption.status}`);
  }

  const found = await core.users.findById(redemption.userId);

  // The frozen view, taken before anything reads the store's object: a field
  // that throws refuses here, before the write and the revocation.
  const view = found ? core.readOnlyUser(found, 'email-verification') : null;

  if (view && !view.ok) {
    await core.emit(
      { type: 'email.verification_failed', userId: redemption.userId, reason: view.reason },
      meta,
    );

    return fail('invalid_token', `verification_${view.reason}`);
  }

  const user = view?.value ?? null;
  const sentTo = core.normalizeEmail(redemption.data['email']);

  // The address changed since the mail was sent: the proof is for an old address.
  if (!user || !sentTo || user.email !== sentTo) {
    await core.emit(
      { type: 'email.verification_failed', userId: redemption.userId, reason: 'address_changed' },
      meta,
    );

    return fail('invalid_token', 'verification_address_changed');
  }

  // A disabled account verifies nothing, whenever its link or code was mailed.
  if (await core.isAccountDisabled(user.id)) {
    await core.emit(
      { type: 'email.verification_failed', userId: user.id, reason: DISABLED_REASON },
      meta,
    );

    return fail('invalid_token', `verification_${DISABLED_REASON}`);
  }

  const marked = await markVerified(core, user.id, sentTo);

  if (!marked) return fail('invalid_token', 'verification_write_refused');

  // Read live before the revocation: only a session still active, and this
  // user's, is re-issued; anything else gets no session back.
  const live = current?.userId === user.id ? await core.confirmLiveSession(current) : null;

  await core.revokeAllSessions(user.id, 'email-verified');
  await core.emit({ type: 'email.verified', userId: user.id }, meta);

  // Before the re-issue, so the new session no longer lists it. Never throws.
  await clearFinishedAction(core, user.id, BUILT_IN_ACTIONS.verifyEmail, meta);

  if (!live) return ok({ session: null });

  const issued = await core.issueSession(
    { ...user, emailVerified: true },
    {
      via: 'email-verified',
      meta,
      inherit: live,
      authenticatedAt: live.authenticatedAt,
    },
  );

  return issued.ok ? ok({ session: issued.value }) : issued;
}

/**
 * The store's verified mark. A mark that throws may have committed, so the
 * account is read again: when it holds `email`, verified, the mark is answered
 * as written and the flow goes on with the revocation and the event (an
 * address already verified before reads the same, and ends the same way as a
 * mark that answered). Otherwise, or when that read fails too, every session
 * of the account is ended before the store's error is thrown, as a landed
 * mark would have done (read-back.ts): a mark still running may commit after
 * the read, so a squatter's session does not outlive a verification whose
 * answer was lost, whenever the mark lands, as long as the session store
 * answers: a revocation that fails is only logged, and the store's error is
 * the one thrown. Such a late mark gets no `email.verified` row.
 */
async function markVerified<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  email: NormalizedEmail,
): Promise<boolean> {
  try {
    return await core.users.markEmailVerified(userId, email);
  } catch (error) {
    await settleThrownWrite(core, userId, error, {
      landed: (user) => user?.email === email && user.emailVerified,
      endSessions: () => core.revokeAllSessions(userId, 'email-verified'),
    });

    return true;
  }
}
