/**
 * Changing the account's email, built so that someone who briefly holds a
 * session cannot keep the account: the old address can undo the change.
 *
 * - Request: a live session with a credential proof inside `freshAuthAge`
 *   (10 minutes by default), then the `beforeEmailChange` hooks (the
 *   two-factor plugin asks for its step-up or a code there). A code (or link)
 *   goes to the new address; nothing changes yet. A new request replaces the
 *   pending one; a password change or reset, or signing out of other devices
 *   or everywhere, voids it. While the revert link of an earlier change lives,
 *   no new change can start. A new address that already has an account, or is
 *   held for another account (email-reservation.ts), gets the same answer
 *   after the same store calls, and its owner gets an "in use" mail instead of
 *   a code, so the response never says whether it is taken.
 * - Confirm: the code, typed in a live signed-in session of the same account
 *   (a link works only in such a session too), is single use and bound to the
 *   user, the address it was sent to and the address it replaces. The new
 *   address's domain is checked against `email.domainPolicy` again (the rule
 *   can change after the request; refused, the code is spent). Reset and
 *   verification tokens die and the revert link is written (with a hold on the
 *   old address) BEFORE the address moves, so no failure leaves the address
 *   moved without its revert link. The store moves the address as a
 *   compare-and-set that keeps it unique, so of two accounts racing for one
 *   address exactly one gets it. A write that throws may have committed: the
 *   account is read again and, when it has the new address, the confirm goes
 *   on as below; otherwise every session ends before the error is thrown
 *   (moveAddress). Confirms of one account run one at a time,
 *   so none can void the revert link of another. The old
 *   address is then mailed the revert link, every session of the account is
 *   revoked (the epoch fence), and the caller's is re-issued unless the change
 *   was reverted meanwhile. Only an old address the account had verified gets
 *   that link, that mail and the hold. Verified is the stored flag, no more:
 *   with `emailVerification.linkWithoutSession` whoever opens the mailed link
 *   sets it, so it may not be the account's own user who proved the address.
 * - Revert: the link (32 random bytes, SHA-256 at rest, 7 days by default)
 *   voids every outstanding reset, verification and change token, restores
 *   the old address and removes the password in one write (the next sign-in
 *   needs a reset), revokes every session (and with them the two-factor
 *   plugin's trusted devices), voids the tokens again, blocks the lost address for this account
 *   for a while, and writes an audit row flagged for review. Second factors
 *   stay: a revert cannot tell the owner's factor from one an intruder added,
 *   and whoever holds the old mailbox must not be able to strip the owner's. The link is spent only
 *   once the address is back: if the old address was taken meanwhile, the
 *   account is locked out (email-lockout.ts) and the link lives as long as the
 *   lockout. A password change or a reset does not void it. The old address
 *   comes back without asking `email.domainPolicy`: the revert takes an
 *   account back from whoever moved it, and a domain denied since must not
 *   keep the owner out.
 *
 * Guide: Learn, "Email change"; Build, "Email change".
 */
import { endLockout, lockOut } from './email-lockout';
import { addressHolder, releaseAddress, reserveAddress } from './email-reservation';
import { permanentLockRefusal } from './permanent-lock';
import { settleThrownWrite } from './read-back';
import { PURPOSE, RESET_PURPOSES, type FlowSettings } from './settings';
import type { AuthCore } from '../core/auth-core';
import { DISABLED_REASON, firstRefusal } from '../core/hooks';
import { mailLink } from '../core/mail-link';
import type { IssuedSession } from '../core/plugin-context';
import { mailMeta } from '../ports/mail';
import type { AuthUser, EmailChangeResult, StoredSession, UserStore } from '../ports/stores';
import { describeError } from '../shared/describe-error';
import type { NormalizedEmail } from '../shared/email';
import { AuthConfigError, fail, ok, type AuthFailure, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';
import { accountKey } from '../throttle/counter-keys';
import type { TokenRedemption } from '../tokens/one-time-tokens';

/** Tokens a confirmed change or a revert voids: each was mailed to an address the account no longer has. */
const VOIDED_BY_CHANGE: readonly string[] = [PURPOSE.emailVerification, ...RESET_PURPOSES];

const VOIDED_BY_REVERT: readonly string[] = [PURPOSE.emailChange, ...VOIDED_BY_CHANGE];

type ChangeEmail = NonNullable<UserStore['changeEmail']>;

/** The store's `changeEmail` and the revert URL, or a configuration error: the flows cannot run without them. */
function requireSupport<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
): { changeEmail: ChangeEmail; revertUrl: (token: string) => string } {
  const store = core.users;

  if (typeof store.changeEmail !== 'function')
    throw new AuthConfigError('The email change flows need a user store with changeEmail');
  if (!settings.urls.revertEmailChange)
    throw new AuthConfigError('urls.revertEmailChange is required for the email change flows');

  return {
    changeEmail: (id, change) => (store.changeEmail as ChangeEmail).call(store, id, change),
    revertUrl: settings.urls.revertEmailChange,
  };
}

export interface RequestEmailChangeInput<A> {
  readonly session: StoredSession<A>;
  readonly newEmail: string;
  /** A second-factor code, for a user with a factor whose session holds no step-up. */
  readonly secondFactor?: string;
  readonly meta: RequestMeta;
}

export interface EmailChangeRequested {
  /** When the code or link expires. The same whether or not the address is taken. */
  readonly expiresAt: number;
}

/** Starts a change: mails a code or link to the new address. The old address stays the login. */
export async function requestEmailChange<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: RequestEmailChangeInput<A>,
): Promise<AuthResult<EmailChangeRequested>> {
  requireSupport(core, settings);

  const { meta } = input;
  // Freshness is read from the live copy of the session, not the object passed in.
  const checked = await core.requireFreshLiveSession(input.session);

  if (!checked.ok && checked.reason === 'session_not_active') return checked;

  const limited = await core.rateLimit('email-change-request', input.session.userId, meta);

  if (limited) return limited;
  if (!checked.ok) return changeFailed(core, input.session.userId, checked, meta);

  const session = checked.value;
  // An account that owes an action (`auth.accounts.requireAction`) changes no address.
  const owed = await core.refusePendingActions(session.userId);

  if (owed) return changeFailed(core, session.userId, owed, meta);

  const locked = await permanentLockRefusal(core, session.userId, 'email-change');

  if (locked) return changeFailed(core, session.userId, locked, meta);

  // The domain policy too, before the address is looked up (see register.ts).
  const parsed = core.parseNewEmail(input.newEmail);

  if (!parsed.ok) return changeFailed(core, session.userId, parsed, meta);

  const newEmail = parsed.value;

  const found = await core.users.findById(session.userId);

  if (!found) return fail('session_expired', 'user_missing');

  if (await core.isAccountDisabled(session.userId))
    return changeFailed(core, session.userId, fail('session_expired', DISABLED_REASON), meta);

  // Frozen views, id and email pinned: no hook can steer a later hook's check
  // (a step-up on the session, a factor of the user) or what is written and
  // mailed after the hooks at another account or session.
  const userView = core.readOnlyUser(found, 'email-change');

  if (!userView.ok) return changeFailed(core, session.userId, userView, meta);

  const user = userView.value;
  const sessionView = core.readOnlySession(session, 'email-change');

  if (!sessionView.ok) return changeFailed(core, session.userId, sessionView, meta);

  if (user.email === newEmail)
    return changeFailed(core, user.id, fail('invalid_email', 'email_unchanged'), meta);
  if (await pendingRevert(core, user))
    return changeFailed(core, user.id, fail('forbidden', 'email_change_pending_revert'), meta);

  const perAddress = await core.rateLimit('email-change-address', accountKey(newEmail), meta);

  if (perAddress) return perAddress;

  const block = await core.tokens.findLive(PURPOSE.emailChangeBlock, user.id);

  if (block?.data['email'] === newEmail)
    return changeFailed(core, user.id, fail('forbidden', 'email_change_blocked'), meta);

  const refusal = await firstRefusal(core.hooks.beforeEmailChange, {
    user,
    session: sessionView.value,
    newEmail,
    secondFactor: input.secondFactor,
    meta,
  });

  if (refusal) return changeFailed(core, user.id, fail(refusal.code, refusal.reason), meta);

  // Every path looks the address up (account, then hold) and starts one task
  // that issues (replacing any pending request) before they part, so the store
  // calls, the answer and what a full queue drops are the same. A taken or
  // held address gets a token nobody is ever shown, and the "in use" mail goes
  // to its owner instead of a code to the requester. Dropped, the task
  // replaces nothing: the code mailed before keeps working.
  const account = await core.findCredentialByEmail(newEmail);
  const heldBy = await addressHolder(core, newEmail);
  const holder = account ?? heldFor(heldBy, user.id, newEmail);
  const expiresAt = core.clock.now() + settings.emailChange.ttlMs;

  core.background(
    'mail email-change',
    async () => {
      const secret = await issueConfirmation(core, settings, user.id, user.email, newEmail);

      await core.deliver(
        holder
          ? { type: 'email-change-in-use', to: holder.email, userId: holder.id }
          : {
              type: 'email-change-confirm',
              to: newEmail,
              userId: user.id,
              ...secret,
              expiresAt: new Date(expiresAt),
            },
      );
    },
    { userId: user.id },
  );

  await core.emit(
    { type: 'email.change_requested', userId: user.id, data: { kind: settings.emailChange.kind } },
    meta,
  );

  return ok({ expiresAt });
}

async function issueConfirmation<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  userId: string,
  from: string,
  to: NormalizedEmail,
): Promise<{ code: string } | { url: string }> {
  const { emailChange } = settings;
  const data = { email: to, from };

  if (emailChange.kind === 'code') {
    const { code } = await core.tokens.issueCode(
      PURPOSE.emailChange,
      userId,
      emailChange.ttlMs,
      emailChange.digits,
      data,
    );

    return { code };
  }

  // resolveSettings refuses link mode without this URL.
  const url = settings.urls.confirmEmailChange as (token: string) => string;

  const { token } = await core.tokens.issueLink(
    PURPOSE.emailChange,
    userId,
    emailChange.ttlMs,
    data,
  );

  const source = { option: 'urls.confirmEmailChange', mail: 'email change', url } as const;

  return { url: mailLink(core, source, token, userId) };
}

export interface ChangedEmail<A> {
  /** The caller's session, re-issued after every session of the account was revoked. */
  readonly session: IssuedSession<A>;
}

/** Confirms a change with the code from the new address, typed by the signed-in user. */
export async function confirmEmailChangeCode<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { session: StoredSession<A>; code: string; meta: RequestMeta },
): Promise<AuthResult<ChangedEmail<A>>> {
  const support = requireSupport(core, settings);

  const limited = await core.rateLimit(
    'email-change',
    core.throttle.ipKey(input.meta.ip),
    input.meta,
  );

  if (limited) return limited;

  // A session revoked since the request (signed out everywhere, say) cannot
  // finish it, and the code is left unspent.
  const live = await core.confirmLiveSession(input.session);

  if (!live)
    return changeFailed(
      core,
      input.session.userId,
      fail('session_expired', 'session_not_active'),
      input.meta,
    );

  // Nor can an account that owes an action, or a permanently locked one;
  // the code is left unspent.
  const owed = await core.refusePendingActions(live.userId);

  if (owed) return changeFailed(core, live.userId, owed, input.meta);

  const locked = await permanentLockRefusal(core, live.userId, 'email-change');

  if (locked) return changeFailed(core, live.userId, locked, input.meta);

  // In `link` mode the row holds the link's hash, so no code can match it, and
  // a code check must not count an attempt against it (at the cap the row, and
  // the user's mailed link, would be removed). Checked as for no account: the
  // same work, an unknown code, the row untouched.
  const redemption = await core.tokens.redeemCode(
    PURPOSE.emailChange,
    settings.emailChange.kind === 'link' ? null : live.userId,
    input.code,
    settings.emailChange.maxAttempts,
  );

  return finishChange(core, settings, support, redemption, live, input.meta);
}

/**
 * Confirms a change with the link from the new address. Like a verification
 * link it works only in a live signed-in session of the same account; opened
 * anywhere else, or in a revoked session, it is refused and left unspent.
 */
export async function confirmEmailChangeLink<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { token: string; session: StoredSession<A> | null; meta: RequestMeta },
): Promise<AuthResult<ChangedEmail<A>>> {
  const support = requireSupport(core, settings);

  const limited = await core.rateLimit(
    'email-change',
    core.throttle.ipKey(input.meta.ip),
    input.meta,
  );

  if (limited) return limited;

  const live = input.session ? await core.confirmLiveSession(input.session) : null;
  const peek = await core.tokens.peekLink(PURPOSE.emailChange, input.token);

  if (peek.status !== 'valid')
    return changeFailed(
      core,
      namedUserOf(peek),
      fail('invalid_token', `email_change_${peek.status}`),
      input.meta,
    );

  if (live?.userId !== peek.userId) {
    await core.emit(
      { type: 'email.change_failed', userId: peek.userId, reason: 'session_required' },
      input.meta,
    );

    return fail('session_expired', 'email_change_session_required');
  }

  // The link is left unspent for an account that owes an action.
  const owed = await core.refusePendingActions(live.userId);

  if (owed) return changeFailed(core, live.userId, owed, input.meta);

  const locked = await permanentLockRefusal(core, live.userId, 'email-change');

  if (locked) return changeFailed(core, live.userId, locked, input.meta);

  const redemption = await core.tokens.redeemLink(PURPOSE.emailChange, input.token);

  return finishChange(core, settings, support, redemption, live, input.meta);
}

/**
 * Runs one confirm of the account at a time. An account has one revert link,
 * so a second confirm running beside the first would replace or drop the link
 * the first one mails. Claimed once the code or link checked out, so a wrong
 * guess never keeps the owner out; the one refused here is spent, like every
 * refusal after that check.
 *
 * The claim lapses after `EMAIL_CHANGE_CLAIM_MS`, so a process that dies
 * holding it blocks nobody for longer; a confirm that takes longer than that
 * is no longer alone.
 */
async function oneConfirmAtATime<U extends AuthUser, A, T>(
  core: AuthCore<U, A>,
  userId: string,
  meta: RequestMeta,
  confirm: () => Promise<AuthResult<T>>,
): Promise<AuthResult<T>> {
  const { claimed, until } = await core.throttle.claimEmailChange(userId);

  if (!claimed)
    return changeFailed(
      core,
      userId,
      fail('rate_limited', 'email_change_in_progress', {
        retryAfterSeconds: Math.max(1, Math.ceil((until - core.clock.now()) / 1000)),
      }),
      meta,
    );

  try {
    return await confirm();
  } finally {
    // The confirm's own outcome stands; the claim lapses by itself.
    await core.throttle.releaseEmailChange(userId, until).catch((error: unknown) => {
      core.logger.error('Email change claim not released', {
        userId,
        error: describeError(error),
      });
    });
  }
}

async function finishChange<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  support: ReturnType<typeof requireSupport>,
  redemption: TokenRedemption,
  live: StoredSession<A>,
  meta: RequestMeta,
): Promise<AuthResult<ChangedEmail<A>>> {
  if (redemption.status !== 'valid')
    return changeFailed(
      core,
      namedUserOf(redemption),
      fail('invalid_token', `email_change_${redemption.status}`),
      meta,
    );

  return oneConfirmAtATime(core, redemption.userId, meta, () =>
    applyChange(core, settings, support, redemption, live, meta),
  );
}

/** Every check on the account as it is now, then the move. Runs under the account's claim. */
async function applyChange<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  support: ReturnType<typeof requireSupport>,
  redemption: Extract<TokenRedemption, { status: 'valid' }>,
  live: StoredSession<A>,
  meta: RequestMeta,
): Promise<AuthResult<ChangedEmail<A>>> {
  const user = await core.users.findById(redemption.userId);
  const to = core.normalizeEmail(redemption.data['email']);
  const from = core.normalizeEmail(redemption.data['from']);

  // The proof is for a change from an address the account does not have now.
  if (!user || !to || !from || user.email !== from)
    return changeFailed(
      core,
      redemption.userId,
      fail('invalid_token', 'email_change_address_changed'),
      meta,
    );

  // A disabled account moves nowhere, whenever its link or code was mailed.
  if (await core.isAccountDisabled(user.id))
    return changeFailed(core, user.id, fail('invalid_token', DISABLED_REASON), meta);

  // `email.domainPolicy` again: it can change between the request and the
  // confirm (a function policy without a restart). The code is spent, like
  // every refusal after it checks out: the user asks again, and the request
  // answers the same refusal while the domain stays denied.
  if (!core.admitsDomain(to))
    return changeFailed(
      core,
      user.id,
      fail('email_domain_not_allowed', 'email_domain_denied'),
      meta,
    );

  if (await pendingRevert(core, user))
    return changeFailed(core, user.id, fail('forbidden', 'email_change_pending_revert'), meta);
  if (heldFor(await addressHolder(core, to), user.id, to))
    return changeFailed(core, user.id, writeRefusal('taken'), meta);

  // Fail safe: what must exist once the address moves is written first. A
  // store error after this point leaves at worst a revert link nobody was
  // mailed for an address that did not move, which pendingRevert ignores
  // (moveAddress reads back a write that throws, so a move that committed
  // before that read is finished, not left without its mail).
  await core.tokens.revokeAll(user.id, VOIDED_BY_CHANGE);

  // Read again after the sweep, as late as the port allows: a verification or
  // a move that finished meanwhile counts. The store cannot make the flag part
  // of the address write.
  const old = await core.users.findById(user.id);

  if (old?.email !== from)
    return changeFailed(core, user.id, fail('invalid_token', 'email_change_address_changed'), meta);

  // An unverified old address gets no way back, and none an earlier confirm
  // left stays. The flag is all this knows: under `linkWithoutSession` it says
  // that the mailed link was opened, not by whom.
  const revert = old.emailVerified
    ? await issueRevert(core, settings, support, user.id, { from, to })
    : await dropRevert(core, user.id);

  const changed = await moveAddress(core, support, user.id, { from, to }, revert, meta);

  if (changed !== 'changed') {
    await dropRevert(core, user.id);

    return changeFailed(core, user.id, writeRefusal(changed), meta);
  }

  // The address has moved: the old one is told first, so nothing below that
  // fails or hangs keeps its way back from it.
  if (revert) mailRevert(core, user.id, { from, to }, revert, meta);

  // Started here, awaited after the revocation: a sink that hangs must not
  // keep the sessions alive. `emit` never rejects, not even when the app's
  // logger throws (ports/guarded-logger.ts), so nothing goes unhandled meanwhile.
  const written = core.emit(
    { type: 'email.changed', userId: user.id, ...(revert ? {} : { data: { revertible: false } }) },
    meta,
  );

  try {
    await core.revokeAllSessions(user.id, 'email-changed');
  } finally {
    await written;
  }

  // From the mail on, the owner can revert at any moment. A revert moves the
  // address, then the epoch. One that moved the address by now is seen in the
  // read of the user; any later one moves the epoch past the one read before
  // it, and the mint is refused. (When the old address is taken, the account
  // keeps this one; the lockout filed before the epoch moves refuses the issue.)
  // So no session issued here outlives a revert.
  const epoch = await core.sessions.readEpoch(user.id);

  if ((await core.users.findById(user.id))?.email !== to)
    return changeFailed(
      core,
      user.id,
      fail('session_expired', 'email_change_address_changed'),
      meta,
    );

  // `live` is this user's: the code was looked up under its user, and a link
  // for another account was refused before it was spent.
  const issued = await core.issueSession(
    { ...user, email: to, emailVerified: true },
    { via: 'email-changed', meta, epoch, inherit: live, authenticatedAt: live.authenticatedAt },
  );

  return issued.ok ? ok({ session: issued.value }) : issued;
}

/** A revert link as `issueRevert` hands it over: what the mail to the old address carries. */
type IssuedRevert = Awaited<ReturnType<typeof issueRevert>>;

/**
 * The store's address write. A write that throws may still have committed
 * (the connection dropped after the commit), so the account is read again:
 * when it now has the new address, the move is answered as done and the
 * confirm goes on with the mail, the event and the revocation, as the revert
 * does after a throwing write (`markRetryIfRestored`).
 *
 * Otherwise every session of the account is ended and the write's error is
 * thrown (read-back.ts): a write still running may commit after the read,
 * and its sessions must not outlive it. Before that, when a revert link was
 * written, the old address is mailed it, flagged `uncertain` (the address may
 * have been changed). The mail is what keeps the stored link from being
 * stranded: had the address moved (before the read, or after it), the link
 * would block the next change until it expires while nobody holds it, and
 * the owner of the old address would not know. Clearing the link instead
 * would take the owner's way back away from a move that may have happened.
 * Had the address not moved, the mailed link is refused
 * (`email_revert_address_moved`), and the link blocks nothing, since it names
 * an address the account does not have.
 *
 * When the read fails too, an `email.change_failed` row with the reason
 * `email_change_unconfirmed` and `review: true` (and `revertible: false` when
 * the old address was not verified) is written as well. It is started before
 * the sessions end and awaited after, as on the success path: an audit sink
 * that hangs must not keep the sessions alive. A move that did land gets no
 * `email.changed` row: nothing confirmed it, so the row written says it is
 * unconfirmed, and a move that commits after a read that saw the old address
 * gets no row at all.
 */
async function moveAddress<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  support: ReturnType<typeof requireSupport>,
  userId: string,
  change: { from: NormalizedEmail; to: NormalizedEmail },
  revert: IssuedRevert | null,
  meta: RequestMeta,
): Promise<EmailChangeResult> {
  try {
    return await support.changeEmail(userId, change);
  } catch (error) {
    await settleThrownWrite(core, userId, error, {
      landed: (user) => user?.email === change.to,
      endSessions: () => core.revokeAllSessions(userId, 'email-changed'),
      notSeen: (readFailed) => {
        if (revert) mailRevert(core, userId, change, revert, meta, { uncertain: true });

        // `emit` never rejects (ports/guarded-logger.ts).
        return readFailed
          ? core.emit(
              {
                type: 'email.change_failed',
                userId,
                reason: 'email_change_unconfirmed',
                data: { review: true, ...(revert ? {} : { revertible: false }) },
              },
              meta,
            )
          : undefined;
      },
    });

    return 'changed';
  }
}

/**
 * The `email-changed` mail to the old address, with its revert link;
 * `uncertain` when the move could not be read back. Never dropped by
 * `maxPending`; the request and confirm limits bound how many there can be.
 */
function mailRevert<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  change: { from: NormalizedEmail; to: NormalizedEmail },
  revert: IssuedRevert,
  meta: RequestMeta,
  { uncertain = false }: { readonly uncertain?: boolean } = {},
): void {
  core.mail(
    {
      type: 'email-changed',
      to: change.from,
      userId,
      newEmail: change.to,
      at: new Date(core.clock.now()),
      revertUrl: revert.url,
      revertExpiresAt: new Date(revert.expiresAt),
      ...(uncertain ? { uncertain: true as const } : {}),
      ...mailMeta(meta),
    },
    { uncapped: true },
  );
}

/**
 * Whether the user's last change can still be reverted: a live revert link
 * for a move to the address the account has now. A link left by a confirm
 * whose move never happened (a store error) names another address and does
 * not count.
 */
async function pendingRevert<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  user: U,
): Promise<boolean> {
  const revert = await core.tokens.findLive(PURPOSE.emailRevert, user.id);

  return revert?.data['to'] === user.email;
}

/** The account a hold keeps `email` for, as a holder, unless that is the requester. */
function heldFor(
  holderId: string | null,
  requesterId: string,
  email: NormalizedEmail,
): { id: string; email: string } | null {
  return holderId !== null && holderId !== requesterId ? { id: holderId, email } : null;
}

/** The revert link for a change from `from`, and the hold that keeps `from` for this account as long. */
async function issueRevert<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  support: ReturnType<typeof requireSupport>,
  userId: string,
  change: { from: NormalizedEmail; to: NormalizedEmail },
): Promise<{ url: string; expiresAt: number }> {
  const ttl = settings.emailChange.revertTtlMs;

  await reserveAddress(core, change.from, userId, ttl);

  // `verified` tells this link from one of a version that issued it to any old
  // address. Nothing reads it yet: refusing unmarked links is for a later
  // version, once the ones already mailed have expired.
  const { token, expiresAt } = await core.tokens.issueLink(PURPOSE.emailRevert, userId, ttl, {
    email: change.from,
    to: change.to,
    verified: 'true',
  });

  const source = {
    option: 'urls.revertEmailChange',
    mail: 'email change',
    url: support.revertUrl,
  } as const;

  return { url: mailLink(core, source, token, userId), expiresAt };
}

/** Voids the account's revert link and releases the address it holds. */
async function dropRevert<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): Promise<null> {
  await core.tokens.revokeAll(userId, [PURPOSE.emailRevert]);
  await releaseAddress(core, userId);

  return null;
}

/**
 * Undoes a change from the link mailed to the old address. No session is
 * needed: whoever holds the account now may be the intruder. The next sign-in
 * needs a password reset, which goes to the restored address.
 *
 * The link is looked at, not spent, until the address is back. If the old
 * address has an account again (the hold should prevent that; see
 * email-reservation.ts), the account is locked out anyway: the password is
 * removed, sessions, trusted devices and pending tokens go, and a lockout
 * (email-lockout.ts) keeps any session or reset from the address the account
 * still names. The answer is `email_in_use`, and the link stays usable for as
 * long as the lockout, so the owner can finish once the address is free.
 * Second factors stay, as on a revert that finishes.
 *
 * Not atomic: if a store call fails partway, what ran stays done, and the
 * unspent link runs it all again. A run that fails after moving the address
 * back (in its address write or after it) files a retry marker under the
 * link, expiring with the link, so the retry finds the account at the
 * restored address and runs every step again: voiding tokens, removing the
 * password, revoking sessions, running `secureAccount`, voiding tokens once
 * more. It removes any password set since the failed run, the owner's too: a
 * reset link the intruder asked for may have outlived the failed run's token
 * sweep, and nothing tells their password from the owner's. The owner resets
 * it again from the restored address. A retry leaves the marker as it is (a
 * failed write cannot drop it). The link is spent only when a run gets
 * through.
 *
 * A reset link cannot set a password on the reverted account: every reset
 * link, code and ticket names the address it was mailed to and is refused
 * once the account has left it (password-reset.ts), whenever it was minted
 * (a reset job that looked the account up before the write may mint one
 * after every sweep). A reset that passed that check before the write
 * writes its hash as a compare-and-set on the hash it read first and on the
 * address its link was mailed to, in one store statement, so the revert's
 * write in between makes it fail, on an account with no password too. Every
 * run also voids the tokens before its address write, as well as after, as
 * defence in depth. A refused revert keeps the intruder's address, so there
 * the address guard cannot help: see clearEmailRevertLockout.
 */
export async function revertEmailChange<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  input: { token: string; meta: RequestMeta },
): Promise<AuthResult<void>> {
  const support = requireSupport(core, settings);
  const { meta } = input;
  const limited = await core.rateLimit('email-change-revert', core.throttle.ipKey(meta.ip), meta);

  if (limited) return limited;

  const link = await core.tokens.peekLink(PURPOSE.emailRevert, input.token);

  if (link.status !== 'valid')
    return revertFailed(
      core,
      namedUserOf(link),
      fail('invalid_token', `email_revert_${link.status}`),
      meta,
    );

  const restore = core.normalizeEmail(link.data['email']);

  if (!restore) return revertFailed(core, link.userId, fail('invalid_token', 'user_missing'), meta);

  const from = core.normalizeEmail(link.data['to']);
  const retry = await core.tokens.findKeyed(PURPOSE.emailRevertRetry, input.token);
  const retried = retry?.userId === link.userId;

  const marker = { userId: link.userId, restore, token: input.token, expiresAt: link.expiresAt };
  let outcome: Restoration<U>;

  try {
    outcome = await restoreAddress(core, support, link.userId, {
      restore,
      from,
      retried,
      token: input.token,
    });
  } catch (error) {
    // A write that committed and then threw has moved the address back. A
    // retry's marker is already filed: re-filing it is a remove and a put,
    // and a put that fails would drop it.
    if (!retried) await markRetryIfRestored(core, marker);

    throw error;
  }

  if (!outcome.ok) {
    const { unended, ...failure } = outcome;

    await revertFailed(core, link.userId, failure, meta);

    // A stale run that wrote its lockout but could not end the sessions: the
    // owner sees a failure, not a plain refusal, and clicks the link again.
    if (unended) throw unended.error;

    return failure;
  }

  const { user, lost, restored, lockedUntil } = outcome.value;

  try {
    return await secureAndFinish(core, settings, {
      user,
      lost,
      restore,
      restored,
      lockedUntil,
      input,
    });
  } catch (error) {
    // The address is back but a later step failed: the unspent link may run
    // it all again on the account where it now sits. A retry keeps the
    // marker it found (it expires with the link all the same).
    if (restored && !retried) await markRetry(core, marker);

    throw error;
  }
}

/** The steps after the address write: lockout or not, then revocation, then the finish. */
async function secureAndFinish<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  run: {
    user: U;
    lost: NormalizedEmail;
    restore: NormalizedEmail;
    restored: boolean;
    lockedUntil: number | null;
    input: { token: string; meta: RequestMeta };
  },
): Promise<AuthResult<void>> {
  const { user, lockedUntil, input } = run;
  const { meta } = input;

  // Right after the write that removed the password (the lockout came before
  // it, when the old address is taken): a session signed in before it is ended
  // here, and a sign-in or a confirm still under way is refused at its mint,
  // since it holds the epoch it read before this moves it.
  // The tokens were voided before the write; they are voided again here, for
  // one a reset request minted while the write ran. The revocation throws
  // when a `secureAccount` hook fails (after the sessions are gone): the
  // tokens are voided all the same, so a reset link the intruder asked for
  // never outlives the revert, and the unspent revert link runs it all again.
  try {
    await core.revokeAllSessions(user.id, 'email-reverted');
  } finally {
    await core.tokens.revokeAll(user.id, VOIDED_BY_REVERT);
  }

  if (lockedUntil !== null) {
    // The owner's link lives as long as the lockout, to finish once the address is free.
    await core.tokens.extendLink(PURPOSE.emailRevert, input.token, lockedUntil);

    await core.emit(
      {
        type: 'email.change_revert_failed',
        userId: user.id,
        reason: 'email_revert_address_taken',
        data: { review: true, passwordCleared: true, lockedOut: true },
      },
      meta,
    );

    return fail('email_in_use', 'email_revert_address_taken');
  }

  return finishRevert(core, settings, run);
}

/**
 * Spends the link and ends what the change left: the hold on the old address,
 * any lockout, and (when the intruder's address differs) a block on changing
 * back to it.
 */
async function finishRevert<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  settings: FlowSettings,
  run: {
    user: U;
    lost: NormalizedEmail;
    restore: NormalizedEmail;
    input: { token: string; meta: RequestMeta };
  },
): Promise<AuthResult<void>> {
  const { user, lost, restore, input } = run;
  const { meta } = input;

  // Spent only now. Of concurrent clicks (each did the same work, which is
  // safe to repeat) the one that spends it answers, audits and mails.
  const spent = await core.tokens.redeemLink(PURPOSE.emailRevert, input.token);

  if (spent.status !== 'valid')
    return revertFailed(core, user.id, fail('invalid_token', `email_revert_${spent.status}`), meta);

  await releaseAddress(core, user.id);

  await endLockout(core, user.id);

  if (lost !== restore) {
    await core.tokens.issueLink(
      PURPOSE.emailChangeBlock,
      user.id,
      settings.emailChange.blockAfterRevertMs,
      { email: lost },
    );
  }

  await core.emit(
    {
      type: 'email.change_reverted',
      userId: user.id,
      data: { review: true, passwordCleared: true },
    },
    meta,
  );

  core.mail({
    type: 'email-change-reverted',
    to: restore,
    userId: user.id,
    at: new Date(core.clock.now()),
    ...mailMeta(meta),
  });

  return ok();
}

interface RetryMarker {
  readonly userId: string;
  readonly restore: NormalizedEmail;
  readonly token: string;
  /** The link's expiry (stretched with a lockout): the marker dies with it. */
  readonly expiresAt: number;
}

/**
 * Files the retry marker under the revert link, expiring with the link. A
 * failure here is logged: the retry then meets the old refusal
 * (`email_revert_address_moved`). The owner can still reset the
 * password at the restored address, unless a lockout left by an earlier run
 * is live, which only support can clear (Build: Email change).
 */
async function markRetry<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  marker: RetryMarker,
): Promise<void> {
  const { userId } = marker;

  try {
    const ttlMs = marker.expiresAt - core.clock.now();

    await core.tokens.putKeyed(PURPOSE.emailRevertRetry, userId, marker.token, ttlMs);
  } catch (error) {
    core.logger.error('The email revert retry marker was not written', {
      userId,
      error: describeError(error),
    });
  }
}

/** Files the marker when a throwing address write left the account at the restored address. */
async function markRetryIfRestored<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  marker: RetryMarker,
): Promise<void> {
  try {
    const user = await core.users.findById(marker.userId);

    if (user?.email !== marker.restore) return;
  } catch {
    return;
  }

  await markRetry(core, marker);
}

/** What `restoreAddress` did: the account, the address it lost, and whether it got the old one back. */
interface Restored<U> {
  readonly user: U;
  readonly lost: NormalizedEmail;
  readonly restored: boolean;
  /** The lockout's expiry when the old address was taken, else null. */
  readonly lockedUntil: number | null;
}

/** What `restoreAddress` answers: a stale run that could not end the sessions carries the error. */
type Restoration<U> = AuthResult<Restored<U>> & { readonly unended?: { readonly error: unknown } };

/**
 * Moves the account back to `restore`, whatever address it has now, and
 * removes the password in the same write. When `restore` has an account
 * again, it removes the password alone (a write that keeps the address), so
 * the lockout still happens. Each write is a compare-and-set on the address
 * just read; a change that lands between the read and the write is read again
 * once.
 *
 * The lockout is written BEFORE that password-only write: the account keeps
 * the intruder's address, so the address guard of a reset's write cannot
 * help. With the lockout first, a reset that checks after it is refused
 * (`beforePasswordReset`). One that checked before it can still write a
 * password around the removal (on an account with no password the removal
 * changes nothing its compare-and-set can see, and its one retry writes over
 * a password another write set in that moment). What holds then: the lockout
 * refuses any sign-in and any session re-issue, a finished revert removes
 * the password again, and support removes it before clearing a lockout by
 * hand (clearEmailRevertLockout).
 *
 * A removal that throws or loses every race after the lockout leaves a locked
 * account with its password; `holdLockedOut` then ends the sessions and
 * stretches the owner's link to the lockout's expiry, so no intruder session
 * stays live and the link, clicked again, repeats the removal. When ending
 * the sessions fails on a run that lost every race, the answer carries that
 * error (`unended`), and the caller throws it after the audit row, so the
 * owner sees a failure and clicks again. A run whose write threw throws its
 * own error anyway.
 */
async function restoreAddress<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  support: ReturnType<typeof requireSupport>,
  userId: string,
  change: {
    restore: NormalizedEmail;
    from: NormalizedEmail | null;
    retried: boolean;
    token: string;
  },
): Promise<Restoration<U>> {
  const { restore } = change;
  let taken = false;
  let lockedUntil: number | null = null;

  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      const user = await core.users.findById(userId);

      if (!user) {
        // An account that vanishes after the lockout may only look gone (a
        // lagging replica, a store bug): its sessions end and the link is
        // stretched all the same, which is harmless on an account really
        // deleted. A failure there is only logged: on a deleted account a
        // `secureAccount` hook may well fail, and the refusal stays the answer.
        if (lockedUntil !== null) await holdLockedOut(core, userId, change.token, lockedUntil);

        return fail('invalid_token', 'user_missing');
      }

      const current = user.email as NormalizedEmail;
      // An earlier run with this unspent link moved the account back, then
      // failed in a later step (a `secureAccount` hook) and filed the retry
      // marker: this run does the securing steps again, removing the password
      // once more, and spends the link only if they all pass. Without the
      // marker (support moved the account back by hand) the link is refused.
      const restoredEarlier = change.retried && change.from !== null && current === restore;

      // The link undoes the move to the address it names. Once the account is
      // somewhere else (support moved it), there is nothing left to undo: a
      // revert would move it off an address someone settled it on. Only the
      // first read decides; a retry after a lost race keeps going.
      if (attempt === 0 && current !== change.from && !restoredEarlier)
        return fail('invalid_token', 'email_revert_address_moved');

      const lost = restoredEarlier ? (change.from as NormalizedEmail) : current;

      // The tokens die before the write that removes the password as well as
      // after the revocation (defence in depth: a reset token for the address
      // the account leaves is refused anyway). A sweep that throws stops the
      // run before the write. Each attempt sweeps before it writes, so a run
      // that loses every race (`email_revert_stale`) has still voided them:
      // that fails closed, and the owner asks for a new reset link.
      await core.tokens.revokeAll(user.id, VOIDED_BY_REVERT);

      // The old address is taken: lock out before removing the password alone.
      if (taken && lockedUntil === null) lockedUntil = await lockOut(core, user.id);

      const written = await support.changeEmail(user.id, {
        from: current,
        to: taken ? current : restore,
        clearPassword: true,
      });

      if (written === 'changed') return ok({ user, lost, restored: !taken, lockedUntil });

      taken ||= written === 'taken';
    }
  } catch (error) {
    if (lockedUntil !== null) await holdLockedOut(core, userId, change.token, lockedUntil);

    throw error;
  }

  const stale = fail('invalid_token', 'email_revert_stale');

  if (lockedUntil === null) return stale;

  const unended = await holdLockedOut(core, userId, change.token, lockedUntil);

  return unended ? { ...stale, unended } : stale;
}

/**
 * A refused revert that wrote its lockout but not the password removal (the
 * write threw, lost every race, or found the account gone): the sessions end and the owner's link is
 * stretched to the lockout's expiry here, as the finished path would have
 * done, so the failure leaves no live session of the intruder and the owner
 * can still finish (the link, clicked again, repeats the removal). Each step
 * is tried and logged on failure, the link stretched even when ending the
 * sessions failed; that failure is returned, for a run with no error of its
 * own to throw.
 */
async function holdLockedOut<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  token: string,
  lockedUntil: number,
): Promise<{ readonly error: unknown } | undefined> {
  let unended: { readonly error: unknown } | undefined;

  try {
    await core.revokeAllSessions(userId, 'email-reverted');
  } catch (error) {
    unended = { error };

    core.logger.error('Ending the sessions of a locked-out revert failed', {
      userId,
      error: describeError(error),
    });
  }

  try {
    await core.tokens.extendLink(PURPOSE.emailRevert, token, lockedUntil);
  } catch (error) {
    core.logger.error('Stretching the revert link of a locked-out revert failed', {
      userId,
      error: describeError(error),
    });
  }

  return unended;
}

/** The account a refused redemption names, for the audit row; an unknown token names none. */
function namedUserOf(
  redemption: Exclude<TokenRedemption, { status: 'valid' }>,
): string | undefined {
  const { namedUserId } = redemption as { readonly namedUserId?: string };

  return namedUserId;
}

function writeRefusal(result: Exclude<EmailChangeResult, 'changed'>): AuthFailure {
  // The confirmer proved the new mailbox, so naming a taken address tells
  // them only about an address they control.
  return result === 'taken'
    ? fail('email_in_use', 'email_change_taken')
    : fail('invalid_token', 'email_change_stale');
}

async function changeFailed<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  failure: AuthFailure,
  meta: RequestMeta,
): Promise<AuthFailure> {
  await core.emit(
    { type: 'email.change_failed', ...(userId ? { userId } : {}), reason: failure.reason },
    meta,
  );

  return failure;
}

async function revertFailed<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  failure: AuthFailure,
  meta: RequestMeta,
): Promise<AuthFailure> {
  await core.emit(
    {
      type: 'email.change_revert_failed',
      ...(userId ? { userId, data: { review: true } } : {}),
      reason: failure.reason,
    },
    meta,
  );

  return failure;
}
