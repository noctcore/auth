/**
 * The invitee's side: accept into an existing account, or create the account
 * by accepting.
 *
 * - `accept` needs a session, unless `acceptWithoutSession` is on and the
 *   caller passes `session: null`: then the account is the one holding the
 *   invited address. A session is read live with the account's disabled
 *   state (`requireActingSession`) once the token is found, so a revoked
 *   session, or one of a disabled account its revocation missed, accepts
 *   nothing. Either way that account's address must be verified and
 *   equal the invited one (both normalised); otherwise nothing is spent. An
 *   unverified account is never attached, which stops an attacker who
 *   registered the address first (pre-hijacking) from collecting the
 *   invitation. It issues no session, so a second factor is never skipped
 *   and a link alone never signs anyone in.
 * - `register` is for an address with no account that is not held for the
 *   owner of an email change that can still be reverted (either answers
 *   `email_in_use` and spends nothing). It creates the account with the
 *   address verified (the token proves the mailbox), then issues a session
 *   through `issueSession` with `via: 'invitation'`, where the hooks
 *   (two-factor included) decide as for any other session.
 *
 * Both ask `email.domainPolicy` about the invited address again, before the
 * account or the address is looked up (the rule can change after `create`):
 * a denied domain answers `email_domain_not_allowed` and spends nothing.
 *
 * Both spend the invitation with the store's atomic `consume`, so two clicks
 * or two browsers cannot both accept, and both check the inviter again first:
 * an inviter disabled or deleted always refuses, and `recheckInviter` (on
 * by default) also asks `authorize` again.
 */
import { DISABLED_REASON } from '../../core/hooks';
import type { IssuedSession } from '../../core/plugin-context';
import { secretsEqual } from '../../crypto/hash';
import { isTokenShape } from '../../crypto/random';
import type { StoredInvitation } from '../../ports/invitations';
import type { AuthUser, StoredSession } from '../../ports/stores';
import { describeError } from '../../shared/describe-error';
import type { NormalizedEmail } from '../../shared/email';
import { frozenUser, readableId, viewWith } from '../../shared/frozen';
import { ok, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { unnamedSession } from '../../shared/session-shape';
import {
  allowed,
  deadActor,
  limit,
  refused,
  view,
  tokenHash,
  type InvitationView,
  type Runtime,
} from './runtime';

export interface AcceptInvitationInput<A> {
  /**
   * The signed-in session. `null` only with `acceptWithoutSession` on (it is
   * refused otherwise): then the account holding the invited address accepts.
   */
  readonly session: StoredSession<A> | null;
  readonly token: string;
  readonly meta: RequestMeta;
}

export interface RegisterByInvitationInput {
  readonly token: string;
  readonly password: string;
  readonly meta: RequestMeta;
}

export interface RegisteredByInvitation<A> {
  readonly invitation: InvitationView;
  readonly session: IssuedSession<A>;
}

export async function acceptInvitation<A>(
  r: Runtime,
  input: AcceptInvitationInput<A>,
): Promise<AuthResult<InvitationView>> {
  const { session, meta } = input;

  // Refused before the token is looked up: with the option off, a link alone does nothing.
  if (!session && !r.settings.acceptWithoutSession)
    return refused(r, 'forbidden', 'session_required', null, meta);

  const found = await pending(r, input.token, meta);

  if (!found.ok) return found;

  const invitation = found.value;
  // Only `null` means no session: any other value that is no session object
  // (`undefined`, `''` and `0` too) is refused below and names no user.
  const unnamed = session === null ? null : unnamedSession(session);

  // Before the account is read: the answer is the same whoever holds the address.
  if (deniedDomain(r, invitation))
    return refused(
      r,
      'email_domain_not_allowed',
      'email_domain_denied',
      unnamed ? null : (session?.userId ?? null),
      meta,
    );

  if (unnamed) return refused(r, unnamed.code, unnamed.reason, null, meta);

  // After the token checks, so every token that is not a live invitation
  // answers the same; before the account is read or anything is spent.
  const dead = session ? await deadActor(r, session, meta) : null;

  if (dead) return dead;

  const account = session
    ? await r.core.users.findById(session.userId)
    : await holderOf(r, invitation);

  if (!account)
    return session
      ? refused(r, 'forbidden', 'user_missing', session.userId, meta)
      : refused(r, 'forbidden', 'account_missing', null, meta);

  // The same frozen view `onAccept` gets on the sign-up path.
  const frozen = handedOver(r, account);

  if (!frozen.ok) return refused(r, 'forbidden', frozen.reason, session?.userId ?? null, meta);

  const user = frozen.value;

  // A disabled account joins nothing: the answer of a missing one. With a
  // session, only a disable whose state landed after the session check
  // reaches this.
  if (await r.core.isAccountDisabled(user.id))
    return refused(r, 'forbidden', DISABLED_REASON, session?.userId ?? null, meta);

  // core.normalizeEmail answers null for an invalid address; two nulls are no match.
  const userEmail = r.core.normalizeEmail(user.email);

  if (!userEmail || userEmail !== r.core.normalizeEmail(invitation.email))
    return refused(r, 'forbidden', 'email_mismatch', user.id, meta);

  if (!user.emailVerified) return refused(r, 'forbidden', 'email_not_verified', user.id, meta);

  const spent = await spend(r, invitation, user.id, meta);

  if (!spent.ok) return spent;

  await accepted(r, user, spent.value, false, meta, session === null);

  return ok(view(spent.value));
}

export async function registerByInvitation<A>(
  r: Runtime,
  input: RegisterByInvitationInput,
): Promise<AuthResult<RegisteredByInvitation<A>>> {
  const { meta } = input;
  const found = await pending(r, input.token, meta);

  if (!found.ok) return found;

  const invitation = found.value;
  const email = r.core.normalizeEmail(invitation.email);

  if (!email) return refused(r, 'invalid_token', 'invitation_email_invalid', null, meta);

  // The policy may have changed since `create`. Before the hash and the lookups, as at sign-up.
  if (!r.core.admitsDomain(email))
    return refused(r, 'email_domain_not_allowed', 'email_domain_denied', null, meta);

  // Before the lookup, so a taken address and a free one both pay for the hash.
  const hashed = await r.core.hashNewPassword(input.password, meta);

  if (!hashed.ok) return refused(r, hashed.code, hashed.reason, null, meta);

  // Not spent: the owner of the address signs in and calls `accept`. An
  // address held for its old owner while an email change away from it can
  // still be reverted answers the same, or the revert would have nowhere to
  // go back to. The account first, then the hold: a confirm writes the hold
  // before it moves the address, so a confirm that lands between the two
  // reads is seen by one of them.
  if ((await r.core.findCredentialByEmail(email)) || (await r.core.isAddressHeld(email)))
    return refused(r, 'email_in_use', 'email_taken', null, meta);

  const spent = await spend(r, invitation, null, meta);

  if (!spent.ok) return spent;

  const created = await createAccount(r, email, hashed.value);

  // An account appeared for the address between the lookup and here: the invitation is spent.
  if (!created) return refused(r, 'email_in_use', 'email_taken', null, meta);

  // A frozen view, id and email pinned, taken before anything else reads the
  // store's object: no hook can point the membership or the session at
  // another account, and a field that throws is a refusal, not a throw.
  const stored = handedOver(r, created);

  if (!stored.ok) return refused(r, 'forbidden', stored.reason, readableId(created) ?? null, meta);

  // The invitation proved the address, but the store may refuse the mark (an
  // app's write guard, such as the Prisma store's `writeWhere`) or fail at it:
  // then the account goes on unverified, as the store holds it, never as
  // verified. A failure is logged, not thrown: the invitation is spent and the
  // account exists, so the membership and the session must still follow.
  const verified = await markVerified(r, stored.value.id, email);

  // Built from the view, which holds only data: nothing here can throw, and
  // the result is a view as well, so the session is issued from it as it is.
  const user: AuthUser = viewWith(stored.value, { emailVerified: verified });

  for (const hook of r.core.hooks.afterRegister) await hook({ user, meta });

  await r.core.emit({ type: 'register.created', userId: user.id }, meta);
  await accepted(r, user, spent.value, true, meta);

  const issued = await r.core.issueSession(user, { via: 'invitation', meta });

  return issued.ok ? ok({ invitation: view(spent.value), session: issued.value }) : issued;
}

/**
 * Whether `email.domainPolicy` now refuses the invited address: it may have
 * changed since `create` checked it. An address the normaliser refuses is
 * left to the address check that follows (`email_mismatch`).
 */
function deniedDomain(r: Runtime, invitation: StoredInvitation): boolean {
  const email = r.core.normalizeEmail(invitation.email);

  return email !== null && !r.core.admitsDomain(email);
}

/** The frozen view of a user for the hooks and `onAccept`; a refusal is logged. */
function handedOver(r: Runtime, user: AuthUser): AuthResult<AuthUser> {
  const frozen = frozenUser(user);

  if (!frozen.ok)
    r.core.logger.error('A user handed to the hooks could not be frozen; refused', {
      context: 'invitation',
      reason: frozen.reason,
    });

  return frozen;
}

/**
 * The account an invitation sign-up creates. A create that throws may have
 * committed (the connection dropped after the commit), and the invitation is
 * already spent, so the address is read again: an account holding the
 * password hash this sign-up made (salted, so no other write left it there)
 * is the one this create wrote, and the sign-up goes on with it, as if the
 * store had answered. Otherwise, or when that read fails too, the store's
 * error is thrown; the sign-up has issued no session to end.
 */
async function createAccount(
  r: Runtime,
  email: NormalizedEmail,
  passwordHash: string,
): Promise<AuthUser | null> {
  try {
    return await r.core.users.create({ email, passwordHash });
  } catch (error) {
    const written = await createdDespite(r, email, passwordHash);

    if (!written) throw error;

    return written;
  }
}

/** The account at `email` when it holds `passwordHash`, read without the hash; null otherwise or when a read fails. */
async function createdDespite(
  r: Runtime,
  email: NormalizedEmail,
  passwordHash: string,
): Promise<AuthUser | null> {
  try {
    const found = await r.core.findCredentialByEmail(email);

    if (!found || found.passwordHash === null || !secretsEqual(found.passwordHash, passwordHash))
      return null;

    // By id, so the hooks and `onAccept` never see the password hash.
    return await r.core.users.findById(found.id);
  } catch {
    return null;
  }
}

/** The verified mark after an invitation sign-up: false when the store refuses or fails it. */
async function markVerified(r: Runtime, userId: string, email: NormalizedEmail): Promise<boolean> {
  try {
    return await r.core.users.markEmailVerified(userId, email);
  } catch (error) {
    r.core.logger.error('Marking an invited address verified failed', {
      userId,
      error: describeError(error),
    });

    return false;
  }
}

/**
 * The live invitation a token names. Every way of not finding one (junk,
 * unknown, expired) is the same `invalid_token`, after one per-IP hit.
 */
async function pending(
  r: Runtime,
  token: string,
  meta: RequestMeta,
): Promise<AuthResult<StoredInvitation>> {
  const limited = await limit(r, 'ip', r.core.throttle.ipKey(meta.ip), r.settings.perIp, meta);

  if (limited) return limited;

  if (!isTokenShape(token)) return refused(r, 'invalid_token', 'malformed_token', null, meta);

  const invitation = await r.store.findByHash(tokenHash(token));

  if (!invitation) return refused(r, 'invalid_token', 'unknown_token', null, meta);

  if (invitation.expiresAt <= r.core.clock.now())
    return refused(r, 'invalid_token', 'expired_token', null, meta);

  return ok(invitation);
}

/**
 * The account holding the invited address, for an accept with no session.
 * Read again by id, so `onAccept` never sees the password hash.
 */
async function holderOf(r: Runtime, invitation: StoredInvitation): Promise<AuthUser | null> {
  const email = r.core.normalizeEmail(invitation.email);
  const credential = email ? await r.core.findCredentialByEmail(email) : null;

  return credential ? r.core.users.findById(credential.id) : null;
}

/** Checks the inviter again, then spends the invitation atomically. */
async function spend(
  r: Runtime,
  invitation: StoredInvitation,
  userId: string | null,
  meta: RequestMeta,
): Promise<AuthResult<StoredInvitation>> {
  // An inviter the app disabled leaves nothing acceptable behind, whatever
  // `recheckInviter` says: the disable withdraws its invitations, and this
  // covers one its hooks step left (or one sent while the disable ran).
  if (await r.core.isAccountDisabled(invitation.inviterId)) {
    await r.store.revoke(invitation.scope, invitation.id);

    return refused(r, 'invalid_token', 'inviter_disabled', userId, meta);
  }

  // A deleted inviter neither, whatever `recheckInviter` says: the erasure
  // deletes its invitations, and this covers one sent while it ran.
  const inviter = await r.core.users.findById(invitation.inviterId);

  if (!inviter) {
    await r.store.revoke(invitation.scope, invitation.id);

    return refused(r, 'invalid_token', 'inviter_deleted', userId, meta);
  }

  if (r.settings.recheckInviter && !(await inviterStillAllowed(r, invitation, inviter))) {
    await r.store.revoke(invitation.scope, invitation.id);

    return refused(r, 'invalid_token', 'inviter_not_allowed', userId, meta);
  }

  const consumed = await r.store.consume(invitation.hash);

  // Accepted, revoked or replaced meanwhile.
  if (!consumed) return refused(r, 'invalid_token', 'already_spent', userId, meta);

  return ok(consumed);
}

async function inviterStillAllowed(
  r: Runtime,
  invitation: StoredInvitation,
  inviter: AuthUser,
): Promise<boolean> {
  return allowed(r, {
    user: inviter,
    scope: invitation.scope,
    action: 'create',
    // Stored normalised by `create`.
    email: invitation.email as NormalizedEmail,
    payload: invitation.payload,
  });
}

/** Runs the app's `onAccept`, then writes the audit row. A throw reaches the caller. */
async function accepted(
  r: Runtime,
  user: AuthUser,
  invitation: StoredInvitation,
  created: boolean,
  meta: RequestMeta,
  withoutSession = false,
): Promise<void> {
  await r.settings.onAccept({ user, invitation, created, meta });

  await r.core.emit(
    {
      type: 'invitation.accepted',
      userId: user.id,
      data: {
        scope: invitation.scope,
        invitation: invitation.id,
        created,
        ...(withoutSession ? { withoutSession } : {}),
      },
    },
    meta,
  );
}
