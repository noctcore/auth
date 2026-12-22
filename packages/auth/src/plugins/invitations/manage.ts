/**
 * The inviter's side: create, list and revoke invitations.
 *
 * `create` never reads the invited address from the user store, so its answer
 * and its mail are the same for an address with an account and one without.
 * Every call needs a live session of an account the app has not disabled.
 * Creating needs that session, the app's `authorize`, and room in three windows
 * (per IP, per inviter, per address); a second live invitation for the same
 * scope and address sends no mail.
 */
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
import { mailLink } from '../../core/mail-link';
import { generateToken } from '../../crypto/random';
import type { StoredInvitation } from '../../ports/invitations';
import type { StoredSession } from '../../ports/stores';
import { ok, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { unnamedSession } from '../../shared/session-shape';
import { isStorableText } from '../../shared/text';

export interface CreateInvitationInput<A> {
  readonly session: StoredSession<A>;
  readonly scope: string;
  readonly email: string;
  /** What `onAccept` should know: a role, say. Stored as given. */
  readonly payload?: Readonly<Record<string, string>>;
  readonly meta: RequestMeta;
}

export interface CreatedInvitation {
  /**
   * The new invitation, or null when a live one already exists for this scope
   * and address: then nothing was written and no mail was sent.
   */
  readonly invitation: InvitationView | null;
}

export interface ListInvitationsInput<A> {
  readonly session: StoredSession<A>;
  readonly scope: string;
  readonly meta: RequestMeta;
}

export interface RevokeInvitationInput<A> {
  readonly session: StoredSession<A>;
  readonly scope: string;
  /** The invitation's id (from `create` or `list`). */
  readonly id: string;
  readonly meta: RequestMeta;
}

export async function createInvitation<A>(
  r: Runtime,
  input: CreateInvitationInput<A>,
): Promise<AuthResult<CreatedInvitation>> {
  const { session, scope, meta } = input;
  const unnamed = unnamedSession(session);

  if (unnamed) return refused(r, unnamed.code, unnamed.reason, null, meta);

  // The domain policy too, the same decision `accept` and `register` make again.
  const parsed = r.core.parseNewEmail(input.email);

  if (!parsed.ok) return refused(r, parsed.code, parsed.reason, session.userId, meta);

  const email = parsed.value;

  const payload = { ...input.payload };

  // Text a database could not hold (a NUL, a lone surrogate) never reaches the store.
  if (!isStorableText(scope)) return refused(r, 'forbidden', 'invalid_scope', session.userId, meta);

  if (
    !Object.entries(payload).every(([key, value]) => isStorableText(key) && isStorableText(value))
  )
    return refused(r, 'forbidden', 'invalid_payload', session.userId, meta);

  const inviter = await r.core.users.findById(session.userId);

  if (!inviter) return refused(r, 'forbidden', 'inviter_missing', session.userId, meta);

  const dead = await deadActor(r, session, meta);

  if (dead) return dead;

  const limited =
    (await limit(r, 'ip', r.core.throttle.ipKey(meta.ip), r.settings.perIp, meta)) ??
    (await limit(r, 'inviter', inviter.id, r.settings.perInviter, meta));

  if (limited) return limited;

  if (!(await allowed(r, { user: inviter, scope, action: 'create', email, payload })))
    return refused(r, 'forbidden', 'not_allowed', inviter.id, meta);

  const perAddress = await limit(r, 'address', email, r.settings.perAddress, meta);

  if (perAddress) return perAddress;

  const token = generateToken(r.core.random);
  const now = r.core.clock.now();

  // Built before the row is written: a `url` that throws leaves no invitation
  // that nobody was mailed, which would refuse the next one as a duplicate.
  const link = mailLink(
    r.core,
    { option: 'invitations: url', mail: 'invitation', url: r.settings.url },
    token,
    inviter.id,
  );

  const invitation: StoredInvitation = {
    // 128 random bits: an id to show and revoke by, never a credential.
    id: generateToken(r.core.random).slice(0, 32),
    hash: tokenHash(token),
    scope,
    email,
    inviterId: inviter.id,
    payload,
    createdAt: now,
    expiresAt: now + r.settings.ttlMs,
  };

  if (!(await r.store.create(invitation, now))) {
    await r.core.emit(
      { type: 'invitation.deduplicated', userId: inviter.id, data: { scope } },
      meta,
    );

    return ok({ invitation: null });
  }

  r.core.mail({
    type: 'invitation',
    to: email,
    scope,
    inviterId: inviter.id,
    url: link,
    expiresAt: new Date(invitation.expiresAt),
  });

  await r.core.emit(
    { type: 'invitation.created', userId: inviter.id, data: { scope, invitation: invitation.id } },
    meta,
  );

  return ok({ invitation: view(invitation) });
}

export async function listInvitations<A>(
  r: Runtime,
  input: ListInvitationsInput<A>,
): Promise<AuthResult<InvitationView[]>> {
  const permitted = await permit(r, input, 'list');

  if (!permitted.ok) return permitted;

  const pending = await r.store.listByScope(input.scope, r.core.clock.now());

  return ok(pending.map(view));
}

export async function revokeInvitation<A>(
  r: Runtime,
  input: RevokeInvitationInput<A>,
): Promise<AuthResult<void>> {
  const permitted = await permit(r, input, 'revoke');

  if (!permitted.ok) return permitted;

  if (!isStorableText(input.id) || !(await r.store.revoke(input.scope, input.id)))
    return refused(r, 'forbidden', 'invitation_missing', input.session.userId, input.meta);

  await r.core.emit(
    {
      type: 'invitation.revoked',
      userId: input.session.userId,
      data: { scope: input.scope, invitation: input.id },
    },
    input.meta,
  );

  return ok(undefined);
}

/** The session's user, read from the store, must act live and pass `authorize` for this action. */
async function permit<A>(
  r: Runtime,
  input: ListInvitationsInput<A>,
  action: 'list' | 'revoke',
): Promise<AuthResult<void>> {
  const { session, scope, meta } = input;
  const unnamed = unnamedSession(session);

  if (unnamed) return refused(r, unnamed.code, unnamed.reason, null, meta);

  if (!isStorableText(scope)) return refused(r, 'forbidden', 'invalid_scope', session.userId, meta);

  const user = await r.core.users.findById(session.userId);

  if (!user) return refused(r, 'forbidden', 'inviter_missing', session.userId, meta);

  const dead = await deadActor(r, session, meta);

  if (dead) return dead;

  if (!(await allowed(r, { user, scope, action })))
    return refused(r, 'forbidden', 'not_allowed', user.id, meta);

  return ok(undefined);
}
