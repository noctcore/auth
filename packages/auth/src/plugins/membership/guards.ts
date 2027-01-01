/**
 * The membership guards and flows: add a member, change a member's role, remove a member.
 *
 * Each flow runs the same checks in the same order, and each refusal is a
 * typed failure with a code, never an exception that carries membership data:
 *
 * 1. Acting on yourself is refused (`self_target`), comparing user ids.
 * 2. The actor's own membership is read from the store, never from the
 *    session, and `canManage` decides on it (`forbidden`). A lookup that throws
 *    or finds nothing refuses: the guards fail closed.
 * 3. The write is one atomic, guarded step in the store: it refuses to leave
 *    the scope without an admin (`last_admin`) and to apply a decision made on
 *    a role that changed meanwhile.
 * 4. Only with `revokeSessionsOnChange`: for an attempted change to another
 *    role, or a removal, every session of the member is revoked through the
 *    epoch fence, once before the write and once after it. The first bump runs
 *    before the store decides, so an attempt it refuses (`last_admin`, a stale
 *    or missing target) has still revoked them. A revocation that fails before
 *    the write leaves nothing changed. The bump after the write
 *    catches a login that read the old role between the two: the fence refuses
 *    it at mint, or it was minted on the first bump's epoch and dies now.
 *    Adding a member and setting the role a member already holds never revoke.
 *
 * Every flow reads the acting session through `requireActingSession` before
 * any store call (only the not-yourself refusal comes first):
 * a revoked, expired or idle session, one of another user, or one of an
 * account the app disabled acts on nothing. A request that read the account
 * as open before the disabled state was written is past this check and can
 * still finish its write.
 */
import type { MemberAction, MembershipSettings } from './options';
import { DELETION_REASON, DELETION_REQUESTED_REASON, DISABLED_REASON } from '../../core/hooks';
import type { PluginContext } from '../../core/plugin-context';
import type { MembershipStore, MemberWrite, StoredMember } from '../../ports/membership';
import type { AuthUser, StoredSession } from '../../ports/stores';
import { describeError } from '../../shared/describe-error';
import {
  fail,
  ok,
  type AuthErrorCode,
  type AuthFailure,
  type AuthResult,
} from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { unnamedSession } from '../../shared/session-shape';
import { isStorableText, storableText } from '../../shared/text';

// The plugin is written against any app's user and attribute types.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Context = PluginContext<AuthUser, any>;

export interface Runtime {
  readonly core: Context;
  readonly store: MembershipStore;
  readonly settings: MembershipSettings;
}

/** The revocation reason the hooks see when a role change or a removal ends sessions. */
export const MEMBERSHIP_REVOCATION = 'membership-changed';

/** What every membership flow takes: the acting session, the scope and the member acted on. */
export interface MemberActionInput<A> {
  readonly session: StoredSession<A>;
  readonly scope: string;
  readonly userId: string;
  readonly meta: RequestMeta;
}

export interface AddMemberInput<A> extends MemberActionInput<A> {
  readonly role: string;
}

export interface ChangeRoleInput<A> extends MemberActionInput<A> {
  readonly role: string;
}

export type RemoveMemberInput<A> = MemberActionInput<A>;

/** Adds a user to a scope. No session is revoked: nothing was taken away. */
export async function addMember<A>(
  r: Runtime,
  input: AddMemberInput<A>,
): Promise<AuthResult<StoredMember>> {
  const allowed = await authorize(r, 'add', input, input.role);

  if (!allowed.ok) return allowed;

  const member: StoredMember = { scope: input.scope, userId: input.userId, role: input.role };

  if (!(await r.store.addMember(member)))
    return refused(r, input, 'forbidden', 'already_member', 'add');

  await r.core.emit(event('membership.added', input, { to: input.role }), input.meta);

  return ok(member);
}

/** Gives a member another role. Revokes the member's sessions only with `revokeSessionsOnChange`. */
export async function changeRole<A>(
  r: Runtime,
  input: ChangeRoleInput<A>,
): Promise<AuthResult<StoredMember>> {
  const allowed = await authorize(r, 'change-role', input, input.role);

  if (!allowed.ok) return allowed;

  // authorize refuses a missing target for a role change.
  const from = (allowed.value as StoredMember).role;

  const member: StoredMember = { scope: input.scope, userId: input.userId, role: input.role };

  // The role the member already holds: nothing to write, nothing to revoke.
  if (from === input.role) return ok(member);

  await revoke(r, input.scope, input.userId);

  const write = await r.store.changeRole({
    scope: input.scope,
    userId: input.userId,
    from,
    to: input.role,
    adminRoles: r.settings.adminRoles,
  });

  if (write !== 'done') return refusedWrite(r, input, write, 'change-role');

  await revoke(r, input.scope, input.userId);
  await r.core.emit(event('membership.role_changed', input, { from, to: input.role }), input.meta);

  return ok(member);
}

/** Removes a member from a scope. Revokes the member's sessions only with `revokeSessionsOnChange`. */
export async function removeMember<A>(
  r: Runtime,
  input: RemoveMemberInput<A>,
): Promise<AuthResult<void>> {
  const allowed = await authorize(r, 'remove', input, undefined);

  if (!allowed.ok) return allowed;

  // authorize refuses a missing target for a removal.
  const from = (allowed.value as StoredMember).role;

  await revoke(r, input.scope, input.userId);

  const write = await r.store.removeMember({
    scope: input.scope,
    userId: input.userId,
    from,
    adminRoles: r.settings.adminRoles,
  });

  if (write !== 'done') return refusedWrite(r, input, write, 'remove');

  await revoke(r, input.scope, input.userId);
  await r.core.emit(event('membership.removed', input, { from }), input.meta);

  return ok();
}

/**
 * Steps 1 and 2: not yourself, a valid role, the actor and the target read
 * from the store, and `canManage` on what was read. Returns the target: null
 * when adding, and always a member for a role change or a removal.
 */
async function authorize<A>(
  r: Runtime,
  action: MemberAction,
  input: MemberActionInput<A>,
  to: string | undefined,
): Promise<AuthResult<StoredMember | null>> {
  const unnamed = unnamedSession(input.session);

  if (unnamed) return unnamedRefusal(r, input, unnamed, action);

  const actorId = input.session.userId;

  if (actorId === input.userId) return refused(r, input, 'self_target', 'target_is_actor', action);

  // An actor the app disabled (a session its revocation missed) acts on
  // nothing either; a request that read the state before the disable wrote
  // it is not stopped here.
  const acting = await r.core.requireActingSession(input.session);

  // A live session that owes an action is not signed out: its refusal stays.
  if (!acting.ok && acting.code === 'action_required')
    return refused(r, input, acting.code, acting.reason, action);

  if (!acting.ok)
    return refused(
      r,
      input,
      'session_expired',
      // The plugin's own reason for a session that is not live, kept as it was.
      acting.reason === DISABLED_REASON ? DISABLED_REASON : 'session_not_live',
      action,
    );

  // A scope, user id or role a database could not hold (a NUL, a lone
  // surrogate) is refused before any membership store call.
  if (!isStorableText(input.scope) || !isStorableText(input.userId))
    return refused(r, input, 'forbidden', 'invalid_target', action);

  if (to !== undefined && (!isStorableText(to) || to.length === 0))
    return refused(r, input, 'forbidden', 'invalid_role', action);

  try {
    const actor = await r.store.findMember(input.scope, actorId);

    if (!actor) return await refused(r, input, 'forbidden', 'actor_not_member', action);

    const target = await r.store.findMember(input.scope, input.userId);

    if (action === 'add' ? target !== null : target === null) {
      const reason = action === 'add' ? 'already_member' : 'target_missing';

      return await refused(r, input, 'forbidden', reason, action);
    }

    const from = target?.role;

    if (!(await r.settings.canManage({ actor, action, userId: input.userId, from, to })))
      return await refused(r, input, 'forbidden', 'not_allowed', action);

    // After `canManage`, so the answer tells only an actor allowed to add
    // this user anything about the account.
    if (action === 'add' && (await beingDeleted(r, input.userId)))
      return await refused(r, input, 'forbidden', 'target_being_deleted', action);

    return ok(target);
  } catch (error) {
    r.core.logger.error('Membership check failed', {
      action,
      userId: actorId,
      error: describeError(error),
    });

    return refused(r, input, 'forbidden', 'check_failed', action);
  }
}

/**
 * Whether a deletion is pending or under way on the user's account. Such a
 * user is not added: the erasure lists the account's memberships once (on
 * Redis a SCAN, which can miss a key written during the walk). An add that
 * passed this read just before the state was written can still land after
 * the walk; the erasure's `afterAccountDeleted` sweep removes it. A user id
 * the store does not hold is not refused here: the app decides who it adds.
 */
async function beingDeleted(r: Runtime, userId: string): Promise<boolean> {
  const reason = (await r.core.users.findDisabled?.(userId))?.reason;

  return reason === DELETION_REASON || reason === DELETION_REQUESTED_REASON;
}

/** Revokes every session of the member, when the app turned revocation on. */
async function revoke(r: Runtime, scope: string, userId: string): Promise<void> {
  if (r.settings.revokeSessionsOnChange)
    await r.core.revokeAllSessions(userId, MEMBERSHIP_REVOCATION, { scope });
}

/** The refusal of a guarded write that did not happen. */
function refusedWrite<A>(
  r: Runtime,
  input: MemberActionInput<A>,
  write: Exclude<MemberWrite, 'done'>,
  action: MemberAction,
): Promise<AuthFailure> {
  if (write === 'last_admin')
    return refused(r, input, 'last_admin', 'would_remove_last_admin', action);

  return refused(
    r,
    input,
    'forbidden',
    write === 'missing' ? 'target_missing' : 'target_changed',
    action,
  );
}

/**
 * The refusal of a value that is no session object: its row names no actor,
 * since the value names no user.
 */
async function unnamedRefusal<A>(
  r: Runtime,
  input: MemberActionInput<A>,
  failure: AuthFailure,
  action: MemberAction,
): Promise<AuthFailure> {
  await r.core.emit(
    { type: 'membership.refused', reason: failure.reason, data: data(input, { action }) },
    input.meta,
  );

  return failure;
}

/** Writes the audit row of a refusal and returns the failure. */
async function refused<A>(
  r: Runtime,
  input: MemberActionInput<A>,
  code: AuthErrorCode,
  reason: string,
  action: MemberAction,
): Promise<AuthFailure> {
  await r.core.emit(
    { ...event('membership.refused', input, {}), reason, data: data(input, { action }) },
    input.meta,
  );

  return fail(code, reason);
}

function event<A>(
  type:
    'membership.added' | 'membership.role_changed' | 'membership.removed' | 'membership.refused',
  input: MemberActionInput<A>,
  extra: Readonly<Record<string, string>>,
) {
  return { type, userId: input.session.userId, data: data(input, extra) };
}

/** What the row holds for a scope or target that is not a string at all. */
const NOT_A_STRING = '[non-string]';

/** Request text for an audit row: made storable, or a fixed marker for a value that is no string. */
function rowText(value: unknown): string {
  return typeof value === 'string' ? storableText(value) : NOT_A_STRING;
}

/**
 * The ids and roles of an audit row. Never an email, never a session id. The
 * scope and target are request text on a refusal for `invalid_target`, so a
 * lone surrogate or NUL becomes U+FFFD: an app's jsonb sink would throw on it
 * and the row would be lost.
 */
function data<A>(input: MemberActionInput<A>, extra: Readonly<Record<string, string>>) {
  return { scope: rowText(input.scope), target: rowText(input.userId), ...extra };
}
