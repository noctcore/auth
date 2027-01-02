/**
 * The membership plugin's part in deleting an account (`auth.accounts.delete`
 * and the user's own `requestDeletion`): its memberships go through the same
 * last-admin guard as any removal.
 *
 * - `beforeAccountDeletion`, before anything is written: every scope where
 *   the account holds an admin role and no other member does, and the app
 *   passed no usable decision, is named, which refuses the deletion with
 *   `last_admin`. A `transfer` decision is usable when `to` is another
 *   member of the scope; `delete-scope` always is.
 * - `onAccountDeleted`, after the account's sessions and links are gone:
 *   a decision is carried out only for a scope the account is still the
 *   last admin of, read again at that moment; for any other scope it is
 *   ignored, so a member who is not an admin, or an admin beside another,
 *   cannot remove a scope or hand out a role by deleting their own account.
 *   There a `transfer` gives the deleted member's role to `to` (a guarded
 *   role change), `delete-scope` removes every member of the scope with the
 *   guard off; every other membership is removed through the guarded
 *   `removeMember`. A removal the
 *   store refuses (an admin demoted meanwhile left this account the last)
 *   throws, so the erasure stops before the user row and a repeat, given a
 *   decision, finishes it.
 *
 * Each removal writes `membership.removed` with `userId` the deleted
 * account, `data.target` the member removed and `data.via` `account-deleted`.
 */
import type { Runtime } from './guards';
import { MEMBERSHIP_REVOCATION } from './guards';
import type { ScopeDecision, ScopeDecisions } from '../../core/hooks';
import type { ExportedMembership } from '../../ports/account-export';
import type { MembershipStore, StoredMember } from '../../ports/membership';
import { AuthConfigError } from '../../shared/errors';

/** What a member removed by a deletion is marked with in its audit row. */
const VIA = 'account-deleted';

/** How many times a removal that met a role changed meanwhile is read and tried again. */
const STALE_RETRIES = 3;

type ListingStore = MembershipStore & Required<Pick<MembershipStore, 'listByUser'>>;

/** The store, when it can list a user's memberships; `AuthConfigError` naming the call otherwise. */
function listing(store: MembershipStore, doing = 'deleting'): ListingStore {
  if (typeof store.listByUser !== 'function')
    throw new AuthConfigError(
      `membership: ${doing} an account needs a membership store with listByUser`,
    );

  return store as ListingStore;
}

/** The `accountExport` section: every scope the user belongs to, with the role. */
export async function exportMemberships(
  r: Runtime,
  userId: string,
): Promise<{ readonly memberships: ExportedMembership[] }> {
  const members = await listing(r.store, 'exporting').listByUser(userId);

  return { memberships: members.map((member) => ({ scope: member.scope, role: member.role })) };
}

const isAdmin = (r: Runtime, role: string) => r.settings.adminRoles.includes(role);

/** Whether the decision can be carried out for this scope. */
async function usable(
  r: Runtime,
  member: StoredMember,
  decision: ScopeDecision | undefined,
): Promise<boolean> {
  if (decision?.action === 'delete-scope') return true;
  if (decision?.action !== 'transfer' || decision.to === member.userId) return false;

  return (await r.store.findMember(member.scope, decision.to)) !== null;
}

/** Whether `member` is the only admin of its scope, read now. */
async function soleAdmin(r: Runtime, member: StoredMember): Promise<boolean> {
  if (!isAdmin(r, member.role)) return false;

  const others = (await r.store.listMembers(member.scope)).filter(
    (m) => m.userId !== member.userId && isAdmin(r, m.role),
  );

  return others.length === 0;
}

/** The scopes the deletion of `userId` would leave without an admin, given `scopes`. */
export async function lastAdminScopes(
  r: Runtime,
  userId: string,
  scopes: ScopeDecisions,
): Promise<string[]> {
  const store = listing(r.store);
  const blocked: string[] = [];

  for (const member of await store.listByUser(userId)) {
    if (!(await soleAdmin(r, member))) continue;

    if (!(await usable(r, member, scopes.get(member.scope)))) blocked.push(member.scope);
  }

  return blocked;
}

/** Removes every membership of the deleted account, carrying out the decisions. */
export async function removeMemberships(
  r: Runtime,
  userId: string,
  scopes: ScopeDecisions,
): Promise<void> {
  const store = listing(r.store);

  for (const member of await store.listByUser(userId)) {
    // A decision counts only where the account is the last admin now: a
    // member, or an admin beside another (one who joined during a grace
    // period included), gets the plain guarded removal.
    const decision = (await soleAdmin(r, member)) ? scopes.get(member.scope) : undefined;

    if (decision?.action === 'delete-scope') {
      await deleteScope(r, userId, member.scope);
      continue;
    }

    if (decision?.action === 'transfer') await transfer(r, userId, member, decision.to);

    await removeGuarded(r, userId, member);
  }
}

/**
 * Gives the deleted admin's role to `to`. Only reached for a sole admin, so
 * `to` holds no admin role; an heir who left meanwhile gets nothing, and the
 * guarded removal after it then refuses the last admin.
 */
async function transfer(r: Runtime, userId: string, member: StoredMember, to: string) {
  const heir = await r.store.findMember(member.scope, to);

  if (!heir) return;

  const write = await r.store.changeRole({
    scope: member.scope,
    userId: to,
    from: heir.role,
    to: member.role,
    adminRoles: r.settings.adminRoles,
  });

  if (write !== 'done')
    throw new Error(`membership: the transfer of a deleted admin's role was refused (${write})`);

  await revokeMember(r, member.scope, to);

  await r.core.emit(
    {
      type: 'membership.role_changed',
      userId,
      data: { scope: member.scope, target: to, from: heir.role, to: member.role, via: VIA },
    },
    undefined,
  );
}

/** Removes the member through the guard, reading it again when its role changed meanwhile. */
async function removeGuarded(r: Runtime, userId: string, member: StoredMember): Promise<void> {
  let current: StoredMember | null = member;

  for (let attempt = 0; current && attempt < STALE_RETRIES; attempt++) {
    const write = await r.store.removeMember({
      scope: current.scope,
      userId: current.userId,
      from: current.role,
      adminRoles: r.settings.adminRoles,
    });

    if (write === 'done') return removed(r, userId, current);
    if (write === 'missing') return;
    if (write === 'last_admin')
      throw new Error('membership: the deleted account is the last admin of a scope');

    current = await r.store.findMember(member.scope, member.userId);
  }

  if (current)
    throw new Error("membership: a deleted account's role kept changing during its removal");
}

/** Removes every member of the scope, the guard off: the app deletes the scope itself. */
async function deleteScope(r: Runtime, userId: string, scope: string): Promise<void> {
  const members = await r.store.listMembers(scope);

  // The deleted account last, so a repeat after a failure still finds the
  // scope through its membership.
  members.sort((a, b) => Number(a.userId === userId) - Number(b.userId === userId));

  for (const member of members) {
    const write = await r.store.removeMember({
      scope,
      userId: member.userId,
      from: member.role,
      adminRoles: [],
    });

    if (write === 'stale')
      throw new Error('membership: a member changed role while its scope was deleted');

    if (write !== 'done') continue;

    if (member.userId !== userId) await revokeMember(r, scope, member.userId);

    await removed(r, userId, member);
  }
}

/** Ends the sessions of a member whose role changed, when the app turned that on. */
async function revokeMember(r: Runtime, scope: string, memberId: string): Promise<void> {
  if (r.settings.revokeSessionsOnChange)
    await r.core.revokeAllSessions(memberId, MEMBERSHIP_REVOCATION, { scope });
}

async function removed(r: Runtime, userId: string, member: StoredMember): Promise<void> {
  await r.core.emit(
    {
      type: 'membership.removed',
      userId,
      data: { scope: member.scope, target: member.userId, from: member.role, via: VIA },
    },
    undefined,
  );
}
