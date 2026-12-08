// The one role rule that both the membership guards and the invitations use.

/** The roles an organisation knows; a role is only a string to the plugins. */
export const ROLES: ReadonlySet<string> = new Set(['member', 'admin', 'owner']);

/**
 * May this role hand out `to` (or change a member from `from` to `to`)? An
 * owner may do anything; an admin manages members and admins, never an owner
 * or the owner role; a member manages nobody.
 */
export function mayManage(
  actorRole: string,
  from: string | undefined,
  to: string | undefined,
): boolean {
  if (actorRole === 'owner') return true;

  return actorRole === 'admin' && from !== 'owner' && to !== 'owner';
}
