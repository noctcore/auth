/**
 * @noctcore/auth/membership: the guards every multi-user app needs around
 * roles and usually gets wrong. Nobody acts on themselves, the last admin of a
 * scope can be neither demoted nor removed (decided atomically by the store, so
 * two admins demoting each other at once cannot leave none), and the acting
 * user's role is read from the store on every call. Apps that copy roles into
 * sessions turn on `revokeSessionsOnChange`, so an attempted role change or a
 * removal revokes the member's sessions through the epoch fence, even one the
 * store then refuses.
 *
 * It is a plugin: flows under `auth.membership`, never HTTP endpoints. It does
 * not scope data: filtering every query by tenant stays in the app.
 *
 * ```ts
 * const auth = createAuth({ ...config, plugins: [membership({ store, adminRoles: ['owner'] })] });
 * const result = await auth.membership.changeRole({ session, scope: orgId, userId, role: 'member', meta });
 * if (!result.ok && result.code === 'last_admin') {
 *   // tell the admin to promote someone else first
 * }
 * ```
 *
 * Guide: Build, "Membership guards".
 */
import {
  addMember,
  changeRole,
  removeMember,
  type AddMemberInput,
  type ChangeRoleInput,
  type Context,
  type RemoveMemberInput,
  type Runtime,
} from './guards';
import { exportMemberships, lastAdminScopes, removeMemberships } from './deletion';
import { resolveSettings, type MembershipOptions } from './options';
import { definePlugin } from '../../core/plugins';
import { AuthConfigError } from '../../shared/errors';

export { MEMBERSHIP_REVOCATION } from './guards';
export type {
  AddMemberInput,
  ChangeRoleInput,
  MemberActionInput,
  RemoveMemberInput,
} from './guards';
export type { ManageContext, MemberAction, MembershipOptions } from './options';
export type { MembershipStore, MemberWrite, StoredMember } from '../../ports/membership';

/**
 * The membership plugin. `A` is the app's session attribute type, so the
 * sessions the flows take are typed like the core's.
 */
export function membership<A = Record<string, never>>(options: MembershipOptions) {
  const settings = resolveSettings(options);
  let runtime: Runtime | null = null;

  const bound = (): Runtime => {
    if (!runtime) throw new AuthConfigError('membership: the plugin is not bound to createAuth');

    return runtime;
  };

  return definePlugin({
    id: 'membership',
    stores: { store: options.store },
    hooks: {
      // A deletion that would leave a scope without an admin is refused
      // before anything is written; the memberships go after the sessions.
      beforeAccountDeletion: async ({ userId, scopes }) => ({
        lastAdminOf: await lastAdminScopes(bound(), userId, scopes),
      }),
      onAccountDeleted: ({ userId, scopes }) => removeMemberships(bound(), userId, scopes),
      // A membership an admin added while the erasure ran, after the walk
      // above: removed with the plain guarded write, no decision applied.
      afterAccountDeleted: ({ userId }) => removeMemberships(bound(), userId, new Map()),
      accountExport: ({ userId }) => exportMemberships(bound(), userId),
    },
    flows: (context) => {
      if (runtime) throw new AuthConfigError('membership: one plugin instance per createAuth');

      const r: Runtime = { core: context as Context, store: options.store, settings };

      runtime = r;

      return {
        /** Adds a user to a scope with a role. */
        add: (input: AddMemberInput<A>) => addMember(r, input),
        /** Gives a member another role; revokes the member's sessions only with `revokeSessionsOnChange`. */
        changeRole: (input: ChangeRoleInput<A>) => changeRole(r, input),
        /** Removes a member from a scope; revokes the member's sessions only with `revokeSessionsOnChange`. */
        remove: (input: RemoveMemberInput<A>) => removeMember(r, input),
      };
    },
  });
}
