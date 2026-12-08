// Organisations, with the membership guards (`@noctcore/auth/membership`).
//   POST   /api/orgs                         signed in; the caller becomes its owner
//   POST   /api/orgs/:org/members/:user      { role }: change a role (owners for the owner role)
//   DELETE /api/orgs/:org/members/:user      remove a member (owners for an owner)
//
// There is no route that adds someone by user id: adding a user who never
// asked to join is app policy, and the `canManage` rule in src/auth.ts refuses
// it. Members join through an invitation they accept (routes/invitations.ts).
// The flows refuse self-targets and the last admin, and revoke on change.
import { randomBytes } from 'node:crypto';
import { decodeSegment, failure, noSession, send, str } from '../http';
import type { App, Route } from '../types';

/** /api/orgs/:org/members/:user */
const MEMBERS = /^\/api\/orgs\/([0-9a-f]{16})\/members\/([^/]+)$/u;

export function orgRoutes({ auth, members }: App): Route[] {
  return [
    {
      method: 'POST',
      path: '/api/orgs',
      handler: async ({ res, session }) => {
        if (!session) return noSession(res);

        // A server-made id: nobody can claim an organisation that already exists.
        const orgId = randomBytes(8).toString('hex');

        await members.addMember({ scope: orgId, userId: session.userId, role: 'owner' });

        return send(res, 201, { orgId });
      },
    },

    {
      method: 'POST',
      path: MEMBERS,
      handler: async ({ res, session, body, meta }, match) => {
        if (!session) return noSession(res);

        const userId = decodeSegment(match[2] ?? '');

        if (userId === null) return send(res, 400, { error: { code: 'invalid_request' } });

        const result = await auth.membership.changeRole({
          session,
          scope: match[1] ?? '',
          userId,
          role: str(body['role']),
          meta,
        });

        return result.ok ? send(res, 200, { member: result.value }) : failure(res, result);
      },
    },

    {
      method: 'DELETE',
      path: MEMBERS,
      handler: async ({ res, session, meta }, match) => {
        if (!session) return noSession(res);

        const userId = decodeSegment(match[2] ?? '');

        if (userId === null) return send(res, 400, { error: { code: 'invalid_request' } });

        const result = await auth.membership.remove({
          session,
          scope: match[1] ?? '',
          userId,
          meta,
        });

        return result.ok ? send(res, 200, { removed: true }) : failure(res, result);
      },
    },
  ];
}
