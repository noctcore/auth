// Invitations (`@noctcore/auth/invitations`, `PrismaInvitationStore`) on top of
// the membership routes: an owner or admin invites an address with a role, the
// invited person opens the mailed link and either joins with the account they
// are signed in to (the address must match and be verified) or creates one.
//   POST   /api/orgs/:org/invitations         { email, role }   owners and admins
//   GET    /api/orgs/:org/invitations                           the pending ones
//   DELETE /api/orgs/:org/invitations/:id                       withdraw one
//   GET    /invite                            the page the link opens (token in the fragment)
//   POST   /api/invitations/accept            { token }         signed in
//   POST   /api/invitations/register          { token, password }   signed out
// What an accepted invitation does (a seat with the invited role) and who may
// invite are decided in src/auth.ts. The link's token is in the fragment, so
// no server log or Referer header sees it.
import { decodeSegment, failure, noSession, send, sendPage, str } from '../http';
import { renderPage, type PageSpec } from '../pages';
import type { App, Route } from '../types';

/** /api/orgs/:org/invitations */
const COLLECTION = /^\/api\/orgs\/([0-9a-f]{16})\/invitations$/u;

/** /api/orgs/:org/invitations/:id */
const ONE = /^\/api\/orgs\/([0-9a-f]{16})\/invitations\/([^/]+)$/u;

const INVITE_PAGE: PageSpec = {
  title: 'Join the organisation',
  intro:
    'If you are signed in with the invited address, join with it. Otherwise choose a password to create the account.',
  fields: [
    {
      name: 'password',
      label: 'Password (new accounts)',
      type: 'password',
      autocomplete: 'new-password',
    },
  ],
  actions: [
    { label: 'Join with my account', endpoint: '/api/invitations/accept', fields: [] },
    {
      label: 'Create an account and join',
      endpoint: '/api/invitations/register',
      fields: ['password'],
    },
  ],
  done: 'You joined the organisation.',
};

export function invitationRoutes({ auth, csrf }: App): Route[] {
  return [
    {
      method: 'POST',
      path: COLLECTION,
      handler: async ({ res, session, body, meta }, match) => {
        if (!session) return noSession(res);

        const result = await auth.invitations.create({
          session,
          scope: match[1] ?? '',
          email: str(body['email']),
          payload: { role: str(body['role']) },
          meta,
        });

        if (!result.ok) return failure(res, result);

        // `invitation` is null when one is already pending for this address: nothing was sent.
        return send(res, 202, { invitation: result.value.invitation });
      },
    },

    {
      method: 'GET',
      path: COLLECTION,
      handler: async ({ res, session, meta }, match) => {
        if (!session) return noSession(res);

        const result = await auth.invitations.list({ session, scope: match[1] ?? '', meta });

        return result.ok ? send(res, 200, { invitations: result.value }) : failure(res, result);
      },
    },

    {
      method: 'DELETE',
      path: ONE,
      handler: async ({ res, session, meta }, match) => {
        if (!session) return noSession(res);

        const id = decodeSegment(match[2] ?? '');

        if (id === null) return send(res, 400, { error: { code: 'invalid_request' } });

        const result = await auth.invitations.revoke({ session, scope: match[1] ?? '', id, meta });

        return result.ok ? send(res, 200, { revoked: true }) : failure(res, result);
      },
    },

    // A GET spends nothing: the token is read in the browser and posted from a button.
    {
      method: 'GET',
      path: '/invite',
      handler: ({ res }) => sendPage(res, (nonce) => renderPage(INVITE_PAGE, nonce)),
    },

    {
      method: 'POST',
      path: '/api/invitations/accept',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.invitations.accept({ session, token: str(body['token']), meta });

        return result.ok ? send(res, 200, { scope: result.value.scope }) : failure(res, result);
      },
    },

    // Creates the account for an address that has none (already verified: the
    // mailbox proved it) and signs it in.
    {
      method: 'POST',
      path: '/api/invitations/register',
      handler: async ({ res, body, meta }) => {
        const result = await auth.invitations.register({
          token: str(body['token']),
          password: str(body['password']),
          meta,
        });

        if (!result.ok) return failure(res, result);

        const issued = result.value.session;

        return csrf.signedIn(
          res,
          issued.cookie,
          issued.session,
          { scope: result.value.invitation.scope },
          [issued.deviceCookie],
        );
      },
    },
  ];
}
