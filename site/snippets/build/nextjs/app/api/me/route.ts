import { nextAuth } from '../../../lib/auth';

// The same checks as a Server Action, on every request, whether or not the
// proxy ran: 401 session_expired with no session, 403 or 500 with the
// guard's code. Every response, this one included, is private, no-store.
export const GET = nextAuth.route(async (_request, { signedIn }) =>
  Response.json({ email: signedIn.user.email }),
);
