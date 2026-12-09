import { nextAuth } from '../../../next-auth';

// Public, so the page's first call works signed out. Like every GET through
// route(), it also hands out the pre-session and CSRF cookies. Every response
// is private, no-store.
export const GET = nextAuth.route(
  async (_request, { signedIn }) =>
    Response.json({ user: signedIn && { id: signedIn.user.id, email: signedIn.user.email } }),
  { session: 'optional' },
);
