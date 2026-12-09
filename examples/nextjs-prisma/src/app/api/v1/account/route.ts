import { nextAuth } from '@/lib/auth';

// GET /api/v1/account for a script, a CLI or a bot: an API key in the
// Authorization header (`Bearer nxk_...`), never a session cookie. The
// wrapper checks the key with the API keys plugin (`verify`, then this
// route's scope for the owner as they stand now), skips the CSRF check (a
// browser never attaches an Authorization header on its own) and reads no
// cookie. A refusal carries only its code: 401 `invalid_token`, 403
// `forbidden`, 429 `rate_limited`. scripts/whoami.ts calls it.
export const GET = nextAuth.route(
  (_request, { apiKey }) =>
    Response.json({
      email: apiKey.user.email,
      emailVerified: apiKey.user.emailVerified,
      key: { name: apiKey.name, scopes: apiKey.scopes },
    }),
  { apiKey: { scope: 'account:read' } },
);
