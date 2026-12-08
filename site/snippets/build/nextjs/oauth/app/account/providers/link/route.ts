import { serializeCookie } from '@noctcore/auth';
import { auth, nextAuth } from '../../../../lib/auth';

// POST /account/providers/link { provider }, called by the account page with
// the CSRF header. The state cookie has to be set on this response, so it is a
// Route Handler; the page then sends the browser to `url`.
export const POST = nextAuth.route(
  async (request, { signedIn, meta }) => {
    const body = (await request.json()) as { provider?: string };

    const result = await auth.oauth.authorizeLink({
      session: signedIn.session,
      provider: String(body.provider ?? ''),
      meta,
    });

    if (!result.ok) return Response.json({ error: { code: result.code } }, { status: 403 });

    return Response.json(
      { url: result.value.url },
      { headers: { 'set-cookie': serializeCookie(result.value.cookie) } },
    );
  },
  { freshAuth: true },
);
