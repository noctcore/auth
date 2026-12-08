import { serializeCookie } from '@noctcore/auth';
import { oauthRefusal } from '../../../../../../oidc/status';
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

    // The status follows the code: 403 without fresh authentication, 409 for an account in use.
    if (!result.ok) {
      const refusal = oauthRefusal(result);

      return Response.json(refusal.body, { status: refusal.status });
    }

    return Response.json(
      { url: result.value.url },
      { headers: { 'set-cookie': serializeCookie(result.value.cookie) } },
    );
  },
  { freshAuth: true },
);
