import { serializeCookie } from '@noctcore/auth';
import { auth, nextAuth, redirectWith } from '../../../lib/auth';

// GET /auth/acme?returnTo=/settings: sends the browser to the provider. A GET
// that keeps no state on the server, so it needs no session and no token; the
// wrapper still hands out the pre-session and CSRF cookies on a GET.
export const GET = nextAuth.route(
  async (request, { meta }, segment: { params: Promise<{ provider: string }> }) => {
    const { provider } = await segment.params;
    const returnTo = new URL(request.url).searchParams.get('returnTo');

    const result = await auth.oauth.authorize({ provider, returnTo, meta });

    if (!result.ok) return redirectWith(`/login?error=${result.code}`);

    // The state cookie binds the flow to this browser.
    return redirectWith(result.value.url, [serializeCookie(result.value.cookie)]);
  },
  { session: 'optional' },
);
