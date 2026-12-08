import { serializeCookie } from '@noctcore/auth';
import { auth, nextAuth, redirectWith } from '../../../lib/auth';

// GET /auth/acme?returnTo=/settings: sends the browser to the provider. It
// needs no session and no CSRF token: all it makes is a flow (a state cookie
// and a one-time row in the token store) that is worth nothing without this
// browser's cookie and is spent once at the callback. The wrapper still hands
// out the pre-session and CSRF cookies on a GET.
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
