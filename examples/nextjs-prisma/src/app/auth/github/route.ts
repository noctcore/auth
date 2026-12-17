import { serializeCookie } from '@noctcore/auth';
import { oauthFlows } from '@noctcore/auth/oauth';
import { auth, config, nextAuth } from '@/lib/auth';
import { githubAuthorizeUrl, githubOrigins } from '@/lib/github-authorize';
import { ROUTES } from '@/lib/routes';
import { redirectWith } from '../redirect';

// GET /auth/github: sends the browser to GitHub. It needs no session and no
// CSRF token: all it makes is a flow (a state cookie and a one-time row in
// the token store) that is worth nothing without this browser's cookie and
// is spent once at the callback. The wrapper still hands out the pre-session
// and CSRF cookies on a GET. Off (404) without GitHub credentials.
export const GET = nextAuth.route(
  async (_request, { meta }) => {
    const flows = oauthFlows(auth);

    if (flows === null) return new Response(null, { status: 404 });

    // The return path is fixed: no value from the request decides where the flow lands.
    const result = await flows.authorize({ provider: 'github', returnTo: ROUTES.account, meta });

    if (!result.ok) return redirectWith(`${ROUTES.signIn}?error=${result.code}`);

    // GitHub's authorize page, checked, with the plugin's query. The state
    // cookie binds the flow to this browser.
    return redirectWith(
      githubAuthorizeUrl(result.value.url, config.githubStandIn),
      [serializeCookie(result.value.cookie)],
      githubOrigins(config.githubStandIn),
    );
  },
  { session: 'optional' },
);
