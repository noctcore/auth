import { oauthFlows } from '@noctcore/auth/oauth';
import { auth, config, nextAuth } from '@/lib/auth';
import { githubAuthorizeUrl, githubOrigins, notFound, redirectWith } from '@/lib/redirect';

// GET /auth/oauth/github: sends the browser to GitHub. It needs no session
// and no CSRF token: all it makes is a flow (a state cookie and a one-time
// row in the token store) that is worth nothing without this browser's
// cookie and is spent once at the callback. A provider sign-in always lands
// on /account (the plugin's `returnTo` fallback), so no return path is read
// from the request. 404 while GitHub sign-in is off.
export const GET = nextAuth.route(
  async (_request, { meta }, segment: { params: Promise<{ provider: string }> }) => {
    const flows = oauthFlows(auth);

    if (!flows) return notFound();

    const { provider } = await segment.params;
    const result = await flows.authorize({ provider, returnTo: null, meta });

    if (!result.ok) return redirectWith(`/login?error=${result.code}`);

    // The state cookie binds the flow to this browser.
    return redirectWith(
      githubAuthorizeUrl(result.value.url, config.githubStandIn),
      [result.value.cookie],
      githubOrigins(config.githubStandIn),
    );
  },
  { session: 'optional' },
);
