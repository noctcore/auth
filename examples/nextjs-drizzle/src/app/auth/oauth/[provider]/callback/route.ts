import { oauthFlows } from '@noctcore/auth/oauth';
import { auth, nextAuth } from '@/lib/auth';
import { notFound, redirectWith } from '@/lib/redirect';

// GET /auth/oauth/github/callback, where GitHub sends the browser back. A
// top-level GET from another site: SameSite=Lax cookies arrive, no CSRF token
// is needed (the flow's own state cookie is the check), and the session that
// started a link comes along as `signedIn`.
export const GET = nextAuth.route(
  async (
    request,
    { signedIn, setSession, meta },
    segment: { params: Promise<{ provider: string }> },
  ) => {
    const flows = oauthFlows(auth);

    if (!flows) return notFound();

    const { provider } = await segment.params;

    const result = await flows.callback({
      provider,
      params: new URL(request.url).searchParams,
      cookieHeader: request.headers.get('cookie') ?? undefined,
      session: signedIn?.session ?? null,
      meta,
    });

    // Clear the state cookie on every answer.
    const clear = result.clearStateCookie;

    if (!result.ok) return redirectWith(`/login?error=${result.code}`, [clear]);

    const outcome = result.value;

    switch (outcome.kind) {
      case 'session':
        // The session cookie, the device cookie and a CSRF cookie bound to it.
        setSession(outcome.session);

        return redirectWith(outcome.returnTo, [clear]);
      case 'linked':
        return redirectWith(outcome.returnTo, [clear]);
      case 'challenge':
        // Only with a second factor, which this kit does not wire.
        return redirectWith('/login?error=second_factor_required', [clear]);
    }
  },
  { session: 'optional' },
);
