import { serializeCookie } from '@noctcore/auth';
import { auth, nextAuth, redirectWith } from '../../../../lib/auth';

// GET /auth/acme/callback, where the provider sends the browser back. A
// top-level GET from another site: SameSite=Lax cookies arrive, no CSRF token
// is needed (the flow's own state cookie is the check), and the session that
// started a link comes along as `signedIn`.
export const GET = nextAuth.route(
  async (
    request,
    { signedIn, setSession, meta },
    segment: { params: Promise<{ provider: string }> },
  ) => {
    const { provider } = await segment.params;

    const result = await auth.oauth.callback({
      provider,
      params: new URL(request.url).searchParams,
      cookieHeader: request.headers.get('cookie') ?? undefined,
      session: signedIn?.session ?? null,
      meta,
    });

    // Clear the state cookie on every answer.
    const clear = serializeCookie(result.clearStateCookie);

    if (!result.ok) return redirectWith(`/login?error=${result.code}`, [clear]);

    const outcome = result.value;

    switch (outcome.kind) {
      case 'session':
        // The session cookie, the device cookie and a CSRF cookie bound to it.
        setSession(outcome.session);

        return redirectWith(outcome.returnTo, [clear]);
      case 'challenge':
        // The challenge rides in the fragment, never in a log or a Referer header.
        return redirectWith(
          `/login/second-factor?returnTo=${encodeURIComponent(outcome.returnTo)}#${outcome.challenge}`,
          [clear],
        );
      case 'linked':
        return redirectWith(outcome.returnTo, [clear]);
    }
  },
  { session: 'optional' },
);
