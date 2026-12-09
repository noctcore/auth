import { serializeCookie } from '@noctcore/auth';
import { oauthFlows } from '@noctcore/auth/oauth';
import { auth, nextAuth } from '@/lib/auth';
import { ROUTES } from '@/lib/routes';
import { passWithRememberedDevice } from '@/lib/two-factor';
import { redirectWith } from '../../redirect';

// GET /auth/github/callback, where GitHub sends the browser back. A
// top-level GET from another site: SameSite=Lax cookies arrive, no CSRF
// token is needed (the flow's own state cookie is the check), and the
// session that started a link comes along as `signedIn`.
export const GET = nextAuth.route(
  async (request, { signedIn, setSession, meta }) => {
    const flows = oauthFlows(auth);

    if (flows === null) return new Response(null, { status: 404 });

    const cookieHeader = request.headers.get('cookie');

    const result = await flows.callback({
      provider: 'github',
      params: new URL(request.url).searchParams,
      cookieHeader: cookieHeader ?? undefined,
      session: signedIn?.session ?? null,
      meta,
    });

    // Clear the state cookie on every answer.
    const clear = serializeCookie(result.clearStateCookie);

    if (!result.ok) {
      // A failed link goes back to the account page, a failed sign-in to the sign-in page.
      const back = signedIn === null ? ROUTES.signIn : ROUTES.account;

      return redirectWith(`${back}?error=${result.code}`, [clear]);
    }

    const outcome = result.value;

    switch (outcome.kind) {
      case 'session':
        // The session cookie, the device cookie and a CSRF cookie bound to it.
        setSession(outcome.session);

        return redirectWith(ROUTES.account, [clear]);
      case 'linked':
        return redirectWith(`${ROUTES.account}?linked=github`, [clear]);

      case 'challenge': {
        // GitHub does not stand in for the second factor. A remembered
        // device passes it here; otherwise the code page takes over.
        const remembered = await passWithRememberedDevice(outcome.challenge, cookieHeader, meta);

        if (remembered !== null) {
          setSession(remembered.session);

          return redirectWith(ROUTES.account, [clear]);
        }

        // The challenge rides in the fragment, never in a log or a Referer header.
        return redirectWith(`${ROUTES.secondFactor}#${outcome.challenge}`, [clear]);
      }
    }
  },
  { session: 'optional' },
);
