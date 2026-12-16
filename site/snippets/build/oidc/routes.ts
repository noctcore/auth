import {
  returnToCheck,
  serializeCookie,
  toPublicError,
  type CookieSpec,
  type RequestMeta,
  type StoredSession,
} from '@noctcore/auth';
import type { AppAuth } from './auth';

type Session = StoredSession<Record<string, never>>;

/** A redirect with the cookies to set: hand it to your framework. */
interface Redirect {
  readonly status: 302;
  readonly location: string;
  readonly setCookie: string[];
}

const redirect = (location: string, cookies: CookieSpec[] = []): Redirect => ({
  status: 302,
  location,
  setCookie: cookies.map(serializeCookie),
});

/**
 * A path on this app's origin (`safeReturnTo` rules: parsed against the
 * configured origin, never the Host header), then your own allowlist again,
 * the same one the plugin was given.
 */
const sameOrigin = returnToCheck({ origin: 'https://app.example', fallback: '/app/' });

function safePath(value: unknown): string {
  const path = sameOrigin(value);
  const { pathname } = new URL(path, 'https://app.example');

  return pathname === '/settings' || pathname.startsWith('/app/') ? path : '/app/';
}

/** GET /auth/:provider?returnTo=/settings */
export async function start(
  auth: AppAuth,
  provider: string,
  returnTo: string | null,
  meta: RequestMeta,
): Promise<Redirect> {
  const result = await auth.oauth.authorize({ provider, returnTo, meta });

  if (!result.ok) return redirect(`/sign-in?error=${result.code}`);

  // The state cookie binds the flow to this browser; the URL goes to the provider.
  return redirect(result.value.url, [result.value.cookie]);
}

/** GET /auth/:provider/callback, where the provider sends the browser back. */
export async function callback(
  auth: AppAuth,
  provider: string,
  query: URLSearchParams,
  cookieHeader: string | undefined,
  session: Session | null,
  meta: RequestMeta,
): Promise<Redirect> {
  const result = await auth.oauth.callback({ provider, params: query, cookieHeader, session, meta });

  // Clear the state cookie on every answer.
  const clear = result.clearStateCookie;

  if (!result.ok) return redirect(`/sign-in?error=${result.code}`, [clear]);

  const outcome = result.value;

  switch (outcome.kind) {
    case 'session':
      return redirect(outcome.returnTo, [
        clear,
        outcome.session.cookie,
        outcome.session.deviceCookie,
      ]);
    case 'challenge':
      // A second factor is due. The challenge rides in the fragment, so it never
      // reaches a server log or a Referer header; the page posts it with the
      // code and the return path (already checked against your allowlist).
      return redirect(
        `/sign-in/second-factor?returnTo=${encodeURIComponent(outcome.returnTo)}#${outcome.challenge}`,
        [clear],
      );
    case 'linked':
      return redirect(outcome.returnTo, [clear]);
  }
}

/** POST /sign-in/second-factor { challenge, code, returnTo }, from the page the callback sent the browser to. */
export async function finishChallenge(
  auth: AppAuth,
  body: { challenge: string; code: string; returnTo: string },
  meta: RequestMeta,
): Promise<Redirect> {
  const result = await auth.twoFactor.verifyChallenge({
    challenge: body.challenge,
    proof: { kind: 'totp', code: body.code },
    meta,
  });

  if (!result.ok) return redirect(`/sign-in?error=${result.code}`);

  // The session keeps the remember-me the provider sign-in started with. The
  // return path came back from the browser, so check it again before using it.
  const { cookie, deviceCookie } = result.value.session;

  return redirect(safePath(body.returnTo), [cookie, deviceCookie]);
}

/** POST /account/providers/:provider/link, signed in with fresh authentication. */
export async function link(auth: AppAuth, session: Session, provider: string, meta: RequestMeta) {
  const result = await auth.oauth.authorizeLink({ session, provider, meta });

  if (!result.ok) return { status: 403, body: toPublicError(result), setCookie: [] };

  // The page sends the browser to `url`; the callback above finishes the link.
  return {
    status: 200,
    body: { url: result.value.url },
    setCookie: [serializeCookie(result.value.cookie)],
  };
}

/** POST /account/providers/:provider/unlink, signed in with fresh authentication. */
export async function unlink(auth: AppAuth, session: Session, provider: string, meta: RequestMeta) {
  const result = await auth.oauth.unlink({ session, provider, meta });

  // `last_sign_in_method`: the account has no password and no other provider.
  return result.ok
    ? { status: 200, body: { unlinked: true } }
    : { status: 409, body: toPublicError(result) };
}
