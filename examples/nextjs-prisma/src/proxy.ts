import { NextResponse, type NextRequest } from 'next/server';
import { nextAuth } from '@/lib/auth';
import { contentSecurityPolicy, newNonce, setCookiePairs, withCookies } from '@/lib/csp';
import { ROUTES } from '@/lib/routes';

// A convenience, never the check: it sends a browser with no session cookie
// on /account to /login, and hands out the pre-session and CSRF cookies a
// page needs to render its forms. It reads no store; every page and action
// validates the session itself.
const presence = nextAuth.presenceProxy({ protect: [ROUTES.account], signIn: ROUTES.signIn });

const development = process.env.NODE_ENV !== 'production';

export function proxy(request: NextRequest): NextResponse {
  const handed = presence(request);
  const nonce = newNonce();
  const policy = contentSecurityPolicy(nonce, development);

  // A redirect renders nothing: it only needs the policy on its way out.
  if (handed.headers.has('location')) {
    handed.headers.set('content-security-policy', policy);

    return handed;
  }

  // The page rendered for this request reads the policy (for the nonce) and
  // the cookies the handout set (a first visit renders its forms with them)
  // from the request, so both go on the forwarded request headers.
  const forwarded = new Headers(request.headers);
  const setCookies = handed.headers.getSetCookie();

  forwarded.set('content-security-policy', policy);

  if (setCookies.length > 0)
    forwarded.set('cookie', withCookies(request.headers.get('cookie'), setCookiePairs(setCookies)));

  const response = NextResponse.next({ request: { headers: forwarded } });

  for (const cookie of setCookies) response.headers.append('set-cookie', cookie);

  // The handout marks a response that sets cookies private, no-store: keep it.
  const cacheControl = handed.headers.get('cache-control');

  if (cacheControl !== null) response.headers.set('cache-control', cacheControl);

  response.headers.set('content-security-policy', policy);

  return response;
}

export const config = {
  // Every page, so every form gets its CSRF cookie; not the static files.
  matcher: ['/((?!_next/static|_next/image|favicon.ico|icon.svg).*)'],
};
