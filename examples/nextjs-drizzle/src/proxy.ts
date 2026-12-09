import { NextRequest, NextResponse } from 'next/server';
import { config as appConfig, nextAuth } from '@/lib/auth';
import {
  contentSecurityPolicy,
  formTargets,
  newNonce,
  STATIC_HEADERS,
} from '@/lib/security-headers';

// A convenience, never the check: it sends a browser with no session cookie
// on /account to /login, and hands out the pre-session and CSRF cookies a
// page needs to render its forms. It reads no store; every page and action
// validates the session itself.
const presence = nextAuth.presenceProxy({ protect: ['/account'], signIn: '/login' });

const dev = process.env['NODE_ENV'] === 'development';
const targets = formTargets(appConfig.github !== null);

/**
 * The presence proxy, plus a Content-Security-Policy with a nonce of its own
 * per request. Next.js reads the nonce from the policy on the request it
 * renders, so the policy goes on the forwarded request as well as on the
 * response.
 */
export function proxy(request: NextRequest): NextResponse {
  const policy = contentSecurityPolicy(newNonce(), dev, targets);
  const headers = new Headers(request.headers);

  headers.set('content-security-policy', policy);

  // Its own request with the same URL, method and headers but no body: the
  // presence proxy reads only those, and the body stays unread for the action.
  const answer = presence(new NextRequest(request.url, { method: request.method, headers }));

  // A redirect, or a response that hands out cookies: the presence proxy
  // already forwarded the request headers given to it, the policy included.
  // Any other answer is a plain pass-through, so forward them here.
  const response =
    answer.headers.has('location') || answer.headers.getSetCookie().length > 0
      ? answer
      : NextResponse.next({ request: { headers } });

  response.headers.set('content-security-policy', policy);

  for (const [name, value] of Object.entries(STATIC_HEADERS)) response.headers.set(name, value);

  return response;
}

export const config = {
  // Every page, so every form gets its CSRF cookie; not the static files.
  matcher: ['/((?!_next/static|_next/image|favicon.svg).*)'],
};
