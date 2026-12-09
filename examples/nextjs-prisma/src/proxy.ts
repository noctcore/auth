import type { NextRequest, NextResponse } from 'next/server';
import { nextAuth } from '@/lib/auth';
import { contentSecurityPolicy, newNonce } from '@/lib/csp';
import { ROUTES } from '@/lib/routes';

// A convenience, never the check: it sends a browser with no session cookie
// on /account to /login, and hands out the pre-session and CSRF cookies a
// page needs to render its forms. It reads no store; every page and action
// validates the session itself.
const presence = nextAuth.presenceProxy({ protect: [ROUTES.account], signIn: ROUTES.signIn });

const development = process.env['NODE_ENV'] !== 'production';

export function proxy(request: NextRequest): NextResponse {
  const policy = contentSecurityPolicy(newNonce(), development);
  const response = presence.forward(request, { 'content-security-policy': policy });

  response.headers.set('content-security-policy', policy);

  return response;
}

export const config = {
  // Every page, so every form gets its CSRF cookie; not the static files.
  matcher: ['/((?!_next/static|_next/image|favicon.ico|icon.svg).*)'],
};
