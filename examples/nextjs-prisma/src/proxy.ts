import { nextAuth } from '@/lib/auth';

// A convenience, never the check: it sends a browser with no session cookie
// on /account to /login, and hands out the pre-session and CSRF cookies a
// page needs to render its forms. It reads no store; every page and action
// validates the session itself.
export const proxy = nextAuth.presenceProxy({ protect: ['/account'], signIn: '/login' });

export const config = {
  // Every page, so every form gets its CSRF cookie; not the static files.
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
