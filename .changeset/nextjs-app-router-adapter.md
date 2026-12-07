---
'@noctcore/auth-nextjs': minor
'@noctcore/auth': minor
---

New package `@noctcore/auth-nextjs`: the Next.js App Router adapter, with guarded Server Actions and Route Handlers, session helpers that return results, and a presence-only proxy.

Docs: /build/nextjs/

`createNextAuth({ auth, trustedHops, csrf, roles })` gives `getSession`, `requireSession` and `requireRole`, which validate the session through the core on every request (the epoch fence applies) and answer `{ ok: false, code }` instead of throwing. `action()` wraps a Server Action and `route()` a Route Handler so neither runs without the Origin allowlist, the `Sec-Fetch-Site` check and the signed double-submit token, then the session guard. `presenceProxy()` is the `proxy.ts` helper: a redirect for a missing session cookie and the CSRF cookie handout, never the security check. The user type and the session attributes are inferred from `auth`, so a session goes back into its flows without a cast. Needs Next.js 16.4.5 or later within 16, and React 19.

`@noctcore/auth` exports `csrfOriginAllowed`, the Origin and `Sec-Fetch-Site` half of `csrfRequestAllowed`, for a request that carries no double-submit token.

The repo also gains `examples/nextjs`, an App Router app with register, sign in, the session list, sign out and a password reset, and a Playwright suite against its production build.
