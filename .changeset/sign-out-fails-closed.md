---
'@noctcore/auth': minor
'@noctcore/auth-nestjs': minor
'@noctcore/auth-trpc': minor
'@noctcore/auth-nextjs': minor
---

A sign-out whose session delete fails now fences the session with an epoch bump, and the adapters clear the cookies even when `logout` throws.

Behaviour change: when the session store cannot delete the session on `logout`, the user's revocation epoch is bumped instead, which signs out every session of that user, not only the current one. The `logout` audit event then carries `fenced: true`, a `sessions.revoked` event with reason `logout` follows, and `onSessionsRevoked` lists every session the fence ended. Before, `logout` threw and the session stayed valid. Separately, `SessionCookies.signOut` (NestJS), `ctx.auth.signOut` (tRPC) and `signOut` (Next.js) now write the blank session cookie and a fresh pre-session with its CSRF cookie even when `auth.logout` throws, then rethrow. The Next.js `action()` and `route()` wrappers answer that error with `internal` (a 500 from a route), carrying the cleared cookies.

Docs: /learn/sessions-and-expiry/#signing-out-fails-closed

`logout` throws only when the epoch write fails as well; the session then stays valid, and both failures are logged with the user id only. Validation now also refuses a session whose row it cannot delete, instead of failing the request. `SessionManager` and the plugin `SessionAccess` gain `endToken`, which answers the ended session, whether it was fenced, and every session id the call ended.
