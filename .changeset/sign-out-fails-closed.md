---
'@noctcore/auth': minor
'@noctcore/auth-nestjs': minor
'@noctcore/auth-trpc': minor
'@noctcore/auth-nextjs': minor
---

A sign-out whose session delete fails now fences the session with an epoch bump, and the adapters clear the cookies even when `logout` throws.

Behaviour change: when the session store cannot delete a live session on `logout`, the user's revocation epoch is bumped instead. That signs out every session of the user, not only the current one, and like any epoch bump it also voids the two-factor trusted devices, the lockout device tokens and any two-factor challenge in flight, so the user passes the second factor again on every device (the trusted-device rows are kept, as on a plain sign-out, but no longer match the epoch). The `logout` audit event then carries `fenced: true`, a `sessions.revoked` event with reason `logout` follows, and `onSessionsRevoked` lists every session the fence ended. Before, `logout` threw and the session stayed valid. Separately, `SessionCookies.signOut` (NestJS), `ctx.auth.signOut` (tRPC) and `signOut` (Next.js) now write the blank session cookie and a fresh pre-session with its CSRF cookie even when `auth.logout` throws, then rethrow. The Next.js `action()` and `route()` wrappers answer that error with `internal` (a 500 from a route), carrying the cleared cookies.

Action needed: the plugin `SessionAccess` type gains a required `endToken`; a hand-built `SessionAccess` (a test mock, say) must add it, for example delegating to `revokeToken`.

Docs: /learn/sessions-and-expiry/#signing-out-fails-closed

The row is read again after the failed delete, and only a row whose epoch already differs from the user's is not fenced (behind is dead; ahead is refused now and a bump could not end it), so a dead token whose row keeps failing to delete cannot be replayed to sign the owner out again. Idle, expired and corrupt rows are fenced, since each instance judges those on its own clock and schema; that costs one bump at most, as the row is behind the epoch afterwards. `logout` throws only when the epoch write fails as well; the session then stays valid, and both failures are logged with the user id and the error's name and code only. Validation, the session list and the per-user cap now treat a row they cannot delete as refused instead of failing the request. `SessionManager` and `SessionAccess` gain `endToken`, which answers the ended session, whether it was fenced, and every session id the call ended; `revokeToken` fences the same way but reports only the one session.
