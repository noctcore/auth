# @noctcore/auth-nextjs

## 0.14.0

Release notes for every `@noctcore/auth*` package in 0.14.0, with the full text of each entry: [v0.14.0](https://github.com/noctcore/auth/releases/tag/v0.14.0).

### Patch Changes

- The package READMEs now describe the OAuth and OIDC, API keys and device-code plugins, every shipped store and the public error codes of the OAuth plugin. ([#346](https://github.com/noctcore/auth/pull/346))

## 0.13.0

Release notes for every `@noctcore/auth*` package in 0.13.0, with the full text of each entry: [v0.13.0](https://github.com/noctcore/auth/releases/tag/v0.13.0).

### Minor Changes

- New package `@noctcore/auth-nextjs`: the Next.js App Router adapter, with guarded Server Actions and Route Handlers, session helpers that return results, and a presence-only proxy. ([#299](https://github.com/noctcore/auth/pull/299), [docs](https://noctcore.github.io/auth/build/nextjs/))

- A sign-out whose session delete fails now fences the session with an epoch bump, and the adapters clear the cookies even when `logout` throws. ([#319](https://github.com/noctcore/auth/pull/319), [docs](https://noctcore.github.io/auth/learn/sessions-and-expiry/#signing-out-fails-closed))

  **Behaviour change:** when the session store cannot delete a live session on `logout`, the user's revocation epoch is bumped instead. That signs out every session of the user, not only the current one, and like any epoch bump it also voids the two-factor trusted devices, the lockout device tokens and any two-factor challenge in flight, so the user passes the second factor again on every device (the trusted-device rows are kept, as on a plain sign-out, but no longer match the epoch). The `logout` audit event then carries `fenced: true`, a `sessions.revoked` event with reason `logout` follows, and `onSessionsRevoked` lists every session the fence ended. Before, `logout` threw and the session stayed valid. Separately, `SessionCookies.signOut` (NestJS), `ctx.auth.signOut` (tRPC) and `signOut` (Next.js) now write the blank session cookie and a fresh pre-session with its CSRF cookie even when `auth.logout` throws, then rethrow. The Next.js `action()` and `route()` wrappers answer that error with `internal` (a 500 from a route), carrying the cleared cookies.

  **Action needed:** the plugin `SessionAccess` type gains a required `endToken`; a hand-built `SessionAccess` (a test mock, say) must add it, for example delegating to `revokeToken`.
