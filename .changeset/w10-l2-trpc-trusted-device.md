---
'@noctcore/auth-trpc': minor
---

`ctx.auth.setSession` now takes an optional `{ trustedDevice }` second argument to write the two-factor plugin's remembered-device cookie alongside the session, device and CSRF cookies.

Docs: /build/trpc/#two-factor-sign-in-and-remembered-devices

Mirrors `@noctcore/auth-nextjs` by exporting `SessionToWrite` and `SessionExtras`, accepting only `TrustedDevice | null | undefined` from `@noctcore/auth/two-factor`. Refuses any remembered-device cookie whose name collides with the session, device, CSRF or pre-session cookie with an `AuthConfigError` before writing any cookie, and keeps the one-write-per-request backstop intact.
