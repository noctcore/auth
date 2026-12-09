---
'@noctcore/auth-nextjs': minor
---

Add `requestMeta()` for Server Components and `presenceProxy(...).forward(request, headers)` for extra request headers such as a nonce CSP.

Docs: /build/nextjs/

`nextAuth.requestMeta()` builds `RequestMeta` (client IP through the adapter's `trustedHops` rule, user agent and origin) from `next/headers` using the same code path `action()` and `route()` use, and awaits `connection()` so pages calling it render per request. Server Components that call core flows directly (such as `auth.apiKeys.list({ session, meta })`) no longer need a hand-rolled `clientIp` helper.

`presenceProxy(...).forward(request, requestHeaders)` forwards extra headers on the request passed to Next.js (such as a per-request `Content-Security-Policy` carrying a nonce) without reading or cloning the request body so Server Action POST requests keep working. Redirects and `Set-Cookie` handouts behave unchanged, existing request headers are preserved, and setting reserved headers (`cookie`, `origin`, `sec-fetch-site`, `host`, `authorization`, `forwarded`, `x-real-ip`, `x-forwarded-*`, `x-middleware-*` and the configured CSRF header) throws `AuthConfigError`.
