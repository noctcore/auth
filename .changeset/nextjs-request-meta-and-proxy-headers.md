---
'@noctcore/auth-nextjs': minor
---

Add `requestMeta()` for Server Components and `presenceProxy(...).forward(request, headers)` for extra request headers such as a nonce CSP.

Action needed: `PresenceProxy` is now a callable interface with a required `forward` method rather than a plain function type, so code that annotates its own function as `PresenceProxy` must add `forward` or type it from the value `presenceProxy(...)` returns.

Docs: /build/nextjs/

`nextAuth.requestMeta()` builds `RequestMeta` (client IP through the adapter's `trustedHops` rule, user agent and origin) from `next/headers` using the same code path `action()` and `route()` use, and awaits `connection()` so pages calling it render per request. Server Components that call core flows directly (such as `auth.apiKeys.list({ session, meta })`) no longer need a hand-rolled `clientIp` helper.

`presenceProxy(...).forward(request, requestHeaders)` forwards extra headers on the request passed to Next.js (such as a per-request `Content-Security-Policy` carrying a nonce) without reading or cloning the request body so Server Action POST requests keep working. Redirects and `Set-Cookie` handouts behave unchanged, existing request headers are preserved, and any name on the denylist throws `AuthConfigError` (case-insensitive): `cookie`, `origin`, `sec-fetch-site`, `host`, `authorization`, `forwarded`, `x-real-ip`, `user-agent`, `next-action`, `rsc`, `next-url`, `transfer-encoding`, `connection`, `upgrade`, Next.js 16's `INTERNAL_HEADERS` (`x-middleware-rewrite`, `x-middleware-redirect`, `x-middleware-set-cookie`, `x-middleware-skip`, `x-middleware-override-headers`, `x-middleware-next`, `x-now-route-matches`, `x-matched-path`, `x-nextjs-data`, `x-next-internal-go-token`, `x-nextjs-switchyard-connection`, `x-next-resume-state-length`, `next-resume`), the prefixes `x-forwarded-*`, `x-middleware-*`, `next-router-*` and `content-*` (except `content-security-policy` and `content-security-policy-report-only`), and the configured CSRF header (`csrf.headerName`).
