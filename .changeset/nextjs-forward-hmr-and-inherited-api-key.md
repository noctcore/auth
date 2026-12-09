---
'@noctcore/auth-nextjs': patch
---

`presenceProxy(...).forward()` now refuses `next-hmr-refresh`, and `route()` and `action()` now throw `AuthConfigError` for an inherited `apiKey`.

Behaviour change: `route()` and `action()` now throw `AuthConfigError` at definition for an inherited `apiKey` (including a polluted `Object.prototype.apiKey`), and `forward()` refuses `next-hmr-refresh`.

Docs: /build/nextjs/

Added `next-hmr-refresh` to the `presenceProxy(...).forward()` header denylist alongside the other Next.js routing headers, with a test against the installed Next.js `INTERNAL_HEADERS` list to catch future additions. `route(handler, options)` and `action(body, options)` now throw an `AuthConfigError` at definition when `'apiKey' in options` is true for an inherited property or prototype getter instead of silently ignoring it.
