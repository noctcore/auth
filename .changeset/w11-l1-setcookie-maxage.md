---
'@noctcore/auth-nextjs': patch
---

`setCookie` in Next.js actions and route handlers now refuses a `maxAge` that is not a safe integer, such as `1e21`, which serializes as an invalid `Max-Age`.

Behaviour change: `maxAge` values above `Number.MAX_SAFE_INTEGER` now throw `AuthConfigError` instead of writing a malformed `Max-Age` attribute.
