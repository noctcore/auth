---
'@noctcore/auth-nextjs': minor
---

`nextAuth.action` and `nextAuth.route` now expose `setCookie(spec)` on their context to write a core `CookieSpec` with its exact attributes.

Docs: /build/nextjs/#link-and-unlink

Apps starting an OAuth link flow from a Server Action (such as `flows.authorizeLink`) can pass `result.value.cookie` straight to `setCookie` instead of mapping `httpOnly`, `secure`, `sameSite`, `path`, `maxAge` and `__Host-` onto `cookies().set` by hand. As a guard rail against app mistakes (not a security boundary, since an app can always call `cookies().set` itself), `setCookie` refuses malformed names, paths or values and the session, trusted-device, two-factor remembered-device, CSRF and pre-session cookie names with an `AuthConfigError`, so those cookies continue to go through `setSession` or `signOut`.
