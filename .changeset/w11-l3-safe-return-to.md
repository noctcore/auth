---
'@noctcore/auth': minor
'@noctcore/auth-nestjs': minor
'@noctcore/auth-trpc': minor
---

New `safeReturnTo` and `returnToCheck` check a `returnTo` or `next` parameter against open redirects, with `@ReturnTo` for NestJS and `returnToInput` for tRPC.

Behaviour change: the OAuth plugin's `returnTo` now goes through the same check, so a return path with an encoded slash, backslash, percent sign or control character in its path (`/app/%2Fx`), a path that does not decode cleanly (a `%` without two hex digits after it, an overlong sequence such as `%c0%af`), a C1 control character or a trailing space becomes the fallback, and a `returnTo.allowed` entry or `fallback` of that shape is refused at startup.

Docs: /learn/open-redirects/

`safeReturnTo(value, { origin, allow, fallback })` parses the value with the URL parser against the configured origin (never the `Host` or `X-Forwarded-Host` header) and returns a path on that origin, a URL on an `allow` origin, or the required fallback. Other hosts, protocol-relative values, backslashes, control characters, user info (also after extra slashes, `https:///user@host`), more than two slashes after the scheme, schemes other than `http` and `https`, encoded slashes or a path that does not decode cleanly, and values over 1024 characters are refused (the limit is on the input; the returned target can be longer once percent-encoded). `@ReturnTo(options)` in `@noctcore/auth-nestjs` reads the query parameter from the request, and `returnToInput(options)` in `@noctcore/auth-trpc` is a Zod schema that parses a refused value to the fallback instead of an input error. The reference page is /reference/return-to/.
