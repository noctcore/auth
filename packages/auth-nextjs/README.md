> **Warning:** early 0.x releases are not meant for production apps yet. The API may have breaking changes between minor versions until 1.0.

# @noctcore/auth-nextjs

Next.js App Router helpers for [`@noctcore/auth`](https://github.com/noctcore/auth): the session in Server Components, Server Actions and Route Handlers that cannot run without the CSRF check and the session guard, cookie writes with the core's attributes, and a proxy that only checks for a cookie and redirects.

```ts
// lib/auth.ts (server-only)
import { createNextAuth } from '@noctcore/auth-nextjs';

export const nextAuth = createNextAuth({
  auth, // the createAuth(...) result
  trustedHops: 1, // proxies in front of Next.js that append to X-Forwarded-For
  csrf: { secrets: [process.env.CSRF_SECRET], allowedOrigins: ['https://app.example'] },
  roles: (user) => [user.role],
});
```

```tsx
// app/account/page.tsx
export default async function Account() {
  const signedIn = await nextAuth.requireSession();

  if (!signedIn.ok) redirect('/login');

  return <p>Signed in as {signedIn.value.user.email}</p>;
}

// app/account/actions.ts
'use server';
export const rename = nextAuth.action(async ({ signedIn }, _state: unknown, form: FormData) => {
  // runs only after the CSRF check and the session guard
});
```

- **The server checks, every time.** `requireSession()`, `requireRole()`, `action()` and `route()` validate the session through the core (`validateRequest`, so the epoch fence applies) and load the user from your store on the request, so a sign-out, a revocation, a deleted user or a role taken away lands on the next request. The session is validated once per request (React's `cache`) however many components ask.
- **Results, not thrown errors.** A guard answers `{ ok: true, value }` or `{ ok: false, code }` with `session_expired`, `forbidden`, `fresh_auth_required`, `two_factor_enrollment_required` or `internal`. The page decides: Next's `redirect()` and `notFound()` throw by design, so the app calls them on a refusal, never the library. A wrapped Server Action returns the refusal as its result; a wrapped Route Handler answers it as JSON with 401, 403 or 500. A guard option the app got wrong (a role without the `roles` option, or a role or `freshAuth` on an `optional` session, which would let an anonymous caller through) throws an `AuthConfigError` where the action or route is defined.
- **Server Actions are public POST endpoints.** `action(body, options)` runs the Origin allowlist and `Sec-Fetch-Site` check on every call, plus the signed double-submit token from the form field (`csrfFieldName`, render it from `csrfToken()`), before the session is read or the body runs. `csrf: 'origin'` drops the token for an action called with plain arguments; the Origin and fetch metadata checks still run. Next's own Origin-against-Host check runs as well.
- **Route Handlers.** `route(handler, options)` runs the same check on every unsafe method (the token from the `x-csrf-token` header), hands out the pre-session and CSRF cookie on a safe one, and marks every response `Cache-Control: private, no-store`, over a handler's own value.
- **API key routes.** `route(handler, { apiKey: { scope } })` serves a script, a CLI or a bot that sends a key from `@noctcore/auth/api-keys` in the `Authorization` header and no `Origin`. It skips the CSRF check because it never reads the session or device cookie and sets none: the only credential is the header, which a browser never attaches on its own, and a request with both a session cookie and a key acts for the key's owner. The key is checked by the plugin's `verify` and `requireScope`, on every method the route is exported for; a refusal is `401 invalid_token` (with `WWW-Authenticate: Bearer`), `403 forbidden`, `429 rate_limited` (with `Retry-After`) or `500 internal`, the code alone. `apiKey` without a scope, with a scope the plugin does not list (checked when `auth.apiKeys.allowedScopes` is exposed; `requireScope` still refuses at request time), as an inherited property, beside a session option, on an auth without the plugin, or on a Server Action throws an `AuthConfigError` where it is defined.
- **The proxy is not the check.** `presenceProxy({ protect, signIn })` reads no store: it sends a browser with no session cookie on a protected path to the sign-in page (`307` for a GET, `303` for a form post, never cached), and hands out the pre-session and CSRF cookie a page needs to render its forms (forwarded to the page on the same request). To forward extra request headers (such as a per-request nonce `Content-Security-Policy`) without touching the request body, call `presence.forward(request, headers)`; it throws `AuthConfigError` for headers on its denylist (`cookie`, `origin`, `sec-fetch-site`, `host`, `authorization`, `forwarded`, `x-real-ip`, `user-agent`, `next-action`, `rsc`, `next-url`, `next-hmr-refresh`, `transfer-encoding`, `connection`, `upgrade`, Next.js 16's `INTERNAL_HEADERS`, the `x-forwarded-*`, `x-middleware-*`, `next-router-*` and non-CSP `content-*` prefixes, and `csrf.headerName`). Skipping the proxy (a matcher that misses, a bypass bug) changes nothing about who sees what.
- **Cookies as the core sets them.** `setSession(issued)` and `signOut()` in an action or a route write the core's cookie specs as they are (`__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`), with a CSRF cookie bound to the new session or pre-session. After a two-factor challenge, `setSession(issued, { trustedDevice })` writes the remembered device's cookie too. `setCookie(spec)` writes any other core `CookieSpec` (such as an OAuth state cookie from `authorizeLink`) with its exact attributes; as a guard rail against app mistakes (not a security boundary, since an app can always call `cookies().set` itself), it refuses malformed names, paths or values and the session, trusted-device, two-factor remembered-device, CSRF and pre-session cookie names with `AuthConfigError`. A Server Component cannot set cookies, and the adapter says so instead of losing the write.
- **Nothing secret reaches the page.** What the helpers return never carries the session token, `session.id` (the store key) is not enumerable, so React never serializes it into the RSC payload, and the trusted-device credential is on no property of the context at all: `readDeviceToken()` reads it from outside the object. Pass fields, not whole objects, to Client Components anyway: React's development build also logs "Only plain objects can be passed to Client Components" for a session passed whole, because of that hidden property.
- **Never cached across users.** Every session read, `csrfToken()` and `requestMeta()` await `connection()`, so a page that calls one renders per request and is never prerendered. `requestMeta()` builds `RequestMeta` from `headers()` using the adapter's `trustedHops` rule, the same path `action()` and `route()` use.
- **Typed from your auth.** `createNextAuth` infers the user type and the session attributes from `auth`, so `signedIn.session` goes straight back into the same instance's flows (`auth.sessions.list(session)`, `auth.sessions.revoke({ session, handle, meta })`) without a cast. Leave the type arguments out: naming the user type alone resets the attributes to `unknown`.
- **Server-only.** The package imports `server-only`, so importing it into a Client Component fails the build. Outside Next.js (a unit test of your actions), resolve it with the `react-server` condition or alias `server-only` to an empty module.

## Client IP

Next.js gives an app no socket address: it writes the peer address into `X-Forwarded-For` only when the request carries none. `trustedHops` is the number of proxies in front of Next.js that append to that header; the client is the entry that many from the right (the rightmost with 0 or 1). With `next start` exposed directly (0), a client that sends its own `X-Forwarded-For` chooses the IP the per-IP rate limits see: put a proxy that sets the header in front of it in production. Setting `trustedHops` larger than the real number of proxies that append also lets a client choose its IP (the Next.js adapter passes `Math.max(trustedHops, 1)` to `clientIp`, which picks `header[Math.max(0, header.length - hops)]`, stepping into client-written entries or clamping to the leftmost entry; no fallback can fix it because a client controls how many entries it writes).

## Next.js versions and advisories

Needs Next.js 16.4.5 or later (within 16) and React 19. The floor is the first release with every advisory below fixed; upgrade within 16 as new ones are published, and watch [the Next.js advisories](https://github.com/vercel/next.js/security/advisories).

| Advisory | What it allowed | Fixed in |
| --- | --- | --- |
| [CVE-2025-29927](https://github.com/advisories/GHSA-f82v-jwr5-mffw) | Skipping middleware with a forged `x-middleware-subrequest` header | 15.2.3 |
| [GHSA-9qr9-h5gf-34mp](https://github.com/advisories/GHSA-9qr9-h5gf-34mp) | Remote code execution through the React Flight protocol | 16.0.7 |
| [CVE-2026-27978](https://github.com/advisories/GHSA-mq59-m269-xvcx) | The `null` Origin passing Next's Server Action CSRF check | 16.1.7 |
| [CVE-2026-44575](https://github.com/advisories/GHSA-267c-6grr-h53f), [CVE-2026-45109](https://github.com/advisories/GHSA-26hh-7cqf-hhc6) | Skipping the proxy through segment-prefetch routes | 16.2.6 |
| [CVE-2026-44574](https://github.com/advisories/GHSA-492v-c6pp-mqqv) | Skipping the proxy through dynamic route parameter injection | 16.2.5 |
| [CVE-2026-64642](https://github.com/advisories/GHSA-6gpp-xcg3-4w24) | Skipping the proxy with Turbopack and a single locale | 16.2.11 |
| [CVE-2026-64649](https://github.com/advisories/GHSA-89xv-2m56-2m9x) | Server-side request forgery through Server Actions on custom servers | 16.2.11 |
| [CVE-2026-94484](https://github.com/advisories/GHSA-mcj8-r9mp-w47p), [CVE-2026-94543](https://github.com/advisories/GHSA-4jqv-mc3x-m676) | Cross-user content through SSG and ISR cache poisoning | 16.3.8 |
| [GHSA-673q-mjm6-r5xr](https://github.com/advisories/GHSA-673q-mjm6-r5xr), [GHSA-2464-fhr4-w9xw](https://github.com/advisories/GHSA-2464-fhr4-w9xw) | Remote code execution in `use cache` and the image optimizer | 16.4.1 |
| [CVE-2026-119346](https://github.com/advisories/GHSA-f3mh-rxg3-f5g2) | HttpOnly cookies exposed through a response header on Edge routes | 16.4.5 |
| [CVE-2026-119349](https://github.com/advisories/GHSA-rhh4-g77r-r9qj), [CVE-2026-119351](https://github.com/advisories/GHSA-vc7v-qv4w-wrv8) | Cross-user `use cache` disclosure and poisoning | 16.4.5 |

Never put `getSession` or anything that reads it inside `'use cache'`: Next.js refuses `cookies()` there, and a cached result would be shared.

The guide, with the proxy, a page, an action, a route, sign-in, sign-out and the checks to run: [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/).

A full app with its Playwright suite: [`examples/nextjs-prisma`](https://github.com/noctcore/auth/tree/main/examples/nextjs-prisma).
