# @noctcore/auth-nextjs

## 0.20.0

Release notes for every `@noctcore/auth*` package in 0.20.0, with the full text of each entry: [v0.20.0](https://github.com/noctcore/auth/releases/tag/v0.20.0).

### Minor Changes

- `auth.accounts.requireAction` makes a user finish an action before the app opens for them (a forced password change, a verified address, your terms), confining their sessions instead of ending them. ([#594](https://github.com/noctcore/auth/pull/594), [docs](https://noctcore.github.io/auth/build/required-actions/))

  **Behaviour change:** nothing changes for an app whose user store keeps no pending actions, except that a `sessionStanding` hook may now return only `twoFactor` (validation sets `pendingActions` itself, from the store, last), and the messages bundle grew from 16379 to 16904 bytes minified (its budget is raised from 16384 to 17408 bytes). With the actions mapped, a session whose account owes one is refused with `action_required` by every adapter route that needs a session and is not marked for it, and by every flow that acts for the user, the invitations and membership plugins included (they answered `session_expired` for every refusal of their session check and now pass `action_required` on). A public route not marked for it (a Nest `@Public()` route, a tRPC public procedure, a Next.js `session: 'optional'` entry) is not refused, since it answers visitors too, but it gets no session there: this is a choice of the adapters, the same in all three, so a page that renders for visitors still renders, and its handler is never handed the confined session. A tRPC procedure with no access rule (a bare `t.procedure`, or one built only on `csrf`) is none of these and still sees the raw `ctx.auth.session`; `assertProceduresGuarded` refuses such a procedure. `IssuedSession` gains `pendingActions`, so code that builds one by hand must add it.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too), or over the Next.js adapter's `RefusalCode`, must handle the new codes `action_required` and `password_unchanged`. To keep the actions, add a nullable text column to your user table and name it: `fields.pendingActions` (`pendingActions String?`) on Prisma, `columns.pendingActions` with `authPendingActionsColumns()` on Drizzle. Existing rows read as no action.

### Patch Changes

- Every published `@noctcore/auth*` package now ships its `LICENSE` file, and `@noctcore/auth` ships the notices of the code it bundles. ([#581](https://github.com/noctcore/auth/pull/581))

## 0.19.0

Release notes for every `@noctcore/auth*` package in 0.19.0, with the full text of each entry: [v0.19.0](https://github.com/noctcore/auth/releases/tag/v0.19.0).

### Minor Changes

- `checkProduction` reports the "Going to production" items the code can see, `assertProductionReady` refuses an unsafe production start, and the kits run it on boot. ([#563](https://github.com/noctcore/auth/pull/563), [docs](https://noctcore.github.io/auth/start/going-to-production/#check-it-at-startup))

  **Behaviour change:** when `NODE_ENV` is `production`, the NestJS module, the Next.js adapter and the tRPC adapter now run the check at boot and log each finding through the auth's `logger` (`Production check <id>: ...`); the default logger drops them, so pass a `logger` to see them. Nothing is refused unless you set `productionCheck: true` or `{ accept: [...] }`; `productionCheck: false` turns it off.

### Patch Changes

- The presence proxy builds its sign-in redirect through a check that the target stays on the request's own origin. ([#561](https://github.com/noctcore/auth/pull/561))

## 0.18.0

Release notes for every `@noctcore/auth*` package in 0.18.0, with the full text of each entry: [v0.18.0](https://github.com/noctcore/auth/releases/tag/v0.18.0).

### Patch Changes

- `setCookie` in Next.js actions and route handlers now refuses a `maxAge` that is not a safe integer, such as `1e21`, which serializes as an invalid `Max-Age`. ([#531](https://github.com/noctcore/auth/pull/531))

  **Behaviour change:** `maxAge` values above `Number.MAX_SAFE_INTEGER` now throw `AuthConfigError` instead of writing a malformed `Max-Age` attribute.

## 0.17.0

Release notes for every `@noctcore/auth*` package in 0.17.0, with the full text of each entry: [v0.17.0](https://github.com/noctcore/auth/releases/tag/v0.17.0).

### Minor Changes

- `nextAuth.action` and `nextAuth.route` now expose `setCookie(spec)` on their context to write a core `CookieSpec` with its exact attributes. ([#519](https://github.com/noctcore/auth/pull/519), [docs](https://noctcore.github.io/auth/build/nextjs/#link-and-unlink))

## 0.16.1

Release notes for every `@noctcore/auth*` package in 0.16.1, with the full text of each entry: [v0.16.1](https://github.com/noctcore/auth/releases/tag/v0.16.1).

### Patch Changes

- `presenceProxy(...).forward()` now refuses `next-hmr-refresh`, and `route()` and `action()` now throw `AuthConfigError` for an inherited `apiKey`. ([#489](https://github.com/noctcore/auth/pull/489), [docs](https://noctcore.github.io/auth/build/nextjs/))

  **Behaviour change:** `route()` and `action()` now throw `AuthConfigError` at definition for an inherited `apiKey` (including a polluted `Object.prototype.apiKey`), and `forward()` refuses `next-hmr-refresh`.

## 0.16.0

Release notes for every `@noctcore/auth*` package in 0.16.0, with the full text of each entry: [v0.16.0](https://github.com/noctcore/auth/releases/tag/v0.16.0).

### Minor Changes

- Add `requestMeta()` for Server Components and `presenceProxy(...).forward(request, headers)` for extra request headers such as a nonce CSP. ([#483](https://github.com/noctcore/auth/pull/483), [docs](https://noctcore.github.io/auth/build/nextjs/))

  **Action needed:** `PresenceProxy` is now a callable interface with a required `forward` method rather than a plain function type, so code that annotates its own function as `PresenceProxy` must add `forward` or type it from the value `presenceProxy(...)` returns.

## 0.15.2

Release notes for every `@noctcore/auth*` package in 0.15.2, with the full text of each entry: [v0.15.2](https://github.com/noctcore/auth/releases/tag/v0.15.2).

### Patch Changes

- `@noctcore/auth-nextjs` now loads outside a bundler under the `react-server` condition, as Next.js loads server code: it imports `next/headers.js`. ([#474](https://github.com/noctcore/auth/pull/474))

- The `@noctcore/auth-nextjs` README links the Next.js kit at its new path, `examples/nextjs-prisma`, where `examples/nextjs` no longer exists. ([#473](https://github.com/noctcore/auth/pull/473), [docs](https://noctcore.github.io/auth/build/nextjs/))

## 0.15.1

Release notes for every `@noctcore/auth*` package in 0.15.1, with the full text of each entry: [v0.15.1](https://github.com/noctcore/auth/releases/tag/v0.15.1).

### Patch Changes

- An API key route now refuses a scope the API keys plugin does not list, and reads `apiKey` from its own options only. ([#436](https://github.com/noctcore/auth/pull/436))

  **Action needed:** none. Defining `route(handler, { apiKey: { scope } })` with a scope outside the plugin's `scopes` now throws an `AuthConfigError` where it is defined; before, it answered `403` on every request. The scope is copied once at definition, so changing the options object afterwards changes nothing, and an `apiKey` or session option that only exists on `Object.prototype` is no longer read, so a polluted prototype cannot turn a plain route into a key route. `auth.apiKeys` gains a read-only `allowedScopes` list that the route checks against.

## 0.15.0

Release notes for every `@noctcore/auth*` package in 0.15.0, with the full text of each entry: [v0.15.0](https://github.com/noctcore/auth/releases/tag/v0.15.0).

### Minor Changes

- API key routes: `route(handler, { apiKey: { scope } })` serves a script, a CLI or a bot that sends an API key in the `Authorization` header and no `Origin`. ([#427](https://github.com/noctcore/auth/pull/427))

- Responses that set a library cookie or read a session are now `Cache-Control: private, no-store` in every adapter (tRPC fetch: via `authResponseMeta`), and app cache headers cannot weaken it. ([#409](https://github.com/noctcore/auth/pull/409), [docs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/#caches-in-front-of-the-app))

  **Behaviour change:** on NestJS and the tRPC Node adapters, a response to a request that carries a session token, or that the adapter writes a cookie to, is `private, no-store` whatever the route, an interceptor, a middleware or tRPC's `responseMeta` sets; on such a response the response's `setHeader` and `appendHeader` ignore `Cache-Control`, `CDN-Cache-Control` (and every `*-CDN-Cache-Control`), `Surrogate-Control`, `X-Accel-Expires`, `Edge-Control` and `Expires`, and `writeHead` drops them. One directive of the app's `Cache-Control` is kept: a `no-transform` (which Nest's `@Sse()` and tRPC's subscription streams send, so a proxy does not buffer the events) makes the value `private, no-store, no-transform`; no other response gets it. The value the Nest token route and `ctx.auth.csrfToken()` set changes from `no-store` to `private, no-store`. A wrapped Next.js Route Handler and the presence proxy now also drop the CDN cache headers a handler set. `authResponseMeta` drops the app's cache headers on every such response, not only on one that handed out a CSRF token, and drops `Expires` too. A response with no session and no cookie keeps the app's rule, so a first visit (which is handed its pre-session and CSRF cookies) is private, and the next one is not.

  **Action needed:** on the tRPC fetch adapter, pass `responseMeta: authResponseMeta(yours)` (or `authResponseMeta()`) to every handler; tRPC builds that response from the headers as they are, so nothing else keeps the header there.

### Patch Changes

- The declarations import `next/server.js`, so they resolve under TypeScript `node16` and `nodenext` module resolution. ([#425](https://github.com/noctcore/auth/pull/425))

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
