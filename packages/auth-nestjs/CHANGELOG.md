# @noctcore/auth-nestjs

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

## 0.18.0

Release notes for every `@noctcore/auth*` package in 0.18.0, with the full text of each entry: [v0.18.0](https://github.com/noctcore/auth/releases/tag/v0.18.0).

### Minor Changes

- New `safeReturnTo` and `returnToCheck` check a `returnTo` or `next` parameter against open redirects, with `@ReturnTo` for NestJS and `returnToInput` for tRPC. ([#540](https://github.com/noctcore/auth/pull/540), [docs](https://noctcore.github.io/auth/learn/open-redirects/))

  **Behaviour change:** the OAuth plugin's `returnTo` now goes through the same check, so a return path with an encoded slash, backslash, percent sign or control character in its path (`/app/%2Fx`), a path that does not decode cleanly (a `%` without two hex digits after it, an overlong sequence such as `%c0%af`), a C1 control character or a trailing space becomes the fallback, and a `returnTo.allowed` entry or `fallback` of that shape is refused at startup.

## 0.17.0

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.17.0 release notes](https://github.com/noctcore/auth/releases/tag/v0.17.0).

## 0.16.1

Release notes for every `@noctcore/auth*` package in 0.16.1, with the full text of each entry: [v0.16.1](https://github.com/noctcore/auth/releases/tag/v0.16.1).

### Patch Changes

- Note in the README that importing `@noctcore/auth-nestjs` from CommonJS under `module: nodenext` needs TypeScript 5.8 or later. ([#491](https://github.com/noctcore/auth/pull/491))

## 0.16.0

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.16.0 release notes](https://github.com/noctcore/auth/releases/tag/v0.16.0).

## 0.15.2

Release notes for every `@noctcore/auth*` package in 0.15.2, with the full text of each entry: [v0.15.2](https://github.com/noctcore/auth/releases/tag/v0.15.2).

### Patch Changes

- The package READMEs link the NestJS kit at its new path, `examples/nestjs-drizzle`, where `examples/nestjs` no longer exists. ([#455](https://github.com/noctcore/auth/pull/455), [docs](https://noctcore.github.io/auth/build/nestjs/))

## 0.15.1

Release notes for every `@noctcore/auth*` package in 0.15.1, with the full text of each entry: [v0.15.1](https://github.com/noctcore/auth/releases/tag/v0.15.1).

### Patch Changes

- The README now says a CommonJS project on `module: node16` gets TS1479 and must use `await import()`. ([#433](https://github.com/noctcore/auth/pull/433))

## 0.15.0

Release notes for every `@noctcore/auth*` package in 0.15.0, with the full text of each entry: [v0.15.0](https://github.com/noctcore/auth/releases/tag/v0.15.0).

### Minor Changes

- `@noctcore/auth-nestjs` is now ES module only: the CommonJS build and its `.d.cts` declarations are gone. ([#425](https://github.com/noctcore/auth/pull/425))

  **Behaviour change:** the package no longer has a `require` export condition and ships no `.cjs` file. `require('@noctcore/auth-nestjs')` works only on a Node version that can `require` an ES module; otherwise load it with `await import('@noctcore/auth-nestjs')`, or stay on the previous version. The CommonJS declarations imported `@nestjs/common` and `@nestjs/core`, which NestJS 12 ships as ES modules only, and that fails under TypeScript `node16` module resolution. The peer range stays `>=11.0.0 <13`.

- Responses that set a library cookie or read a session are now `Cache-Control: private, no-store` in every adapter (tRPC fetch: via `authResponseMeta`), and app cache headers cannot weaken it. ([#409](https://github.com/noctcore/auth/pull/409), [docs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/#caches-in-front-of-the-app))

  **Behaviour change:** on NestJS and the tRPC Node adapters, a response to a request that carries a session token, or that the adapter writes a cookie to, is `private, no-store` whatever the route, an interceptor, a middleware or tRPC's `responseMeta` sets; on such a response the response's `setHeader` and `appendHeader` ignore `Cache-Control`, `CDN-Cache-Control` (and every `*-CDN-Cache-Control`), `Surrogate-Control`, `X-Accel-Expires`, `Edge-Control` and `Expires`, and `writeHead` drops them. One directive of the app's `Cache-Control` is kept: a `no-transform` (which Nest's `@Sse()` and tRPC's subscription streams send, so a proxy does not buffer the events) makes the value `private, no-store, no-transform`; no other response gets it. The value the Nest token route and `ctx.auth.csrfToken()` set changes from `no-store` to `private, no-store`. A wrapped Next.js Route Handler and the presence proxy now also drop the CDN cache headers a handler set. `authResponseMeta` drops the app's cache headers on every such response, not only on one that handed out a CSRF token, and drops `Expires` too. A response with no session and no cookie keeps the app's rule, so a first visit (which is handed its pre-session and CSRF cookies) is private, and the next one is not.

  **Action needed:** on the tRPC fetch adapter, pass `responseMeta: authResponseMeta(yours)` (or `authResponseMeta()`) to every handler; tRPC builds that response from the headers as they are, so nothing else keeps the header there.

## 0.14.0

Release notes for every `@noctcore/auth*` package in 0.14.0, with the full text of each entry: [v0.14.0](https://github.com/noctcore/auth/releases/tag/v0.14.0).

### Patch Changes

- The package READMEs now describe the OAuth and OIDC, API keys and device-code plugins, every shipped store and the public error codes of the OAuth plugin. ([#346](https://github.com/noctcore/auth/pull/346))

## 0.13.0

Release notes for every `@noctcore/auth*` package in 0.13.0, with the full text of each entry: [v0.13.0](https://github.com/noctcore/auth/releases/tag/v0.13.0).

### Minor Changes

- A sign-out whose session delete fails now fences the session with an epoch bump, and the adapters clear the cookies even when `logout` throws. ([#319](https://github.com/noctcore/auth/pull/319), [docs](https://noctcore.github.io/auth/learn/sessions-and-expiry/#signing-out-fails-closed))

  **Behaviour change:** when the session store cannot delete a live session on `logout`, the user's revocation epoch is bumped instead. That signs out every session of the user, not only the current one, and like any epoch bump it also voids the two-factor trusted devices, the lockout device tokens and any two-factor challenge in flight, so the user passes the second factor again on every device (the trusted-device rows are kept, as on a plain sign-out, but no longer match the epoch). The `logout` audit event then carries `fenced: true`, a `sessions.revoked` event with reason `logout` follows, and `onSessionsRevoked` lists every session the fence ended. Before, `logout` threw and the session stayed valid. Separately, `SessionCookies.signOut` (NestJS), `ctx.auth.signOut` (tRPC) and `signOut` (Next.js) now write the blank session cookie and a fresh pre-session with its CSRF cookie even when `auth.logout` throws, then rethrow. The Next.js `action()` and `route()` wrappers answer that error with `internal` (a 500 from a route), carrying the cleared cookies.

  **Action needed:** the plugin `SessionAccess` type gains a required `endToken`; a hand-built `SessionAccess` (a test mock, say) must add it, for example delegating to `revokeToken`.

### Patch Changes

- `SessionCookies.csrfToken` answers 403, not 500, for a request that passed the unsafe check and that a method override rewrote to GET. ([#268](https://github.com/noctcore/auth/pull/268))

## 0.12.0

### Minor Changes

- [#248](https://github.com/noctcore/auth/pull/248) [`b0df773`](https://github.com/noctcore/auth/commit/b0df773c35b3dab5ddb0581b9eec5ebb6d9aa9eb) Thanks [@Shironex](https://github.com/Shironex)! - Add `csrfGate(app)`, the module's CSRF check as plain Express middleware for `main.ts`. Nest runs middleware after Express's body parsers, so `CsrfMiddleware` refused a forged unsafe request only after its body was read (up to the parser cap), and one over the cap was answered 413 by the parser. Mounted with `app.use(csrfGate(app))` after `NestFactory.create` and before `app.listen`, the gate runs the same checks with the module's resolved options ahead of the parsers, and answers a refusal with the same 403 before anything reads the body. A request it lets through is marked on the request object, so `CsrfMiddleware` hands it on without a second check or a second CSRF token. The mark records the method it was judged under: a safe request that a middleware after the gate rewrites to an unsafe method (a method override) is judged again in full by `CsrfMiddleware`, and refused by the guard if nothing judged it. The middleware stays on every route, so an app without the gate is checked as before. On an app without `AuthModule`, `csrfGate` throws an `AuthConfigError` where it is mounted.

### Patch Changes

- Updated dependencies [[`89fa128`](https://github.com/noctcore/auth/commit/89fa128f0df046574c639a2d70a9abcb0433b86d), [`3a1df44`](https://github.com/noctcore/auth/commit/3a1df44fd412e7a11d394e4f5093308b09757edd)]:
  - @noctcore/auth@0.12.0

## 0.11.0

### Patch Changes

- Updated dependencies [[`d847834`](https://github.com/noctcore/auth/commit/d8478349eb22c328c5598aa97c062e82b4277c9a)]:
  - @noctcore/auth@0.11.0

## 0.10.0

### Patch Changes

- Updated dependencies [[`0d71b22`](https://github.com/noctcore/auth/commit/0d71b22555244e1ea6338d600136cf49670daf4e), [`f82bf2d`](https://github.com/noctcore/auth/commit/f82bf2d61827d0616642aa73b8d8c4bf6a4c0178), [`64c6862`](https://github.com/noctcore/auth/commit/64c6862747a6802f510c647f3065c9293d0a3414), [`69fcecb`](https://github.com/noctcore/auth/commit/69fcecbe0bb04ff5942b1b63e0bd5e0b9181efb8), [`3f39f17`](https://github.com/noctcore/auth/commit/3f39f176891f4d061e09b401a5beace4297230e7), [`3978bf3`](https://github.com/noctcore/auth/commit/3978bf3469a6e0a025d1142a60378a98a2253c87), [`a37f5b2`](https://github.com/noctcore/auth/commit/a37f5b286d3c32196364f04be61514ec4e1afdcd), [`167d3b9`](https://github.com/noctcore/auth/commit/167d3b95af7309202a6ee3a686f52856ae2b96ab), [`7d65a69`](https://github.com/noctcore/auth/commit/7d65a69903b38638a6640b7b89b32f65495edde3)]:
  - @noctcore/auth@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [[`ad9f1eb`](https://github.com/noctcore/auth/commit/ad9f1ebbb190fe3908a8280f7808e9685e9601e3), [`d83c560`](https://github.com/noctcore/auth/commit/d83c5608d7368596f602c1b86bf61a7ef6376181)]:
  - @noctcore/auth@0.9.0

## 0.8.0

### Minor Changes

- [#190](https://github.com/noctcore/auth/pull/190) [`72a2d67`](https://github.com/noctcore/auth/commit/72a2d671ebb6e0b9a75b6c64280a050de377393a) Thanks [@Shironex](https://github.com/Shironex)! - The CSRF options are now checked for their type at startup, in `resolveCsrfSettings` and so in both adapters (`AuthModule.forRoot` and `createAuthContext`), with an `AuthConfigError` naming the option. `csrf.allowSameSite` must be `true` or `false` (or left out): it was read by truthiness, so the string `"false"` from the environment turned the weaker same-site mode on. `csrf.secrets` must be a list of strings or bytes, `csrf.allowedOrigins` and `csrf.crossSiteOrigins` lists of strings, and `csrf.headerName` a string. In the NestJS adapter, `csrf.exempt` must be a list of paths and RegExps.
  
  **Behaviour change:** a configuration that started before can now refuse to start. `allowSameSite` given as a string or a number (it ran in same-site mode for any truthy value, `"false"` included), `allowedOrigins` given as one string (it was read character by character, so every unsafe request was refused), and an `exempt` given as one string (read character by character, it exempted the path `/` from CSRF), or holding an entry that is neither a string nor a RegExp (the first unsafe request then threw), are refused at boot. Pass real booleans and lists, for example `allowSameSite: process.env.CSRF_ALLOW_SAME_SITE === 'true'`.

- [#189](https://github.com/noctcore/auth/pull/189) [`3f1c849`](https://github.com/noctcore/auth/commit/3f1c849e570ec2dda7eecbea01aff45c273621f6) Thanks [@Shironex](https://github.com/Shironex)! - During a CSRF secret rollover (`csrf.secrets: [NEW, OLD]`) a safe request now replaces a token signed by the previous secret with one under the current secret, in `handOutCsrfToken` and so in both adapters. Before, any token that verified under any listed secret was kept, so no client moved to the new secret while the old one was listed: removing the old secret answered every client's next unsafe request with a 403, and a leaked old secret could not be retired early. The old secret can go once clients have made a safe request since the rollover; the NestJS guide and the CSRF learn page say so. The unsafe-request check is unchanged: the header must equal the cookie.
  
  **Behaviour change:** during a rotation, a page that kept the old token in memory (a single page app or desktop shell that read `csrfToken()` once, or a second tab) gets one 403 after another request reissued the cookie, because its header no longer equals the cookie. It should read the token again from the cookie or the token route, or retry once after a safe request. Before, such a page kept working until the old secret was removed, and then failed the same way.

- [#179](https://github.com/noctcore/auth/pull/179) [`941aa2a`](https://github.com/noctcore/auth/commit/941aa2a8e6666559abdba82183eed3756d0004fd) Thanks [@Shironex](https://github.com/Shironex)! - `describeRoutes` and the startup contradiction check now include the handlers a controller inherits from a base class or a mixin. They used to read only the controller's own prototype, so an inherited route (public ones included) was missing from the route list, and an inherited handler marked both `@Public()` and `@RequireRole()` (or `@RequireFreshAuth()`) was never checked. The chain is walked the way Nest's `MetadataScanner` finds routes: each method name is taken once at the nearest level, so an override in the subclass replaces the base handler, and an override without a route decorator is no route. The guard already failed closed at request time, so no route was open.
  
  Behaviour change: an app whose controller inherits a handler that is `@Public()` and also requires a role or fresh auth (on the handler, or through a `@Public()` on the subclass) no longer starts, and `AuthModule` throws `AuthConfigError` naming the route. So does an inherited `@RequireRole()` without the `roles` option. Remove one of the contradicting decorators.

- [#193](https://github.com/noctcore/auth/pull/193) [`7f7f3a3`](https://github.com/noctcore/auth/commit/7f7f3a39282668a11a5b6bd28b96ed1abaa2025e) Thanks [@Shironex](https://github.com/Shironex)! - The startup option checks are finished: the value options listed below, which were read without a type check, now refuse a value of the wrong type when `createAuth`, a plugin, a factory (`argon2id`, `turnstile`, `pwnedPasswords`) or an adapter starts, with an `AuthConfigError` that names the option, instead of a raw `TypeError` at startup or a crash on the first request that reads it.
  
  The ports (`logger`, `clock`, `metrics`, and the `logger` of `turnstile` and `pwnedPasswords`) are not checked.
  
  - `throttle: { lockout: null }` boots with the defaults, like a missing `lockout` (it threw a `TypeError`).
  - A duration that does not parse (`'15 min'`, `NaN`, a negative number) throws an `AuthConfigError` naming the key instead of a `TypeError` from the parser: the flow `ttl`s, `passwordReset.ticketTtl`, `emailChange.revertTtl` and `blockAfterRevert`, the `session` durations, the `throttle.lockout` durations and rule windows, `background.timeout`, and the plugins' durations and rule windows.
  - A missing `csrf`, `csrf.secrets` or `csrf.allowedOrigins` in either adapter throws an `AuthConfigError` naming it instead of a `TypeError`.
  - A `session.idleTimeout: null` now gives the default on every sign-in; it passed the startup check and then threw on each sign-in.
  - A `null` `twoFactor` `required`, `enforcement` or `importedRecoveryCodes`, a `null` `previousSecret`, `background`, `background.maxPending`, `clientIpHeader` and `argon2id(null)` or `pwnedPasswords(null)` count as left out.
  
  **Behaviour change:** a configuration that started before can now refuse to start. Each value refused was already broken (it crashed on first use, turned a check off, or quietly meant something else), but a deployment that passes one stops booting until it is fixed. Now refused:
  
  - a list with an empty slot (`[, '/webhook']`, a hole in `csrf.secrets`, `csrf.allowedOrigins`, `csrf.crossSiteOrigins`, `csrf.exempt`, `previousSecret`, `plugins` or membership `adminRoles`): the checks walked the list with `.some` or `.every`, which skip a hole, and later code read it as `undefined`;
  - an `emailVerification.kind`, `passwordReset.kind` or `emailChange.kind` other than `'code'` or `'link'` (a typo such as `'Link'` ran the other kind);
  - a `urls` entry, `passwordReset.enqueue`, `background.waitUntil`, a plugin's `flows`, membership `canManage`, twoFactor `required`, or an adapter's `roles` that is not a function (each threw on the first request that called it);
  - a `password.breachCheck` that is neither a function nor `false`, and a `captcha` without a `verify` function (the string `"false"` counted as configured, and the first sign-up or login threw);
  - a `secret` that is neither a string nor bytes, a `session.cookie.name` that is not a string, a `session.attributes` without `parse`, and a fixed `session.cookie.sameSite` other than `'lax'`, `'strict'` or `'none'` (`'None'` skipped the check that refuses `None` without Secure; a function's value is checked the same way when a cookie is built);
  - a `plugins` that is not a list of plugins with an `id`, or a plugin `requires` that is not a list;
  - a `throttle.lockout` rule that is not an object (it fell back to the default silently);
  - in `argon2id()`, an `unsafeAllowWeakParameters` that is not `true` or `false`, a cost parameter that is not a whole number of at least 1, and a `secret` that is not bytes;
  - in `turnstile()`, a missing or empty `secret`, a `checkAction` that is not `true` or `false` (read by truthiness), an `expectedHostnames` given as one string (matched as a substring, so any part of the host name passed), a `timeoutMs` that is not a number above zero, and a `fetch` or `onResult` that is not a function; in `pwnedPasswords()` the same for `timeoutMs`, `fetch` and `onResult`, and a `userAgent` or `baseUrl` that is not a string;
  - a `clientIpHeader` that is not a string (it was coerced with `String`);
  - in `createAuthMiddlewares(t, { rateLimits })` and `rateLimited(name, rule)`, a rule that is not an object, a `limit` that is not a whole number of at least 1 (a `NaN` or zero limit refused every call), and a `window` that is not a duration longer than zero.
  
  To fix a refused value, convert it first, for example `process.env.CHECK_ACTION === 'true'`, `Number(process.env.LIMIT ?? 10)`, or a list built with `.split(',')`.

### Patch Changes

- [#183](https://github.com/noctcore/auth/pull/183) [`267a758`](https://github.com/noctcore/auth/commit/267a7589753a4503c2e158c57223e4874babda72) Thanks [@Shironex](https://github.com/Shironex)! - The NestJS and tRPC adapters now run one CSRF implementation, in the core, instead of a copy each: the option checks (`resolveCsrfSettings`), the cookie reading (`readCsrfCookies`), the verdict on an unsafe request (`csrfRequestAllowed`), the token a safe request hands out (`handOutCsrfToken`), the cookies written with a new or ended session (`bindCsrfToSession`, `startCsrfPreSession`) and the Node `Set-Cookie` appender (`appendSetCookie`). The core also exports the `isSafeMethod` its CSRF checks already used. An app that mounts both adapters gets the same answer from each for the same cookies, and a change to the rules lands once. The adapters answer every request exactly as before: same checks, same cookies and attributes, same error codes.
  
  New exports for adapter authors in `@noctcore/auth`: `resolveCsrfSettings`, `readCsrfCookies`, `csrfRequestAllowed`, `handOutCsrfToken`, `bindCsrfToSession`, `startCsrfPreSession`, `appendSetCookie` and `isSafeMethod`, with the types `CsrfSettings`, `CsrfSettingsInput`, `CsrfContext`, `CsrfCookies`, `CsrfSessionRef`, `CsrfHandout` and `SetCookieTarget`.
- Updated dependencies [[`c35f32e`](https://github.com/noctcore/auth/commit/c35f32e476dd9c01ef54486247ec85c73449ad64), [`c3ef03e`](https://github.com/noctcore/auth/commit/c3ef03e924fdc9ef106868ddd6b0ccebbf49bfe2), [`316c490`](https://github.com/noctcore/auth/commit/316c4903959ebeab9bbea5cfc59254a7801134c2), [`72a2d67`](https://github.com/noctcore/auth/commit/72a2d671ebb6e0b9a75b6c64280a050de377393a), [`3f1c849`](https://github.com/noctcore/auth/commit/3f1c849e570ec2dda7eecbea01aff45c273621f6), [`e7bf0be`](https://github.com/noctcore/auth/commit/e7bf0be9b8f0e1a253edc55077ddc58e233907ed), [`c1569e0`](https://github.com/noctcore/auth/commit/c1569e08b125114b81c4501360badf63ab38892e), [`8b8c847`](https://github.com/noctcore/auth/commit/8b8c8470097a1b5fe7de86d47952f78f790439fe), [`a1cb334`](https://github.com/noctcore/auth/commit/a1cb3349b4216448195f734c51c91793a7200579), [`267a758`](https://github.com/noctcore/auth/commit/267a7589753a4503c2e158c57223e4874babda72), [`3c61c82`](https://github.com/noctcore/auth/commit/3c61c822485da0e16785498bfe4694eabec3565c), [`10baeb2`](https://github.com/noctcore/auth/commit/10baeb28d39b11343d229c2db371f5df32513791), [`4e16b32`](https://github.com/noctcore/auth/commit/4e16b32fe7343be2a7e31c2c870519c29dab79e5), [`78f6e4f`](https://github.com/noctcore/auth/commit/78f6e4f3473689594bd464839c996e4d06afcf75), [`7f7f3a3`](https://github.com/noctcore/auth/commit/7f7f3a39282668a11a5b6bd28b96ed1abaa2025e), [`b907ce5`](https://github.com/noctcore/auth/commit/b907ce5713b7434cba547b9ff004fd174756d324)]:
  - @noctcore/auth@0.8.0

## 0.7.0

### Minor Changes

- [#134](https://github.com/noctcore/auth/pull/134) [`eb87941`](https://github.com/noctcore/auth/commit/eb8794111d0d893fa4473aa0703a978b4af15059) Thanks [@Shironex](https://github.com/Shironex)! - Both adapters can now validate a request without counting it as activity, so a page that polls on a timer no longer keeps an idle session alive for its whole absolute lifetime. The default is unchanged: every request touches.
  
  - NestJS: a new `touch` option on `AuthModule`, `true`, `false` or a predicate `(request) => boolean` over the request's method, path (a global prefix included, no query string) and headers. It runs before the one validation of the request. A request it marks passive is answered with its session and leaves `lastActiveAt` alone. New exported type `TouchRequest`.
  - tRPC: a new `touch` option on `createAuthContext`, `true`, `false` or a predicate `(path) => boolean` asked about each procedure path of the request, and a procedure meta `touch: false` (on `AuthProcedureMeta`). Both are read from the calls tRPC parsed before it built the context. A batch touches when any of its procedures is active, and a request whose adapter names no calls touches as before.
  - The CSRF checks and the guards' decisions do not change with the option, and the session is still validated once per request.

- [#135](https://github.com/noctcore/auth/pull/135) [`f4f0852`](https://github.com/noctcore/auth/commit/f4f085256879f203a3ebb998695de571d7cf57ab) Thanks [@Shironex](https://github.com/Shironex)! - Both adapters now hand the CSRF token to a client that cannot read the API's cookies, such as a desktop shell on its own scheme or a web app on another origin than the API. Until now such a client had no token for its first sign-in, nor for any unsafe request after a restart with a persistent session.
  
  - NestJS: `SessionCookies.csrfToken(request, response)` returns `{ csrfToken }` for a `@Public()` GET route (for example `GET /csrf-token`). It is exactly the token `CsrfMiddleware` set or kept as the `csrf` cookie on that response, minting the pre-session and the cookie when missing, and it marks the response `Cache-Control: no-store`. It throws an `AuthConfigError` on an exempt path (which still mints nothing) and on an unsafe method.
  - tRPC: `ctx.auth.csrfToken()` returns `{ csrfToken }` in a public query sent with GET, with the same guarantees. It throws an `AuthConfigError` on a request with an unsafe method, on a streamed batch (`httpBatchStreamLink`) and in a subscription.
  - tRPC: `authResponseMeta(responseMeta)` wraps the app's `responseMeta` (or stands alone as `authResponseMeta()`) and keeps `Cache-Control: no-store` on every response that handed out a token, dropping these headers the app returned: `Cache-Control`, `Surrogate-Control`, `CDN-Cache-Control`, every `*-CDN-Cache-Control` (such as `Cloudflare-CDN-Cache-Control`), `X-Accel-Expires` and `Edge-Control`. A proxy-specific cache header outside this list is not touched; keep such rules off the token route. Without it, tRPC lets the headers `responseMeta` returns replace or join the `no-store` the call set, so a caching rule there (such as `s-maxage` on public queries, or a CDN or proxy cache header) could put the token in a shared cache. Pass it to every tRPC handler you create that serves the token query; on nestjs-trpc 2.14.0 and later that is `TRPCModule.forRoot({ trpc: { responseMeta: authResponseMeta(yours) } })`. Before 2.14.0 nestjs-trpc has no `responseMeta`, so nothing inside tRPC can replace the `no-store`: keep cache-setting middleware off the base path, or serve the token from Nest with `SessionCookies.csrfToken`.
  - NestJS: `no-store` does not reach a cache inside the app. Keep the token route out of `CacheInterceptor`, any other response cache, and any interceptor or middleware that sets `Cache-Control` after the handler.
  - The token stays bound to the session or pre-session and the cookie is still required next to it, and an unsafe request from an origin outside the allowlist is refused on its `Origin` and `Sec-Fetch-Site` whatever the token, and whatever the app's CORS lets a page read, so reading it from a response grants nothing a cross-site page could use. Attack tests A100 and A101 pin that.

### Patch Changes

- Updated dependencies [[`1a9c977`](https://github.com/noctcore/auth/commit/1a9c977b4db46fbb4d8be774dffad7f0cdbc7950)]:
  - @noctcore/auth@0.7.0

## 0.6.0

### Minor Changes

- [#93](https://github.com/noctcore/auth/pull/93) [`5ef423f`](https://github.com/noctcore/auth/commit/5ef423f29ac787f97ec06e60e4bbefb672907732) Thanks [@Shironex](https://github.com/Shironex)! - The NestJS and tRPC adapters now work with a desktop shell served from its own scheme (such as `app://desktop`).
  
  - The CSRF cookie (`__Host-csrf`), the pre-session cookie (`__Host-presession`) and the blank cookie that clears a refused session take the session cookie's `SameSite` for the request's `Origin`, instead of a fixed `Lax`. A cookie written next to a new session takes that session cookie's own value. With the default `session.cookie.sameSite` (`'lax'`) nothing changes. An app that sets it to `'strict'`, `'none'` or a function now gets the same answer on these cookies too.
  - New `csrf.crossSiteOrigins` option in both adapters: exact origins whose cross-site requests are accepted. A listed origin passes the `Origin` check, and its `Sec-Fetch-Site: cross-site` requests pass the fetch-metadata check. The double-submit token is still required. Matching is exact (scheme, host and port). At boot, an entry fails if it is a wildcard, `null`, has no host, or carries a path, query, fragment or user info. The list is empty by default, so behaviour is unchanged until you name an origin. Trust a listed origin as much as your own: see the threat model.
  - Core: `resolveSameSite(config, origin)` gives the session cookie's `SameSite` for an origin (used by every cookie that travels with it), `verifyFetchSite` takes optional `origin` and `crossSiteOrigins` inputs, and `assertExactOrigins(origins, option)` checks an origin allowlist at boot. Each adapter also refuses `SameSite=None` when its cookies are not Secure, even if the cookie config claims they are.

- [#94](https://github.com/noctcore/auth/pull/94) [`8ca8e82`](https://github.com/noctcore/auth/commit/8ca8e82e4e136d31ccd46048541921ba567fc7bc) Thanks [@Shironex](https://github.com/Shironex)! - Trust proxies by address, and read the client IP from an edge header through a trusted hop.
  
  - `trustedHops` (in `clientIp` and in both adapters) also takes a list of proxy addresses, CIDR ranges and the Express presets `loopback`, `linklocal` and `uniquelocal`, which expand to the same ranges Express uses. With a list, `X-Forwarded-For` is read only when the socket address is inside it, and the first address outside it, from the right, is the client. `resolveTrustedProxies` checks and expands a list and refuses an unknown name, a malformed range or a range that holds every address (such as `0.0.0.0/0`); on the request path such a list trusts nothing instead of throwing. An IPv6 zone id on the socket address is dropped before matching. `isTrustedAddress`, `resolveTrustedHops`, `resolveClientIpHeader`, `TRUST_PROXY_PRESETS` and the `TrustedHops` type are exported too.
  - New opt-in `clientIpHeader` option in the NestJS and tRPC adapters (and `trustedHeader` in `clientIp`), such as `cf-connecting-ip`. It needs `trustedHops` as a proxy list naming the edge (it is refused at boot with a hop count, which never checks the socket address), and the header wins only when the socket address is inside that list and the value is exactly one valid IP; otherwise the `X-Forwarded-For` rule decides. Off by default, so nothing changes until it is set.
  - `trustedHopsFromEnv` and `configureTrustProxy` accept a `TRUST_PROXY` list such as `loopback, 10.0.0.0/8` and return it with the presets expanded (their return type is now `TrustedHops`, a number or a list); `configureTrustProxy` sets the same list on Express.

### Patch Changes

- [#124](https://github.com/noctcore/auth/pull/124) [`c2a26b4`](https://github.com/noctcore/auth/commit/c2a26b4af8954f9662bf72ed7ffaed15bbad1f53) Thanks [@Shironex](https://github.com/Shironex)! - A request that loses the race to adopt a legacy session (`adoptLegacySessions`) no longer signs the user out. Its refusal now carries the reason `session_adopting` (the new `adopting` session refusal) instead of `session_unknown`, and the new `clearsSessionCookie(result)` is false for it, so the NestJS CSRF middleware and the tRPC context keep the cookie and the next request finds the session the winning request wrote. Both adapters now decide whether to clear the session cookie through `clearsSessionCookie`. While the wrapper is installed, every token neither store knows is refused this way, so its cookie is kept until the user signs in again or the wrapper is removed; a malformed token and an old record the wrapper drops still clear it.

- [#111](https://github.com/noctcore/auth/pull/111) [`324401b`](https://github.com/noctcore/auth/commit/324401b039d245f21b5dd6f9d0595cf4fabecbc6) Thanks [@Shironex](https://github.com/Shironex)! - The two-factor plugin takes an `enforcement` option: a per-user policy, `({ user }) => { required, graceEndsAt? }`, so an app can require a factor of a tenant's existing users with a grace window. It is checked on every validated request, never stored, so a policy change or a closing window applies without a new sign-in. In the window the session carries `twoFactor: { state: 'grace', graceEndsAt }`; after it the user still signs in, but the session is `twoFactor: { state: 'enrollment-only' }` and the adapters let it reach only the routes marked for enrollment. A policy that throws reads as enrollment-only. `auth.twoFactor.sweepUnenrolled({ userIds })` revokes the sessions of users past their window without a factor (reason `two-factor-required`), and `status` reports the standing as `enforcement`. `enforcement` replaces `required`: pass one or the other.
  
  The core adds the `sessionStanding` hook, the `ValidatedSession`, `SessionStanding` and `TwoFactorStanding` types (`validateRequest` now returns a `ValidatedSession`), and the `two_factor_enrollment_required` error code. An app with an exhaustive map over `AuthErrorCode` needs an entry for it.
  
  `@noctcore/auth-nestjs`: `@TwoFactorEnrollment()` marks a route or controller an enrollment-only session may reach; the guard refuses it elsewhere with 403 `two_factor_enrollment_required`. `describeRoutes` reports `twoFactorEnrollment`.
  
  `@noctcore/auth-trpc`: `authed` (and `role`, `freshAuth` and `AuthGuardMiddleware`) refuse an enrollment-only session with `FORBIDDEN` `two_factor_enrollment_required` unless the procedure's meta says `twoFactorEnrollment: true`; the new `AuthProcedureMeta` type names the meta keys the adapter reads.
- Updated dependencies [[`5ef423f`](https://github.com/noctcore/auth/commit/5ef423f29ac787f97ec06e60e4bbefb672907732), [`89932e2`](https://github.com/noctcore/auth/commit/89932e2e1ee9c903e19db79643a58352263124d8), [`a78835e`](https://github.com/noctcore/auth/commit/a78835e018c59fb82863bcea122cf7d6fb4f6c82), [`1ac8ef2`](https://github.com/noctcore/auth/commit/1ac8ef25814bfed484dd94cd45f55ee107407712), [`bb44bef`](https://github.com/noctcore/auth/commit/bb44bef7700c67859180c2ab2290176daecc024a), [`8dd0bda`](https://github.com/noctcore/auth/commit/8dd0bda06892aa9ecab3ec4f69ee5e7158354cc5), [`e30dfba`](https://github.com/noctcore/auth/commit/e30dfbab3fb5af0f344ec3e70619a9517c8b20c6), [`c2a26b4`](https://github.com/noctcore/auth/commit/c2a26b4af8954f9662bf72ed7ffaed15bbad1f53), [`d66c19f`](https://github.com/noctcore/auth/commit/d66c19fd9445ec8879776e569f63f729e1d2d25f), [`0713d60`](https://github.com/noctcore/auth/commit/0713d60d21052e2d24c9ddd23a59225ec5e5a80e), [`67f1b27`](https://github.com/noctcore/auth/commit/67f1b273529f8612b9addd5ad8fa9f9210c75dd0), [`6e59447`](https://github.com/noctcore/auth/commit/6e59447af177ef851779d051b92044d5866e0d2b), [`6220dfe`](https://github.com/noctcore/auth/commit/6220dfe270fc94dd4f42fd25d52996f690458d93), [`c181c9a`](https://github.com/noctcore/auth/commit/c181c9a7ab5d1c80ab47adcaac5cbcabb1617c89), [`5144b55`](https://github.com/noctcore/auth/commit/5144b55b2e39d1dd82a71c3fdbfbaf184be45046), [`7258600`](https://github.com/noctcore/auth/commit/7258600446e61caaa4b0bcf44d904d4570f62fb1), [`8ca8e82`](https://github.com/noctcore/auth/commit/8ca8e82e4e136d31ccd46048541921ba567fc7bc), [`1c24674`](https://github.com/noctcore/auth/commit/1c246742eea9b734a74b8989c0f83557accb186a), [`324401b`](https://github.com/noctcore/auth/commit/324401b039d245f21b5dd6f9d0595cf4fabecbc6), [`ec705e8`](https://github.com/noctcore/auth/commit/ec705e8715df9d543c2672922de14a0f3547dd8d)]:
  - @noctcore/auth@0.6.0

## 0.5.0

### Minor Changes

- [#67](https://github.com/noctcore/auth/pull/67) [`fb9f5d8`](https://github.com/noctcore/auth/commit/fb9f5d80dcdc515ff0e09b453c18136adddbd6ca) Thanks [@Shironex](https://github.com/Shironex)! - Background work (every mail, lock notices, and a password reset job run without `passwordReset.enqueue`) now goes through one runner, configured with the new optional `background` option of `createAuth`:
  
  - `background.waitUntil(promise)` receives each task's promise as the task starts, so runtimes that freeze the instance after the response (Vercel, Cloudflare Workers) can keep mail sends alive. The promise never rejects.
  - `auth.flush()` resolves once no background task is left that has neither settled nor timed out, tasks started while it waits included. Await it on graceful shutdown of a long-lived process, before closing your connections. Pass `{ timeout }` to give up after that long; whatever is still running is logged as `Background flush stopped waiting` and left running. `AuthModule` from `@noctcore/auth-nestjs` now does this in `beforeApplicationShutdown`, bounded by its new `shutdownTimeout` option (default `'10s'`), so a mailer that never settles cannot hang `app.close()` or SIGTERM.
  - `background.timeout` stops waiting on a task that runs past it, so `flush` and `waitUntil` no longer wait for it. The task is logged as `Background task timed out: <label>`. A promise cannot be cancelled, so the task keeps running.
  - `background.maxPending` refuses to start a new task while that many are still running, timed out or not. The dropped task is logged as `Background task dropped: <label>`, with the user id when there is one. This bounds memory when a mailer hangs instead of failing.
  
  Timeouts and drops are counted on `metrics` as `auth_background_task` (exported as `BACKGROUND_METRIC`), with `task` and `outcome` labels. All three options are off by default, and behaviour without them is unchanged. One small exception: a detached reset job that throws is now logged as `Background task failed: password reset job` instead of `Detached password reset job failed`.
  
  Task labels, as they appear in these logs and in the `task` label of the metric:
  
  - `mail <type>` (such as `mail lockout` or `mail password-reset`): one per mail, capped.
  - `verification mail`: a sign-up's verification code and mail, capped.
  - `audit <type>`: the `register.created` and `account.locked` rows, uncapped.
  - `existing address notice`: the owner lookup and the `register.existing` row of a sign-up with a taken address, uncapped; its mail is a `mail account-exists` task.
  - `password reset job`: a reset job run without `enqueue`, uncapped; its mail is a `mail password-reset` or `mail password-reset-code` task.
  
  The `lockout notice` label is gone: a lock notice is now an `audit account.locked` task plus a `mail lockout` task, so the mail no longer waits for the audit write, and a failure that was logged as `Background task failed: lockout notice` is now logged under one of those two labels (a failed send still as `Mailer failed`). Update any alert that matches the old label. A reset job run by your queue worker through `auth.jobs.processPasswordReset` hands the mail to the mailer and returns, as before. Drops, timeouts and failures go to the configured `logger`, which is silent by default.
  
  Under `maxPending` only mail is dropped, plus the `email.verification_sent` row of a dropped verification mail (a dropped mail was not sent). Every other audit row written off the response path (`register.created`, `register.existing`, `account.locked`, `password.reset_request_ignored`) is in a task the cap never drops and never counts. Those tasks take no slots, so a hung audit sink, or a user store that hangs during the lookup of a taken-address sign-up or a detached reset job, still grows memory as before.

### Patch Changes

- Updated dependencies [[`fb9f5d8`](https://github.com/noctcore/auth/commit/fb9f5d80dcdc515ff0e09b453c18136adddbd6ca), [`76717de`](https://github.com/noctcore/auth/commit/76717de578fbd4f83973dcf544acafeb1d5c9dad), [`5b79f16`](https://github.com/noctcore/auth/commit/5b79f16f9a597db92131f6684114c9f872cac4f5), [`c09f611`](https://github.com/noctcore/auth/commit/c09f611bc86253f33220e6d6ace54743de5cc1af), [`57440a0`](https://github.com/noctcore/auth/commit/57440a046b8f63cbca56f273ac611a8d6d391ebb), [`2ab09b7`](https://github.com/noctcore/auth/commit/2ab09b7b3769e14fbd72259138592df55a8bb3bb), [`e73f7a0`](https://github.com/noctcore/auth/commit/e73f7a0096808eb2fa9f705fe6c32983fb752e08)]:
  - @noctcore/auth@0.5.0

## 0.4.0

### Patch Changes

- Updated dependencies [[`a78168e`](https://github.com/noctcore/auth/commit/a78168e668f7add8256d44596bd29a6455f61dd1)]:
  - @noctcore/auth@0.4.0

## 0.3.0

### Minor Changes

- [#52](https://github.com/noctcore/auth/pull/52) [`291ebee`](https://github.com/noctcore/auth/commit/291ebeebe7a0a0a717efe88de8dfd9071d65cebf) Thanks [@Shironex](https://github.com/Shironex)! - Add `@noctcore/auth-nestjs`, the NestJS module: `AuthModule.forRoot` and `forRootAsync` provide the `createAuth` result under `AUTH`, register `SessionGuard` globally (closed by default, `@Public()` opens a route) and run `CsrfMiddleware` before every route (Origin allowlist, `Sec-Fetch-Site`, and a signed double-submit token bound to the session or a pre-session id; a refusal is a 403 with a fixed body). `@CurrentUser()`, `@CurrentSession()` and `@AuthMeta()` read what the guard resolved; `@RequireRole()` reads roles fresh on every request and `@RequireFreshAuth(maxAge?)` can only shorten `freshAuthAge`. `SessionCookies` writes a new or ended session with its CSRF token. `trustedHopsFromEnv` and `configureTrustProxy` count proxy hops from the right and refuse to start in production without `TRUST_PROXY`. `describeRoutes` lists every route with its access rule for a compile test. NestJS 11 and 12, Express.

### Patch Changes

- Updated dependencies [[`ceaae4c`](https://github.com/noctcore/auth/commit/ceaae4c11e265c833e34375e829cf34205cb07a5)]:
  - @noctcore/auth@0.3.0
